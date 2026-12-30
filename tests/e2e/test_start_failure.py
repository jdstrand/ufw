# -*- coding: utf-8 -*-
#
# Copyright 2026 Jamie Strandboge
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3,
# as published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#
# What 'ufw enable', 'ufw reload', 'ufw-init start' and 'ufw-init restart' do
# when the firewall does not start or stop as it should, against the REAL
# iptables backend (LP: #2170467, LP: #2171087).
#
# Each test breaks one thing and then takes the same steps with IPv6 enabled
# and disabled: from a firewall that is off, on and running, and on but not
# running (eg, it failed on boot), with the thing still broken and once it is
# repaired. Some only break a boot and then try each way to start the firewall.
# The name of a step is what was run up to there. After each step, these must
# hold:
#
# - the exit code is 0 only when all of the firewall is loaded
# - ENABLED only changes when 'ufw enable' succeeds
# - once repaired, the next enable, reload, start or restart loads all of the
#   firewall

import os
import shutil
import subprocess

import tests.functional.support
from tests.functional.support import E2ETestCase, flushes_whole_firewall

# How much of a family's rules are loaded
ALL = "all"
SOME = "some"
NONE = "none"

# The chain that is only left behind when ufw-init didn't load everything
INCOMPLETE = "ufw-incomplete"

EMPTY = """*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
COMMIT
"""

ENABLE = ("ufw", "--force", "enable")
RELOAD = ("ufw", "reload")
START = ("ufw-init", "start")
RESTART = ("ufw-init", "restart")
STOP = ("ufw-init", "stop")


class StartFailureE2E(E2ETestCase):
    def setUp(self):
        super().setUp()
        self.init_functions = os.path.join(
            self.sandbox, "lib", "ufw", "ufw-init-functions"
        )
        self.undo = []
        # whatever happens, don't leave something broken for the next test
        self.addCleanup(self._repair)

        # The filter tables without ufw. With IPV6=no, ufw replaces the IPv6 one
        # and doesn't undo that, so empty what other tests left there. The runner
        # puts back what the host had.
        self._restore_kernel([("ip6tables", EMPTY)])
        self.unloaded = self._save_kernel()
        self.addCleanup(self._restore_kernel, self.unloaded)

    # -- the kernel --------------------------------------------------------
    def _run(self, *args, **kwargs):
        return subprocess.run(
            args, check=True, stdout=subprocess.PIPE, universal_newlines=True, **kwargs
        ).stdout

    def _save_kernel(self):
        return [
            (cmd, self._run(cmd + "-save", "-t", "filter"))
            for cmd in ("iptables", "ip6tables")
        ]

    def _restore_kernel(self, saved):
        for cmd, rules in saved:
            self._run(cmd + "-restore", input=rules)

    def _rules(self, v6):
        """What is loaded, with the rules of each chain in order but the chains
        themselves sorted, since their order depends on what was loaded before.
        """
        return sorted(
            [ln for ln in self.iptables_rules(v6=v6) if ln != ":%s -" % INCOMPLETE],
            key=lambda ln: ln.split()[:2],
        )

    def _loaded(self, v6):
        rules = self._rules(v6)
        if rules == self.healthy[v6]:
            return ALL
        if [ln for ln in rules if ln.startswith("-A ufw")]:
            return SOME
        return NONE

    # -- things to break ---------------------------------------------------
    def _repair(self):
        while self.undo:
            self.undo.pop()()

    def _write(self, path, content, mode):
        with open(path, "w") as f:
            f.write(content)
        os.chmod(path, mode)

    def _change(self, path, content, mode=None):
        orig = (self.read(path), os.stat(path).st_mode & 0o777)
        self.undo.append(lambda: self._write(path, *orig))
        self._write(path, content, orig[1] if mode is None else mode)

    def _confpath(self, name):
        return os.path.join(self.etc, "ufw", name)

    def _bad_rule(self, name):
        """A rule that iptables-restore does not accept"""
        path = self._confpath(name)
        before, commit, after = self.read(path).rpartition("COMMIT")
        self.assertEqual("COMMIT", commit)
        self._change(path, before + "-A INPUT -j NO_SUCH_TARGET\n" + commit + after)

    def _bad_hook(self, name, action):
        """before.init or after.init exits with error for start or stop"""
        self._change(
            self._confpath(name), '#!/bin/sh\n[ "$1" != "%s" ]\n' % action, 0o755
        )

    def _bad_command(self, name, script="exit 1"):
        """A command that always fails, or does this, when used by ufw-init"""
        bindir = os.path.join(self.etc, "bad-commands")
        if not os.path.isdir(bindir):
            os.mkdir(bindir)
        path = os.path.join(bindir, name)
        self._write(path, "#!/bin/sh\n%s\n" % script, 0o755)
        self.undo.append(lambda: os.unlink(path))

        orig = self.read(self.init_functions)
        self.assertEqual(1, orig.count('\nPATH="'))
        self._change(
            self.init_functions, orig.replace('\nPATH="', '\nPATH="%s:' % bindir)
        )

    def _before_loading(self, text, action, name="iptables-restore"):
        """Do action before ufw-init loads the rules that have this text.

        In action, $real is the command that then loads them.
        """
        self._bad_command(
            name,
            'real=%s\nrules="$(cat)"\n'
            'case "$rules" in *"%s"*) %s ;; esac\n'
            'echo "$rules" | $real "$@"' % (shutil.which(name), text, action),
        )

    def _read_only(self, name):
        path = self._confpath(name)
        self._run("mount", "--bind", path, path)
        self.undo.append(lambda: self._run("umount", path))
        self._run("mount", "-o", "remount,bind,ro", path)

    # -- the steps ---------------------------------------------------------
    def _enabled(self):
        for line in self.read(self.ufw_conf).splitlines():
            if line.startswith("ENABLED="):
                return line.split("=")[1]
        return None

    def _set_enabled(self, enabled):
        self.set_default("ENABLED", enabled, conf=True)

    def _step(self, name, cmd, rc, enabled, loaded):
        """Run cmd and check its exit code, ENABLED and what is loaded"""
        run = self.ufw_init if cmd[0] == "ufw-init" else self.ufw
        with self.subTest(ipv6=self.ipv6, step=name):
            r = run(*cmd[1:])
            self.assertEqual(
                "exit %d, ENABLED=%s, IPv4: %s, IPv6: %s"
                % ((rc, enabled) + tuple(loaded)),
                "exit %d, ENABLED=%s, IPv4: %s, IPv6: %s"
                % (r.rc, self._enabled(), self._loaded(False), self._loaded(True)),
                r.out,
            )
            if cmd[0] == "ufw":
                self.assertEqual(rc != 0, "ERROR: " in r.out, r.out)
            if rc == 0:
                self.assertIsNone(self.chain_references(INCOMPLETE))

    def _start_healthy(self, ipv6):
        self.ipv6 = ipv6
        self._repair()
        self._restore_kernel(self.unloaded)
        self.set_default("IPV6", ipv6)
        self._set_enabled("no")
        self.assert_ok("allow", "22/tcp")
        self.assert_ok("--force", "enable")
        self.running = self._save_kernel()
        self.healthy = {v6: self._rules(v6) for v6 in (False, True)}

        # make sure that this is worth comparing with
        rule = "-A ufw%s-user-input -p tcp -m tcp --dport 22 -j ACCEPT"
        self.assertIn(":INPUT DROP", self.healthy[False])
        self.assertIn(rule % "", self.healthy[False])
        self.assertIn(":INPUT DROP", self.healthy[True])
        if ipv6 == "yes":
            self.assertIn(rule % "6", self.healthy[True])
        else:
            self.assertIn("-A INPUT -i lo -j ACCEPT", self.healthy[True])

    def _check_steps(self, break_it, ipv6, start=0, stop=0, write=0, v4=ALL, v6=ALL):
        """Take all the steps with what break_it() breaks.

        start, stop and write are the exit codes of 'ufw-init start', of
        'ufw-init stop' and of ufw writing its rules files on a start. v4 and
        v6 are what a start loads.
        """

        def begin(kernel, enabled):
            self._repair()
            self._restore_kernel(kernel)
            self._set_enabled(enabled)
            break_it()

        def go_back(kernel, enabled):
            self._restore_kernel(kernel)
            self._set_enabled(enabled)

        enable = 1 if start or write else 0
        restart = 1 if stop or enable else 0
        init_restart = 1 if stop or start else 0
        if start == 137:
            # 'ufw-init start' is in a subshell that gets killed, this isn't
            init_restart = -9
        started = (v4, v6)
        full = (ALL, ALL)

        self._start_healthy(ipv6)

        # off
        begin(self.unloaded, "no")
        on = "no" if enable else "yes"
        self._step("enable", ENABLE, enable, on, started)
        self._step("enable, enable", ENABLE, enable, on, started)
        self._repair()
        self._step("enable, enable, repair, enable", ENABLE, 0, "yes", full)

        # on and running: enable has nothing to start
        begin(self.running, "yes")
        self._step("enable when running", ENABLE, write, "yes", full)

        begin(self.running, "yes")
        self._step("reload", RELOAD, restart, "yes", started)
        self._step("reload, reload", RELOAD, restart, "yes", started)
        self._repair()
        kernel, enabled = self._save_kernel(), self._enabled()
        self._step("reload, reload, repair, reload", RELOAD, 0, "yes", full)
        go_back(kernel, enabled)
        self._step("reload, reload, repair, enable", ENABLE, 0, "yes", full)
        go_back(self.unloaded, enabled)
        self._step("reload, reload, repair, boot", START, 0, "yes", full)

        begin(self.running, "yes")
        self._step("restart", RESTART, init_restart, "yes", started)
        self._step("restart, restart", RESTART, init_restart, "yes", started)
        self._repair()
        self._step("restart, restart, repair, restart", RESTART, 0, "yes", full)

        # on, and booting
        begin(self.unloaded, "yes")
        self._step("boot", START, start, "yes", started)
        kernel, enabled = self._save_kernel(), self._enabled()
        self._step("boot, start", START, start, "yes", started)
        self._step("boot, start, enable", ENABLE, enable, "yes", started)
        self._repair()
        self._step("boot, start, enable, repair, enable", ENABLE, 0, "yes", full)
        go_back(kernel, enabled)
        self._step("boot, repair, start", START, 0, "yes", full)

        # on, but not started
        begin(self.unloaded, "yes")
        self._step("enable when not running", ENABLE, enable, "yes", started)
        begin(self.unloaded, "yes")
        self._step("reload when not running", RELOAD, restart, "yes", started)
        begin(self.unloaded, "yes")
        self._step("restart when not running", RESTART, init_restart, "yes", started)

        # off: a reload or restart has nothing to do
        begin(self.unloaded, "no")
        self._step("reload when off", RELOAD, 0, "no", (NONE, NONE))
        self._step("restart when off", RESTART, 0, "no", (NONE, NONE))
        self._repair()

    def _check_failed_boot(self, text, action):
        """Check each way to start the firewall after a boot that failed.

        The boot fails because action is done before the rules that have this
        text are loaded. After that, enable, reload, and disable followed by
        enable must each load all of the firewall.
        """
        for ipv6, name, v4, v6 in (
            ("yes", "iptables-restore", SOME, ALL),
            ("no", "iptables-restore", SOME, ALL),
            ("yes", "ip6tables-restore", ALL, SOME),
        ):
            self._start_healthy(ipv6)
            for disable, cmd in ((False, ENABLE), (False, RELOAD), (True, ENABLE)):
                self._restore_kernel(self.unloaded)
                self._set_enabled("yes")
                self._before_loading(text, action, name)
                self._step("%s, boot" % name, START, 1, "yes", (v4, v6))
                self._repair()
                step = "%s, boot, repair, " % name
                if disable:
                    self.assertEqual(0, self.ufw("disable").rc)
                    step += "disable, "
                self._step(step + cmd[-1], cmd, 0, "yes", (ALL, ALL))

    # -- the tests ---------------------------------------------------------
    def test_nothing_broken(self):
        for ipv6 in ("yes", "no"):
            self._check_steps(lambda: None, ipv6)

    def test_bad_before_rules(self):
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._bad_rule("before.rules"), ipv6, start=1, v4=SOME
            )

    def test_bad_user_rules(self):
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._bad_rule("user.rules"), ipv6, start=1, v4=SOME
            )

    def test_bad_after_rules(self):
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._bad_rule("after.rules"), ipv6, start=1, v4=SOME
            )

    def test_empty_before_rules(self):
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._change(self._confpath("before.rules"), ""),
                ipv6,
                start=1,
                v4=SOME,
            )

    # The IPv6 files are not used with IPV6=no

    def test_bad_before6_rules(self):
        self._check_steps(
            lambda: self._bad_rule("before6.rules"), "yes", start=1, v6=SOME
        )
        self._check_steps(lambda: self._bad_rule("before6.rules"), "no")

    def test_bad_user6_rules(self):
        self._check_steps(
            lambda: self._bad_rule("user6.rules"), "yes", start=1, v6=SOME
        )
        self._check_steps(lambda: self._bad_rule("user6.rules"), "no")

    def test_bad_after6_rules(self):
        self._check_steps(
            lambda: self._bad_rule("after6.rules"), "yes", start=1, v6=SOME
        )
        self._check_steps(lambda: self._bad_rule("after6.rules"), "no")

    def test_iptables_restore_fails(self):
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._bad_command("iptables-restore"), ipv6, start=1, v4=NONE
            )

    def test_ip6tables_restore_fails(self):
        # with IPV6=no, it loads what blocks IPv6
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._bad_command("ip6tables-restore"), ipv6, start=1, v6=NONE
            )

    def test_start_is_killed(self):
        # with IPV6=no, what blocks IPv6 is loaded first
        for ipv6, v6 in (("yes", NONE), ("no", ALL)):
            self._check_steps(
                lambda: self._before_loading("# builtin", "kill -9 $PPID; exit 1"),
                ipv6,
                start=137,
                v4=SOME,
                v6=v6,
            )

    # Without the primary chains, the rest is loaded but nothing jumps to it

    def test_primary_chains_fail(self):
        self._check_failed_boot("# primary", "exit 1")

    def test_rules_are_replaced(self):
        # what another program does when it loads its own rules
        self._check_failed_boot(
            "-skip-to-policy-input -", "printf '*filter\\nCOMMIT\\n' | $real"
        )

    # All of the rules are loaded with these, but it is still an error

    def test_before_init_start_fails(self):
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._bad_hook("before.init", "start"), ipv6, start=1
            )

    def test_after_init_start_fails(self):
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._bad_hook("after.init", "start"), ipv6, start=1
            )

    def test_before_init_stop_fails(self):
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._bad_hook("before.init", "stop"), ipv6, stop=1
            )

    def test_after_init_stop_fails(self):
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._bad_hook("after.init", "stop"), ipv6, stop=1
            )

    def test_read_only_user_rules(self):
        # ufw writes these for the logging rules once ufw-init is done
        for ipv6 in ("yes", "no"):
            self._check_steps(lambda: self._read_only("user.rules"), ipv6, write=1)

    # What the next start does about a start that failed

    def _failed_boot(self, break_it, *args):
        """Boot with what break_it() breaks, and then repair it"""
        self._restore_kernel(self.unloaded)
        self._set_enabled("yes")
        break_it(*args)
        self._step("boot", START, 1, "yes", (SOME, ALL))
        self.assertIsNotNone(self.chain_references(INCOMPLETE))
        self._repair()

    def _use_hooks(self):
        """Hooks that only work when each start is followed by a stop

        iptables -N fails if the chain is there, like 'ipset create' does for a
        set, and after a second start the rule is there twice.
        """
        rule = "INPUT -p tcp -m tcp --dport 2222 -j ACCEPT"
        for name, action, cmds in (
            ("before.init", "start", "iptables -I %s; iptables -N hook" % rule),
            ("after.init", "stop", "iptables -D %s; iptables -X hook" % rule),
        ):
            self._write(
                self._confpath(name),
                '#!/bin/sh\nif [ "$1" = "%s" ]; then %s; fi\n' % (action, cmds),
                0o755,
            )

    def test_hooks_get_a_stop(self):
        self._use_hooks()
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._bad_rule("before.rules"), ipv6, start=1, v4=SOME
            )

    def test_hooks_have_nothing_to_stop(self):
        # before.init didn't do anything, so after.init fails when it is stopped
        self._use_hooks()
        for ipv6 in ("yes", "no"):
            self._start_healthy(ipv6)
            for cmd in (ENABLE, START):
                self._failed_boot(self._bad_hook, "before.init", "start")
                self._step("boot, repair, " + cmd[-1], cmd, 0, "yes", (ALL, ALL))

    def test_policy_while_loading(self):
        # If the rules files are on the network, they can't be read when INPUT is
        # DROP and the rules that allow it aren't there yet (LP: #1946804)
        log = os.path.join(self.etc, "policies")
        self._start_healthy("yes")
        for cmd in (ENABLE, START):
            self._failed_boot(self._bad_rule, "user.rules")
            self.assertEqual("DROP", self.kernel_policy("INPUT"))
            self._bad_command(
                "iptables-restore",
                'iptables -S INPUT | head -n 1 >> "%s"\nexec %s "$@"'
                % (log, shutil.which("iptables-restore")),
            )
            self._step("boot, repair, " + cmd[-1], cmd, 0, "yes", (ALL, ALL))
            self._repair()
        self.assertEqual({"-P INPUT ACCEPT"}, set(self.read(log).splitlines()))

    def test_stop_after_failed_start(self):
        # _step() checks that nothing says that the firewall is incomplete
        for ipv6 in ("yes", "no"):
            self._start_healthy(ipv6)
            for cmd, enabled in (
                (STOP, "yes"),
                (("ufw-init", "force-stop"), "yes"),
                (("ufw", "disable"), "no"),
            ):
                self._failed_boot(self._bad_rule, "user.rules")
                self._step("boot, " + cmd[-1], cmd, 0, enabled, (NONE, NONE))

    def test_stop_is_killed(self):
        # halfway: all chains are empty, but the user chains are still there
        for ipv6 in ("yes", "no"):
            self._start_healthy(ipv6)
            for cmd in (ENABLE, START):
                self._failed_boot(self._bad_rule, "user.rules")
                self._bad_command(
                    "iptables",
                    'if [ "$*" = "-w -X ufw-user-input" ]; then kill -9 $PPID; exit 1; fi\n'
                    'exec %s "$@"' % shutil.which("iptables"),
                )
                self._step("boot, stop", STOP, -9, "yes", (NONE, ALL))
                self._repair()
                step = "boot, stop, repair, " + cmd[-1]
                self._step(step, cmd, 0, "yes", (ALL, ALL))

    # Not about a failure: ufw takes 'yes' in any case, but ufw-init doesn't. A
    # reload with eg 'Yes' has to start the firewall again after it stopped it

    def test_reload_with_other_case(self):
        self._start_healthy("yes")
        self._set_enabled("Yes")
        self._step("reload", RELOAD, 0, "yes", (ALL, ALL))

    @flushes_whole_firewall("MANAGE_BUILTINS=yes flushes everything")
    def test_bad_before_rules_manage_builtins(self):
        self.set_default("MANAGE_BUILTINS", "yes")
        for ipv6 in ("yes", "no"):
            self._check_steps(
                lambda: self._bad_rule("before.rules"), ipv6, start=1, v4=SOME
            )

    @flushes_whole_firewall("MANAGE_BUILTINS=yes flushes everything")
    def test_init_stop_fails_manage_builtins(self):
        self.set_default("MANAGE_BUILTINS", "yes")
        for name in ("before.init", "after.init"):
            for ipv6 in ("yes", "no"):
                self._check_steps(
                    lambda name=name: self._bad_hook(name, "stop"), ipv6, stop=1
                )
                self._start_healthy(ipv6)
                self._bad_hook(name, "stop")
                self._step("%s, stop" % name, STOP, 1, "yes", (NONE, NONE))

    @flushes_whole_firewall("MANAGE_BUILTINS=yes flushes everything")
    def test_flush_fails_manage_builtins(self):
        self.set_default("MANAGE_BUILTINS", "yes")
        for ipv6 in ("yes", "no"):
            self._start_healthy(ipv6)
            self._bad_command(
                "iptables",
                '[ "$*" = "-w -P FORWARD ACCEPT" ] && exit 1\nexec %s "$@"'
                % shutil.which("iptables"),
            )
            self._step("restart", RESTART, 1, "yes", (ALL, ALL))
            self._step("restart, stop", STOP, 1, "yes", (NONE, NONE))


def test_main():
    tests.functional.support.run_e2e(StartFailureE2E)
