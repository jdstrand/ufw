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
# End-to-end lifecycle checks against the REAL iptables backend: things the
# functest (fake backend) structurally cannot verify -- the ufw CLI and the
# ufw-init script (the boot path) driving the kernel, the init script under
# churn (serial xtables-lock churn), and reset tearing the firewall down.

import glob
import os

import tests.functional.support
from tests.functional.support import E2ETestCase, flushes_whole_firewall


class InitEquivalenceE2E(E2ETestCase):
    """`ufw enable` and `ufw-init start` must produce identical kernel rules,
    and `ufw disable` and `ufw-init stop` likewise -- otherwise a host would
    firewall differently at boot than when toggled by hand. Distilled from the
    old root/live 'Compare enable and ufw-init' check (v4 + v6)."""

    def test_enable_equals_init_start(self):
        self.enable_ipv6()
        self.assert_ok("allow", "23/tcp")
        self.assert_ok("logging", "medium")

        # CLI path: capture kernel state after enable, then after disable.
        self.assert_ok("--force", "enable")
        ipt_enable = self.iptables_rules()
        ip6t_enable = self.iptables_rules(v6=True)

        self.assert_ok("disable")
        ipt_disable = self.iptables_rules()
        ip6t_disable = self.iptables_rules(v6=True)

        # Init path: ufw-init start honors ENABLED in ufw.conf (disable set it to
        # no), so flip it back, then compare start vs enable and stop vs disable.
        self.set_default("ENABLED", "yes", conf=True)
        self.assert_init_ok("start")
        ipt_start = self.iptables_rules()
        ip6t_start = self.iptables_rules(v6=True)

        self.assert_init_ok("stop")
        ipt_stop = self.iptables_rules()
        ip6t_stop = self.iptables_rules(v6=True)

        self.assertEqual(
            ipt_enable, ipt_start, "v4: 'ufw enable' and 'ufw-init start' differ"
        )
        self.assertEqual(
            ip6t_enable, ip6t_start, "v6: 'ufw enable' and 'ufw-init start' differ"
        )
        self.assertEqual(
            ipt_disable, ipt_stop, "v4: 'ufw disable' and 'ufw-init stop' differ"
        )
        self.assertEqual(
            ip6t_disable, ip6t_stop, "v6: 'ufw disable' and 'ufw-init stop' differ"
        )

    def test_enable_equals_init_start_every_loglevel(self):
        """LP: #459925 (root/bugs): the logging rules differ with the loglevel
        and `ufw enable` adds them itself, so the two paths must agree at
        every level, with and without IPv6."""
        self.assert_ok("allow", "23/tcp")
        for ipv6 in ("yes", "no"):
            self.set_default("IPV6", ipv6)
            for level in ("off", "low", "medium", "high", "full"):
                where = "loglevel %s, IPV6=%s" % (level, ipv6)
                self.assert_ok("disable")
                self.assert_ok("logging", level)
                self.assert_ok("--force", "enable")
                ipt_enable = self.iptables_rules()
                ip6t_enable = self.iptables_rules(v6=True)

                self.assert_init_ok("stop")
                self.assert_init_ok("start")
                self.assertEqual(
                    ipt_enable,
                    self.iptables_rules(),
                    "v4: 'ufw enable' and 'ufw-init start' differ (%s)" % where,
                )
                self.assertEqual(
                    ip6t_enable,
                    self.iptables_rules(v6=True),
                    "v6: 'ufw enable' and 'ufw-init start' differ (%s)" % where,
                )


@flushes_whole_firewall("ufw-init flush-all in the churn loop flushes everything")
class InitChurnE2E(E2ETestCase):
    """`ufw-init start` must succeed on every iteration of rapid serial
    start/flush-all churn -- repeated xtables-lock acquisition and teardown.
    A faithful port of the root/live stress loop (25 iterations), which was
    equally sequential: each command's process exits (releasing the lock)
    before the next starts, so this exercises lock-acquisition health under
    churn, NOT concurrent lock contention."""

    ITERATIONS = 25

    def test_init_start_under_churn(self):
        self.assert_ok("allow", "13/tcp")
        self.assert_ok("--force", "enable")
        self.assert_init_ok("stop")
        for _ in range(self.ITERATIONS):
            self.assert_init_ok("start")  # must not hit the xtables lock
            self.assert_init_ok("flush-all")  # tear down for the next start


class ForceReloadE2E(E2ETestCase):
    """`ufw-init force-reload` must re-apply the firewall in place: same kernel
    state as the enable that preceded it (rc 0, no drift) with v4+v6 up, and --
    the historical LP: #251355 condition from root/bugs -- it must also succeed
    with IPV6=no, preserving the v6 lockdown state."""

    def test_force_reload_is_stable(self):
        self.enable_ipv6()
        self.assert_ok("allow", "23/tcp")
        self.assert_ok("--force", "enable")
        before4 = self.iptables_rules()
        before6 = self.iptables_rules(v6=True)

        self.assert_init_ok("force-reload")

        self.assert_ufw_chains_present()  # firewall still up after the reload
        self.assertEqual(self.iptables_rules(), before4, "v4 drift after force-reload")
        self.assertEqual(
            self.iptables_rules(v6=True), before6, "v6 drift after force-reload"
        )

    def test_force_reload_ipv6_disabled(self):
        """LP: #251355: with IPV6=no (the sandbox default), force-reload must
        succeed -- the historical bug tripped exactly on the disabled-v6
        reload path -- and reproduce ufw's deliberate v6 lockdown. With v6
        disabled but available in the kernel, start sets ip6tables to default
        DROP with accept-on-loopback and creates no ufw6 chains (the old
        root/bugs golden pinned exactly that ip6tables state)."""
        self.assert_ok("allow", "23/tcp")
        self.assert_ok("--force", "enable")

        after_enable6 = self.iptables_rules(v6=True)
        self.assertIn(":INPUT DROP", after_enable6)
        self.assertIn("-A INPUT -i lo -j ACCEPT", after_enable6)
        self.assertFalse(
            [ln for ln in after_enable6 if "ufw6" in ln],
            "IPV6=no: enable created ufw6 chains",
        )

        self.assert_init_ok("force-reload")

        # v4 chains applied (v6=False asserts nothing about ufw6; the
        # lockdown-equality check below is what proves no ufw6 chains
        # appeared, since after_enable6 was shown ufw6-free above)
        self.assert_ufw_chains_present(v6=False)
        self.assertEqual(
            self.iptables_rules(v6=True),
            after_enable6,
            "IPV6=no: force-reload changed the v6 lockdown (LP: #251355)",
        )

    def test_not_enabled(self):
        for cmd in ("restart", "force-reload"):
            self.assertEqual(
                "Skip reloading firewall: ufw (not enabled)\n",
                self.assert_init_ok(cmd),
            )


class HooksE2E(E2ETestCase):
    """before.init and after.init must get each stop and start once, in order,
    whatever is used to stop and start the firewall. 'ufw-init restart' called
    them twice, so hooks that only work once left the host without a firewall."""

    def _write_hook(self, name, script):
        path = os.path.join(self.etc, "ufw", name)
        with open(path, "w") as f:
            f.write("#!/bin/sh\n%s\n" % script)
        os.chmod(path, 0o755)
        return path

    def _check_calls(self):
        log = os.path.join(self.etc, "calls")
        for name in ("before.init", "after.init"):
            self._write_hook(name, 'echo "%s $1" >> "%s"' % (name, log))

        start = ["before.init start", "after.init start"]
        stop = ["before.init stop", "after.init stop"]
        for run, args, expected in (
            (self.ufw, ("--force", "enable"), start),
            (self.ufw, ("reload",), stop + start),
            (self.ufw_init, ("restart",), stop + start),
            (self.ufw_init, ("force-reload",), stop + start),
            (self.ufw_init, ("start",), []),  # already started
            (self.ufw_init, ("stop",), stop),
            (self.ufw_init, ("start",), start),
            (self.ufw, ("disable",), stop),
            (self.ufw_init, ("restart",), []),  # not enabled
        ):
            with open(log, "w"):
                pass
            r = run(*args)
            self.assertEqual(0, r.rc, r.out)
            self.assertEqual(expected, self.read(log).splitlines(), args)

    def test_hooks_called_once(self):
        self._check_calls()

    @flushes_whole_firewall("MANAGE_BUILTINS=yes flushes everything")
    def test_hooks_called_once_manage_builtins(self):
        self.set_default("MANAGE_BUILTINS", "yes")
        self._check_calls()

    def _check_stop_errors(self):
        """A stop must say which hook gave an error"""
        expected = "".join(
            "'%s stop' exited with error\n"
            % self._write_hook(name, '[ "$1" != "stop" ]')
            for name in ("before.init", "after.init")
        )
        self.assert_ok("--force", "enable")
        for cmd in ("restart", "stop"):
            r = self.ufw_init(cmd)
            self.assertEqual((1, expected), (r.rc, r.out), cmd)
        r = self.ufw("reload")
        self.assertEqual(1, r.rc, r.out)
        self.assertIn("ERROR: problem running ufw-init\n" + expected, r.out)

    def test_stop_errors(self):
        self._check_stop_errors()

    @flushes_whole_firewall("MANAGE_BUILTINS=yes flushes everything")
    def test_stop_errors_manage_builtins(self):
        self.set_default("MANAGE_BUILTINS", "yes")
        self._check_stop_errors()


class Ipv6DisabledE2E(E2ETestCase):
    """user6.rules isn't loaded with IPV6=no. A damaged one must not keep the
    firewall from starting, now or on the next boot (LP: #2126805), and a good
    one must still have its rules when IPv6 is enabled again."""

    def test_user6_rules_left_alone(self):
        self.enable_ipv6()
        self.assert_ok("--force", "enable")
        self.assert_ok("allow", "Samba")
        intact = self.read(self.user6_rules)
        self.set_default("IPV6", "no")

        for content in ("", intact[: intact.index("COMMIT")], intact):
            with open(self.user6_rules, "w") as f:
                f.write(content)
            for args in (
                ("reload",),
                ("logging", "medium"),
                ("default", "deny", "incoming"),
                ("app", "update", "Samba"),
                ("disable",),
                ("--force", "enable"),
            ):
                self.assertNotIn("truncated", self.assert_ok(*args))
            self.assertIn("ENABLED=yes\n", self.read(self.ufw_conf))
            self.assertEqual(self.read(self.user6_rules), content)

        self.enable_ipv6()
        self.assert_ok("reload")
        self.assertIn(
            "--dports 139,445 ", self.raw_iptables("-S", "ufw6-user-input", v6=True).out
        )


class ResetE2E(E2ETestCase):
    """`ufw reset` must back up every on-disk rule file, tear the firewall out
    of the kernel, and clear the user rules. Distilled from root/live "Reset
    test"."""

    def test_reset_backs_up_and_tears_down(self):
        self.assert_ok("--force", "enable")
        self.assert_ok("allow", "12345")
        self.assert_ufw_chains_present(v6=False)  # IPV6=no by default

        confdir = os.path.join(self.etc, "ufw")
        before = glob.glob(os.path.join(confdir, "*.rules"))

        self.assert_ok("--force", "reset")

        # every *.rules file is backed up to *.rules.<timestamp> ...
        backups = glob.glob(os.path.join(confdir, "*.rules.2*"))
        self.assertEqual(
            len(backups),
            len(before),
            "reset should back up each *.rules file (%r -> %r)" % (before, backups),
        )
        # ... the firewall is torn out of the kernel ...
        self.assertIsNone(
            self.chain_references("ufw-user-input"),
            "ufw-user-input chain still present after reset",
        )
        # ... and the rule is gone from disk.
        self.assertNotIn("12345", self.read(self.user_rules))


def test_main():
    tests.functional.support.run_e2e(
        InitEquivalenceE2E,
        InitChurnE2E,
        ForceReloadE2E,
        HooksE2E,
        Ipv6DisabledE2E,
        ResetE2E,
    )
