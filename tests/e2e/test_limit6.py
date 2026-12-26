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
# IPv6 rate limiting against the REAL ip6tables (tests/root_kern/limit6).
#
# ufw uses 'limit' for IPv6 only when ip6tables has the 'recent' match. It
# asks the kernel for that as root with its checks on, which is how it runs
# on a real system. The testsuite installs ufw with the checks off, so
# everywhere else the IPv6 limit rule is skipped and the rules ufw writes for
# it never reach ip6tables. Here the installed copy is told it has the
# capability, after asking the kernel the way ufw does.

import os
import shutil

import tests.functional.support
from tests.functional.support import E2ETestCase
import ufw.util


class LimitIPv6E2E(E2ETestCase):
    # the default initcaps() uses when it does not ask the kernel
    CAP_OFF = 'self.caps["limit"]["6"] = False  # historical default'
    CAP_ON = 'self.caps["limit"]["6"] = True  # historical default'

    RULES = (
        ("limit", "22/tcp"),
        ("limit", "from", "any", "port", "24", "proto", "udp"),
        ("limit", "in", "on", "eth1", "to", "any", "port", "23"),
    )

    def setUp(self):
        super().setUp()
        # ufw's own detection (it needs root, so only e2e can run it)
        caps = ufw.util.get_netfilter_capabilities(
            shutil.which("ip6tables"), do_checks=False
        )
        if "recent-set" not in caps or "recent-update" not in caps:
            self.skipTest("ip6tables does not have the 'recent' match")

        backend = os.path.join(
            self.sandbox, "usr", "lib", "python3", "dist-packages", "ufw", "backend.py"
        )
        orig = self.read(backend)
        self.assertEqual(1, orig.count(self.CAP_OFF), "the default in initcaps() moved")
        self.addCleanup(self._write, backend, orig)
        self._write(backend, orig.replace(self.CAP_OFF, self.CAP_ON))

        self.enable_ipv6()
        self.assert_ok("--force", "enable")

    @staticmethod
    def _write(path, content):
        with open(path, "w") as f:
            f.write(content)

    def _limit_chains(self):
        return (
            self.raw_iptables("-S", "ufw6-user-limit", v6=True).out,
            self.raw_iptables("-S", "ufw6-user-limit-accept", v6=True).out,
        )

    def test_limit_applies_to_ipv6(self):
        for rule in self.RULES:
            out = self.assert_ok(*rule)
            self.assertIn("Rule added (v6)", out)
            self.assertNotIn("Skipping", out)

        # the rules are in the kernel and use the v6 limit chains
        inp6 = self.raw_iptables("-S", "ufw6-user-input", v6=True).out
        self.assertIn("--dport 22 ", inp6)
        self.assertIn("-m recent --set", inp6)
        self.assertIn("-m recent --update --seconds 30 --hitcount 6", inp6)
        self.assertIn("-j ufw6-user-limit", inp6)
        self.assertIn("-j ufw6-user-limit-accept", inp6)
        self.assertIn("-i eth1 ", inp6)
        self.assertTrue(self.chain_references("ufw6-user-limit", v6=True))
        self.assertTrue(self.chain_references("ufw6-user-limit-accept", v6=True))

        status = self.assert_ok("status")
        self.assertIn("22/tcp (v6)                LIMIT       Anywhere (v6)", status)

        # ip6tables-restore accepts what ufw wrote for them: the user rules
        # are the same as adding them one at a time gave, and the limit
        # chains reject over the limit and accept under it
        self.assert_ok("disable")
        self.assert_ok("--force", "enable")
        self.assertEqual(inp6, self.raw_iptables("-S", "ufw6-user-input", v6=True).out)
        limit, limit_accept = self._limit_chains()
        self.assertIn("UFW LIMIT BLOCK", limit)
        self.assertIn("-j REJECT", limit)
        self.assertIn("-j ACCEPT", limit_accept)

        # 'show user-rules' reports the v6 limit chains as well
        out = self.assert_ok("show", "user-rules")
        self.assertIn("Chain ufw6-user-limit ", out)
        self.assertIn("Chain ufw6-user-limit-accept ", out)

        # a loglevel change takes the log rule out of the running v6 limit
        # chain and puts it back
        self.assert_ok("logging", "off")
        self.assertNotIn("UFW LIMIT BLOCK", self._limit_chains()[0])
        self.assert_ok("logging", "low")
        self.assertIn("UFW LIMIT BLOCK", self._limit_chains()[0])

        # and a second load changes nothing
        before6 = self.iptables_rules(v6=True)
        self.assert_ok("disable")
        self.assert_ok("--force", "enable")
        self.assertEqual(
            before6, self.iptables_rules(v6=True), "v6 kernel rules changed"
        )

        for rule in self.RULES:
            self.assert_ok("delete", *rule)
        inp6 = self.raw_iptables("-S", "ufw6-user-input", v6=True).out
        self.assertNotIn("recent", inp6)
        self.assertNotIn("LIMIT", self.assert_ok("status"))

    def test_limit_works_before_reload(self):
        """The first IPv6 limit rule added to a running firewall works
        without a reload.

        The rule jumps to ufw6-user-limit-accept (and to ufw6-user-limit when
        over the limit). ufw-init creates those chains empty and their ACCEPT
        and REJECT rules only come from the 'RATE LIMITING' part of
        user6.rules, which the user6.rules that ufw ships does not have (the
        v4 user.rules does). ufw used to append the rule to the running
        firewall, where it then sent everything it matched to an empty chain
        and on to the default policy until something reloaded the firewall
        (a delete, an insert, `ufw reload`, a reboot)."""
        # the state the bug needs: a running firewall with empty limit chains
        self.assertNotIn("-j ACCEPT", self._limit_chains()[1])
        self.assertIn("Rule added (v6)", self.assert_ok("limit", "22/tcp"))
        limit, limit_accept = self._limit_chains()
        self.assertIn("-j ACCEPT", limit_accept)
        self.assertIn("-j REJECT", limit)

        # with the chains in place, a second rule is just appended. A reload
        # would give the same rules in the same order, so put a rule of our
        # own after the first one: an append leaves it where it is and a
        # reload removes it, since ufw doesn't have it in user6.rules.
        marker = ("ufw6-user-input", "-p", "udp", "--dport", "9", "-j", "RETURN")
        self.assertEqual(0, self.raw_iptables("-A", *marker, v6=True).rc)
        before = self.raw_iptables("-S", "ufw6-user-input", v6=True).out
        self.assertIn("--dport 9 -j RETURN", before.splitlines()[-1])
        self.assertIn("Rule added (v6)", self.assert_ok("limit", "23/tcp"))
        after = self.raw_iptables("-S", "ufw6-user-input", v6=True).out
        self.assertTrue(after.startswith(before), after)
        self.assertIn("--dport 23 ", after[len(before) :])


def test_main():
    tests.functional.support.run_e2e(LimitIPv6E2E)
