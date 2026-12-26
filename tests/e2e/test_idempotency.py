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
# End-to-end idempotency check against the REAL iptables backend: re-rendering
# the saved rules from scratch (disable -> enable) must reproduce the exact same
# kernel state the incremental adds left behind. Distilled from the
# disable/enable + iptables-save diff in the old root/logging and root/live_apps.

import tests.functional.support
from tests.functional.support import E2ETestCase


class IdempotencyE2E(E2ETestCase):
    """A from-scratch re-apply (disable then enable, which renders user.rules to
    the kernel in one shot) must match the state built up by individual `ufw`
    adds. A mismatch means rule rendering or iptables-restore is not stable."""

    # A spread that exercises the rendering paths most likely to drift: a
    # multi-field tcp rule, a limit (recent module), a reject, a logged rule,
    # and a v6 rule -- across v4 and v6.
    RULES = (
        ("allow", "23/tcp"),
        (
            "deny",
            "proto",
            "tcp",
            "from",
            "10.0.0.0/8",
            "to",
            "192.168.0.1",
            "port",
            "25",
        ),
        ("limit", "13/tcp"),
        ("reject", "115/udp"),
        ("allow", "log", "80/tcp"),
        ("deny", "proto", "tcp", "from", "2001:db8::/32", "to", "any", "port", "25"),
    )

    # root/logging: every action with 'log' and with 'log-all', for a port, an
    # application and v6 addresses. Each logged rule is several kernel rules
    # (the log rule goes in a ufw-user-logging chain), so this is where adding
    # rules one at a time and loading the rules file are most likely to differ.
    LOG_ACTIONS = ("allow", "deny", "limit", "reject")
    LOG_TYPES = ("log", "log-all")
    LOG_TARGETS = (
        ("23",),
        ("Samba",),
        ("from", "2001:db8::/32", "to", "2001:db8:3:4:5:6:7:8", "port", "smtp"),
    )

    # Logged rules to delete from a running firewall: with 'log' and with
    # 'log-all', for a port, an application and v6 addresses. No two are for
    # the same port, application or address: ufw replaces a rule when only
    # its log type changes, and a delete that names the old log type then
    # deletes nothing.
    DELETE_LOG_RULES = (
        ("allow", "log", "23"),
        ("deny", "log-all", "24"),
        ("reject", "log-all", "Samba"),
        ("allow", "log", "Dovecot POP3"),
        ("deny", "log", "from", "2001:db8::/32", "to", "2001:db8:3:4:5:6:7:8")
        + ("port", "smtp"),
        ("allow", "log-all", "from", "2001:db8::/32", "to", "2001:db8:3:4:5:6:7:9")
        + ("port", "smtp"),
    )

    # root/live_apps 'TESTING INSERT': application rules are several rules
    # each and 'insert' has to keep them together.
    APP_RULES = (
        ("allow", "Apache"),
        ("allow", "Bind9"),
        ("insert", "1", "allow", "Samba"),
        ("insert", "2", "reject", "Dovecot POP3"),
        ("allow", "13"),
        (
            "insert",
            "2",
            "allow",
            "from",
            "192.168.0.1",
            "to",
            "10.0.0.1",
            "app",
            "Samba",
        ),
        (
            "insert",
            "2",
            "allow",
            "from",
            "192.168.0.1",
            "app",
            "Samba",
            "to",
            "10.0.0.1",
        ),
        ("insert", "2", "allow", "from", "any", "app", "Samba", "to", "10.0.0.1"),
    )

    # root/live and root/live_route 'Testing interfaces' and "Testing
    # interface with '+'"
    INTERFACE_RULES = (
        ("allow", "in", "on", "eth1"),
        ("allow", "in", "on", "lo+"),
        ("deny", "out", "on", "ppp+", "to", "192.168.0.1", "port", "13"),
        ("reject", "out", "on", "eth1", "to", "192.168.0.1", "port", "13"),
        ("limit", "in", "on", "eth1", "from", "10.0.0.1", "port", "80"),
        ("allow", "out", "on", "eth0", "log"),
        ("deny", "in", "on", "eth0", "log-all", "from", "192.168.0.1", "to")
        + ("10.0.0.1", "port", "25", "proto", "tcp"),
        ("allow", "in", "on", "eth0", "to", "any", "app", "Samba"),
        ("insert", "3", "allow", "out", "on", "eth2", "to", "any", "app", "Samba"),
        ("route", "allow", "in", "on", "eth0"),
        ("route", "limit", "out", "on", "eth1", "from", "10.0.0.1", "port", "80"),
        ("route", "deny", "in", "on", "eth0", "log-all", "from", "192.168.0.1")
        + ("to", "10.0.0.1", "port", "25", "proto", "tcp"),
        ("route", "allow", "in", "on", "eth0", "out", "on", "eth1", "from")
        + ("192.168.0.1", "port", "25", "to", "10.0.0.1", "port", "25", "proto", "tcp"),
        ("route", "allow", "in", "on", "eth0", "out", "on", "eth2"),
        ("route", "insert", "2", "allow", "out", "on", "eth2", "to", "any", "app")
        + ("Samba",),
    )

    # Rate limiting for IPv6 depends on the kernel and is off in the sandbox
    # (test_limit6.py turns it on): ufw reports this for the IPv6 part of a
    # 'limit' rule and does nothing.
    SKIPPED = "Skipping unsupported IPv6 'limit' rule"

    def _start(self):
        self.enable_ipv6()
        self.assert_ok("logging", "medium")
        self.assert_ok("--force", "enable")

    def _append(self, rule):
        """Add a rule that the firewall doesn't have yet. Only then does ufw
        add it to the running firewall with 'iptables -A'. For the same rule
        with another action or log type (it replaces the rule), an insert or
        a delete, ufw loads the whole rules file instead, and what the
        earlier adds left in the kernel is gone before it is compared."""
        out = self.assert_ok(*rule)
        self.assertTrue(
            "Rule added" in out or self.SKIPPED in out,
            "%r was not added:\n%s" % (rule, out),
        )
        for other in ("Rule updated", "existing rule"):
            self.assertNotIn(other, out, "%r is not a new rule" % (rule,))

    def _delete(self, rule):
        out = self.assert_ok("delete", *rule)
        self.assertTrue(
            "Rule deleted" in out or self.SKIPPED in out,
            "nothing deleted for %r:\n%s" % (rule, out),
        )
        self.assertNotIn("Could not delete", out)

    def _assert_reapply_gives_same(self, when=""):
        before4 = self.iptables_rules()
        before6 = self.iptables_rules(v6=True)

        # Tear the rules out of the kernel and render them all back at once.
        self.assert_ok("disable")
        self.assert_ok("--force", "enable")

        after4 = self.iptables_rules()
        after6 = self.iptables_rules(v6=True)

        self.assertEqual(
            before4, after4, "v4 kernel rules changed after reapply" + when
        )
        self.assertEqual(
            before6, after6, "v6 kernel rules changed after reapply" + when
        )

    def _assert_reapply_is_stable(self, rules):
        self._start()
        appended = 0
        for rule in rules:
            if "insert" not in rule:
                self._append(rule)
                appended += 1
                continue

            # The insert loads the rules file: compare what the adds before
            # it left in the kernel first.
            if appended:
                self._assert_reapply_gives_same(" (before %s)" % " ".join(rule))
                appended = 0
            out = self.assert_ok(*rule)
            self.assertIn("Rule inserted", out)

        self._assert_reapply_gives_same()

    def test_reapply_is_stable(self):
        self._assert_reapply_is_stable(self.RULES)

    def test_reapply_is_stable_with_logged_rules(self):
        """As in root/logging, the rules of one action and log type are
        deleted before those of the next are added: they are the same rules
        but for the action and the log type, so each would replace the one
        before it."""
        self._start()
        for action in self.LOG_ACTIONS:
            for logtype in self.LOG_TYPES:
                rules = [(action, logtype) + what for what in self.LOG_TARGETS]
                for rule in rules:
                    self._append(rule)
                self._assert_reapply_gives_same(
                    " with '%s %s' rules" % (action, logtype)
                )
                for rule in rules:
                    self._delete(rule)

    def test_reapply_is_stable_with_application_rules(self):
        self._assert_reapply_is_stable(self.APP_RULES)

    def test_reapply_is_stable_with_interface_rules(self):
        self._assert_reapply_is_stable(self.INTERFACE_RULES)

    def test_reapply_is_stable_after_deletes(self):
        """Deleting from the running firewall must leave what loading the
        rules file gives: no rule of a deleted logged or application rule may
        stay behind in the kernel."""
        self._start()
        rules = self.RULES + self.DELETE_LOG_RULES + self.APP_RULES[:2]
        for rule in rules:
            self._append(rule)
        for rule in rules[::2]:
            self._delete(rule)

        self._assert_reapply_gives_same()

    def test_reapply_is_stable_after_loglevel_changes(self):
        """`ufw logging LEVEL` changes the logging rules of the running
        firewall in place. At every level that must leave what loading the
        rules files gives (root/bugs changed the level of a running firewall
        and looked for the 'UFW LIMIT BLOCK' rule)."""
        self.enable_ipv6()
        self.assert_ok("--force", "enable")
        for rule in self.RULES:
            self.assert_ok(*rule)

        for level in ("medium", "high", "full", "off", "low"):
            self.assert_ok("logging", level)
            before4 = self.iptables_rules()
            before6 = self.iptables_rules(v6=True)
            self.assertEqual(
                level != "off",
                any("UFW LIMIT BLOCK" in x for x in before4),
                "loglevel %s: wrong 'UFW LIMIT BLOCK' rule in the kernel" % level,
            )

            self.assert_ok("disable")
            self.assert_ok("--force", "enable")
            self.assertEqual(
                before4,
                self.iptables_rules(),
                "loglevel %s: v4 kernel rules changed after reapply" % level,
            )
            self.assertEqual(
                before6,
                self.iptables_rules(v6=True),
                "loglevel %s: v6 kernel rules changed after reapply" % level,
            )


def test_main():
    tests.functional.support.run_e2e(IdempotencyE2E)
