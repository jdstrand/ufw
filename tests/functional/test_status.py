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
# Status oracle.
#
# 'ufw status' only lists the rules of a running firewall, so the old harness
# could only check the report in its root tests (tests/root/live, live_apps,
# live_route, bugs and tests/root_kern/limit6). The report is built from the
# rules files and not from the kernel, so it is checked here instead: the fake
# iptables always says the ufw chains are loaded. Each test adds rules and
# compares the whole report with a hand-checked table. The rule sets are
# distilled from those root tests (one of each shape, not every repetition).

import os
import shlex
import shutil
import tempfile
import textwrap
import unittest.mock

import tests.functional.support
from tests.functional.support import FunctionalTestCase
import ufw.backend

UNIT_FAKE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "unit", "fake-binaries"
)


class StatusTestCase(FunctionalTestCase):
    """Helpers to add rules to an enabled firewall and compare the report."""

    class_name = None

    def setUp(self):
        super().setUp()
        # 'status verbose' reports whether routing is enabled, which it reads
        # with sysctl. Put a fake one first in PATH so that the report does
        # not depend on the host (or on sysctl being installed at all).
        self.tmpdir = tempfile.mkdtemp(prefix="ufw-test-status-")
        self.prevpath = os.environ["PATH"]
        os.environ["PATH"] = self.tmpdir + os.pathsep + self.prevpath
        self.set_forwarding(False)

    def tearDown(self):
        os.environ["PATH"] = self.prevpath
        tests.functional.support.recursive_rm(self.tmpdir)
        super().tearDown()

    def set_forwarding(self, enabled):
        name = "sysctl-forward-yes" if enabled else "sysctl-forward-no"
        shutil.copy(
            os.path.join(UNIT_FAKE_BIN, name), os.path.join(self.tmpdir, "sysctl")
        )

    def enable(self, ipv6=False):
        """Mark the firewall as enabled, so that rule changes are also applied
        to the running firewall (the fake iptables accepts everything).
        'ufw enable' itself runs ufw-init, which needs root (see tests/e2e)."""
        self.set_default("IPV6", "yes" if ipv6 else "no")
        self.set_default("ENABLED", "yes", conf=True)

    def run_all(self, commands):
        """Run each command line (a string, split like the shell would)."""
        for c in commands:
            self.assert_ok(*shlex.split(c))

    def delete_all(self, commands):
        """Delete the rules that run_all(commands) added."""
        for c in commands:
            args = shlex.split(c)
            i = 1 if args[0] == "route" else 0
            if args[i] in ("insert", "prepend"):
                del args[i : i + (2 if args[i] == "insert" else 1)]
            self.assert_ok(*(args[:i] + ["delete"] + args[i:]))

    def status(self, *args):
        """The report as a list of lines, without the harness-only warning
        and without the padding that ends each rule line."""
        out = self.assert_ok("status", *args)
        lines = [x.rstrip() for x in out.splitlines() if x != "WARN: Checks disabled"]
        while lines and lines[-1] == "":
            lines.pop()
        return lines

    def assert_status(self, args, expected):
        self.maxDiff = None
        self.assertEqual(
            textwrap.dedent(expected).strip("\n").splitlines(),
            self.status(*args.split()),
        )


class StatusTests(StatusTestCase):
    """The report for plain, interface, route and numbered rules."""

    # tests/root/live 'allow/deny to/from' and 'Checking reject'
    RULES = [
        "allow 53",
        "allow 23/tcp",
        "allow smtp",
        "deny proto tcp to any port 80",
        "deny proto tcp from 10.0.0.0/8 to 192.168.0.1 port 25",
        "allow from 10.0.0.0/8",
        "deny proto udp from 1.2.3.4 to any port 514",
        "allow proto udp from 1.2.3.5 port 5469 to 1.2.3.4 port 5469",
        "limit 13/tcp",
        "reject 113",
        "reject 115/udp",
    ]
    RULES_V6 = [
        "deny proto tcp from 2001:db8::/32 to any port 25",
        "deny from 2001:db8::/32 port 26 to 2001:db8:3:4:5:6:7:8",
    ]

    def test_enabled_without_rules(self):
        self.enable()
        self.assert_status("", "Status: active")
        self.assert_status("numbered", "Status: active")
        self.assert_status(
            "verbose",
            """
            Status: active
            Logging: on (low)
            Default: deny (incoming), allow (outgoing), disabled (routed)
            New profiles: skip
            """,
        )

    def test_from_column_is_padded(self):
        # assert_status ignores the padding at the end of each line, so pin
        # it here: 'From' is padded to 26 columns, like 'To'.
        self.enable()
        self.assert_ok("allow", "53")
        out = self.assert_ok("status")
        self.assertIn(
            "\n53                         ALLOW       Anywhere                  \n",
            out,
        )
        out = self.assert_ok("status", "numbered")
        self.assertIn(
            "\n[ 1] 53                         ALLOW IN    Anywhere"
            "                  \n",
            out,
        )

    def test_rules(self):
        self.enable()
        self.run_all(self.RULES)
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            53                         ALLOW       Anywhere
            23/tcp                     ALLOW       Anywhere
            25/tcp                     ALLOW       Anywhere
            80/tcp                     DENY        Anywhere
            192.168.0.1 25/tcp         DENY        10.0.0.0/8
            Anywhere                   ALLOW       10.0.0.0/8
            514/udp                    DENY        1.2.3.4
            1.2.3.4 5469/udp           ALLOW       1.2.3.5 5469/udp
            13/tcp                     LIMIT       Anywhere
            113                        REJECT      Anywhere
            115/udp                    REJECT      Anywhere
            """,
        )
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] 53                         ALLOW IN    Anywhere
            [ 2] 23/tcp                     ALLOW IN    Anywhere
            [ 3] 25/tcp                     ALLOW IN    Anywhere
            [ 4] 80/tcp                     DENY IN     Anywhere
            [ 5] 192.168.0.1 25/tcp         DENY IN     10.0.0.0/8
            [ 6] Anywhere                   ALLOW IN    10.0.0.0/8
            [ 7] 514/udp                    DENY IN     1.2.3.4
            [ 8] 1.2.3.4 5469/udp           ALLOW IN    1.2.3.5 5469/udp
            [ 9] 13/tcp                     LIMIT IN    Anywhere
            [10] 113                        REJECT IN   Anywhere
            [11] 115/udp                    REJECT IN   Anywhere
            """,
        )
        self.assert_status(
            "verbose",
            """
            Status: active
            Logging: on (low)
            Default: deny (incoming), allow (outgoing), disabled (routed)
            New profiles: skip

            To                         Action      From
            --                         ------      ----
            53                         ALLOW IN    Anywhere
            23/tcp                     ALLOW IN    Anywhere
            25/tcp                     ALLOW IN    Anywhere
            80/tcp                     DENY IN     Anywhere
            192.168.0.1 25/tcp         DENY IN     10.0.0.0/8
            Anywhere                   ALLOW IN    10.0.0.0/8
            514/udp                    DENY IN     1.2.3.4
            1.2.3.4 5469/udp           ALLOW IN    1.2.3.5 5469/udp
            13/tcp                     LIMIT IN    Anywhere
            113                        REJECT IN   Anywhere
            115/udp                    REJECT IN   Anywhere
            """,
        )
        self.delete_all(self.RULES)
        self.assert_status("", "Status: active")

    def test_rules_ipv6(self):
        # A rule without an address is reported for both families, the v6 copy
        # marked '(v6)'. In the report all the v4 rules come first.
        self.enable(ipv6=True)
        self.run_all(self.RULES + self.RULES_V6)
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            53                         ALLOW       Anywhere
            23/tcp                     ALLOW       Anywhere
            25/tcp                     ALLOW       Anywhere
            80/tcp                     DENY        Anywhere
            192.168.0.1 25/tcp         DENY        10.0.0.0/8
            Anywhere                   ALLOW       10.0.0.0/8
            514/udp                    DENY        1.2.3.4
            1.2.3.4 5469/udp           ALLOW       1.2.3.5 5469/udp
            13/tcp                     LIMIT       Anywhere
            113                        REJECT      Anywhere
            115/udp                    REJECT      Anywhere
            53 (v6)                    ALLOW       Anywhere (v6)
            23/tcp (v6)                ALLOW       Anywhere (v6)
            25/tcp (v6)                ALLOW       Anywhere (v6)
            80/tcp (v6)                DENY        Anywhere (v6)
            113 (v6)                   REJECT      Anywhere (v6)
            115/udp (v6)               REJECT      Anywhere (v6)
            25/tcp                     DENY        2001:db8::/32
            2001:db8:3:4:5:6:7:8       DENY        2001:db8::/32 26
            """,
        )
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] 53                         ALLOW IN    Anywhere
            [ 2] 23/tcp                     ALLOW IN    Anywhere
            [ 3] 25/tcp                     ALLOW IN    Anywhere
            [ 4] 80/tcp                     DENY IN     Anywhere
            [ 5] 192.168.0.1 25/tcp         DENY IN     10.0.0.0/8
            [ 6] Anywhere                   ALLOW IN    10.0.0.0/8
            [ 7] 514/udp                    DENY IN     1.2.3.4
            [ 8] 1.2.3.4 5469/udp           ALLOW IN    1.2.3.5 5469/udp
            [ 9] 13/tcp                     LIMIT IN    Anywhere
            [10] 113                        REJECT IN   Anywhere
            [11] 115/udp                    REJECT IN   Anywhere
            [12] 53 (v6)                    ALLOW IN    Anywhere (v6)
            [13] 23/tcp (v6)                ALLOW IN    Anywhere (v6)
            [14] 25/tcp (v6)                ALLOW IN    Anywhere (v6)
            [15] 80/tcp (v6)                DENY IN     Anywhere (v6)
            [16] 113 (v6)                   REJECT IN   Anywhere (v6)
            [17] 115/udp (v6)               REJECT IN   Anywhere (v6)
            [18] 25/tcp                     DENY IN     2001:db8::/32
            [19] 2001:db8:3:4:5:6:7:8       DENY IN     2001:db8::/32 26
            """,
        )
        self.delete_all(self.RULES + self.RULES_V6)
        self.assert_status("", "Status: active")

    def test_protocol_without_port(self):
        # tests/root/bugs: the protocol is shown when there is no port
        self.enable(ipv6=True)
        self.run_all(
            [
                "allow to any from any",
                "allow proto tcp to any from any",
                "allow to 192.168.1.1",
                "allow proto udp from 192.168.1.1 to any",
                "allow from 192.168.1.1 to 192.168.1.2",
                "allow proto udp from 192.168.1.1 to 192.168.1.2",
            ]
        )
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            Anywhere                   ALLOW       Anywhere
            Anywhere/tcp               ALLOW       Anywhere/tcp
            192.168.1.1                ALLOW       Anywhere
            Anywhere                   ALLOW       192.168.1.1/udp
            192.168.1.2                ALLOW       192.168.1.1
            192.168.1.2/udp            ALLOW       192.168.1.1/udp
            Anywhere (v6)              ALLOW       Anywhere (v6)
            Anywhere/tcp (v6)          ALLOW       Anywhere/tcp (v6)
            """,
        )

    def _interface_rules(self, direction):
        # tests/root/live 'Testing interfaces'
        return [
            x % direction
            for x in (
                "allow %s on eth1",
                "reject %s on eth1 to 192.168.0.1 port 13",
                "limit %s on eth1 from 10.0.0.1 port 80",
                "allow %s on eth1 to 192.168.0.1 from 10.0.0.1",
                "deny %s on eth1 to 192.168.0.1 port 13 from 10.0.0.1",
                "reject %s on eth1 to 192.168.0.1 from 10.0.0.1 port 80",
                "limit %s on eth1 to 192.168.0.1 port 13 from 10.0.0.1 port 80",
                "allow %s on eth0 log",
                "allow %s on eth0 log from 192.168.0.1 to 10.0.0.1 port 24 proto tcp",
                "deny %s on eth0 log-all from 192.168.0.1 to 10.0.0.1 port 25 proto tcp",
                "allow %s on eth0 to any app Samba",
            )
        ]

    def test_interfaces_in(self):
        # An incoming interface is reported with the destination ('To').
        self.enable(ipv6=True)
        rules = self._interface_rules("in")
        self.run_all(rules)
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] Anywhere on eth1           ALLOW IN    Anywhere
            [ 2] 192.168.0.1 13 on eth1     REJECT IN   Anywhere
            [ 3] Anywhere on eth1           LIMIT IN    10.0.0.1 80
            [ 4] 192.168.0.1 on eth1        ALLOW IN    10.0.0.1
            [ 5] 192.168.0.1 13 on eth1     DENY IN     10.0.0.1
            [ 6] 192.168.0.1 on eth1        REJECT IN   10.0.0.1 80
            [ 7] 192.168.0.1 13 on eth1     LIMIT IN    10.0.0.1 80
            [ 8] Anywhere on eth0           ALLOW IN    Anywhere                   (log)
            [ 9] 10.0.0.1 24/tcp on eth0    ALLOW IN    192.168.0.1                (log)
            [10] 10.0.0.1 25/tcp on eth0    DENY IN     192.168.0.1                (log-all)
            [11] Samba on eth0              ALLOW IN    Anywhere
            [12] Anywhere (v6) on eth1      ALLOW IN    Anywhere (v6)
            [13] Anywhere (v6) on eth0      ALLOW IN    Anywhere (v6)              (log)
            [14] Samba (v6) on eth0         ALLOW IN    Anywhere (v6)
            """,
        )
        # The plain report does not show 'IN'.
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            Anywhere on eth1           ALLOW       Anywhere
            192.168.0.1 13 on eth1     REJECT      Anywhere
            Anywhere on eth1           LIMIT       10.0.0.1 80
            192.168.0.1 on eth1        ALLOW       10.0.0.1
            192.168.0.1 13 on eth1     DENY        10.0.0.1
            192.168.0.1 on eth1        REJECT      10.0.0.1 80
            192.168.0.1 13 on eth1     LIMIT       10.0.0.1 80
            Anywhere on eth0           ALLOW       Anywhere                   (log)
            10.0.0.1 24/tcp on eth0    ALLOW       192.168.0.1                (log)
            10.0.0.1 25/tcp on eth0    DENY        192.168.0.1                (log-all)
            Samba on eth0              ALLOW       Anywhere
            Anywhere (v6) on eth1      ALLOW       Anywhere (v6)
            Anywhere (v6) on eth0      ALLOW       Anywhere (v6)              (log)
            Samba (v6) on eth0         ALLOW       Anywhere (v6)
            """,
        )
        self.delete_all(rules)
        self.assert_status("", "Status: active")

    def test_interfaces_out(self):
        # An outgoing interface is reported with the source ('From'). The
        # numbered report also marks outgoing rules with '(out)'.
        self.enable(ipv6=True)
        rules = self._interface_rules("out")
        self.run_all(rules)
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] Anywhere                   ALLOW OUT   Anywhere on eth1           (out)
            [ 2] 192.168.0.1 13             REJECT OUT  Anywhere on eth1           (out)
            [ 3] Anywhere                   LIMIT OUT   10.0.0.1 80 on eth1        (out)
            [ 4] 192.168.0.1                ALLOW OUT   10.0.0.1 on eth1           (out)
            [ 5] 192.168.0.1 13             DENY OUT    10.0.0.1 on eth1           (out)
            [ 6] 192.168.0.1                REJECT OUT  10.0.0.1 80 on eth1        (out)
            [ 7] 192.168.0.1 13             LIMIT OUT   10.0.0.1 80 on eth1        (out)
            [ 8] Anywhere                   ALLOW OUT   Anywhere on eth0           (log, out)
            [ 9] 10.0.0.1 24/tcp            ALLOW OUT   192.168.0.1 on eth0        (log, out)
            [10] 10.0.0.1 25/tcp            DENY OUT    192.168.0.1 on eth0        (log-all, out)
            [11] Samba                      ALLOW OUT   Anywhere on eth0           (out)
            [12] Anywhere (v6)              ALLOW OUT   Anywhere (v6) on eth1      (out)
            [13] Anywhere (v6)              ALLOW OUT   Anywhere (v6) on eth0      (log, out)
            [14] Samba (v6)                 ALLOW OUT   Anywhere (v6) on eth0      (out)
            """,
        )
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            Anywhere                   ALLOW OUT   Anywhere on eth1
            192.168.0.1 13             REJECT OUT  Anywhere on eth1
            Anywhere                   LIMIT OUT   10.0.0.1 80 on eth1
            192.168.0.1                ALLOW OUT   10.0.0.1 on eth1
            192.168.0.1 13             DENY OUT    10.0.0.1 on eth1
            192.168.0.1                REJECT OUT  10.0.0.1 80 on eth1
            192.168.0.1 13             LIMIT OUT   10.0.0.1 80 on eth1
            Anywhere                   ALLOW OUT   Anywhere on eth0           (log)
            10.0.0.1 24/tcp            ALLOW OUT   192.168.0.1 on eth0        (log)
            10.0.0.1 25/tcp            DENY OUT    192.168.0.1 on eth0        (log-all)
            Samba                      ALLOW OUT   Anywhere on eth0
            Anywhere (v6)              ALLOW OUT   Anywhere (v6) on eth1
            Anywhere (v6)              ALLOW OUT   Anywhere (v6) on eth0      (log)
            Samba (v6)                 ALLOW OUT   Anywhere (v6) on eth0
            """,
        )
        self.delete_all(rules)
        self.assert_status("", "Status: active")

    def test_incoming_and_outgoing_are_separated(self):
        # The plain report lists the incoming rules, then a blank line, then
        # the outgoing rules, whatever the order they were added in. The
        # numbered report keeps the order of the rules files.
        self.enable()
        self.run_all(["allow out 25/tcp", "allow 22/tcp", "deny out 53", "deny 80"])
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            22/tcp                     ALLOW       Anywhere
            80                         DENY        Anywhere

            25/tcp                     ALLOW OUT   Anywhere
            53                         DENY OUT    Anywhere
            """,
        )
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] 25/tcp                     ALLOW OUT   Anywhere                   (out)
            [ 2] 22/tcp                     ALLOW IN    Anywhere
            [ 3] 53                         DENY OUT    Anywhere                   (out)
            [ 4] 80                         DENY IN     Anywhere
            """,
        )

    def test_insert_is_reported_in_position(self):
        # tests/root/bugs (LP: #344971) and tests/root/live: the numbers in
        # 'status numbered' are the positions 'insert' and 'delete NUM' use.
        self.enable(ipv6=True)
        self.run_all(["allow 3", "allow 4", "insert 1 allow 1", "insert 2 allow 2"])
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] 1                          ALLOW IN    Anywhere
            [ 2] 2                          ALLOW IN    Anywhere
            [ 3] 3                          ALLOW IN    Anywhere
            [ 4] 4                          ALLOW IN    Anywhere
            [ 5] 1 (v6)                     ALLOW IN    Anywhere (v6)
            [ 6] 2 (v6)                     ALLOW IN    Anywhere (v6)
            [ 7] 3 (v6)                     ALLOW IN    Anywhere (v6)
            [ 8] 4 (v6)                     ALLOW IN    Anywhere (v6)
            """,
        )
        # 6 is the v6 copy of port 2 and 2 is the v4 one
        self.assert_ok("--force", "delete", "6")
        self.assert_ok("--force", "delete", "2")
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] 1                          ALLOW IN    Anywhere
            [ 2] 3                          ALLOW IN    Anywhere
            [ 3] 4                          ALLOW IN    Anywhere
            [ 4] 1 (v6)                     ALLOW IN    Anywhere (v6)
            [ 5] 3 (v6)                     ALLOW IN    Anywhere (v6)
            [ 6] 4 (v6)                     ALLOW IN    Anywhere (v6)
            """,
        )

    def test_insert_application_rule_is_reported_in_position(self):
        # tests/root/live: a rule inserted in the v4 rules goes in the v6
        # rules before the v6 copy of the rule that was at that position.
        self.enable(ipv6=True)
        self.run_all(self._interface_rules("in"))
        self.assert_ok(*shlex.split("insert 8 allow in on eth2 to any app Samba"))
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] Anywhere on eth1           ALLOW IN    Anywhere
            [ 2] 192.168.0.1 13 on eth1     REJECT IN   Anywhere
            [ 3] Anywhere on eth1           LIMIT IN    10.0.0.1 80
            [ 4] 192.168.0.1 on eth1        ALLOW IN    10.0.0.1
            [ 5] 192.168.0.1 13 on eth1     DENY IN     10.0.0.1
            [ 6] 192.168.0.1 on eth1        REJECT IN   10.0.0.1 80
            [ 7] 192.168.0.1 13 on eth1     LIMIT IN    10.0.0.1 80
            [ 8] Samba on eth2              ALLOW IN    Anywhere
            [ 9] Anywhere on eth0           ALLOW IN    Anywhere                   (log)
            [10] 10.0.0.1 24/tcp on eth0    ALLOW IN    192.168.0.1                (log)
            [11] 10.0.0.1 25/tcp on eth0    DENY IN     192.168.0.1                (log-all)
            [12] Samba on eth0              ALLOW IN    Anywhere
            [13] Anywhere (v6) on eth1      ALLOW IN    Anywhere (v6)
            [14] Samba (v6) on eth2         ALLOW IN    Anywhere (v6)
            [15] Anywhere (v6) on eth0      ALLOW IN    Anywhere (v6)              (log)
            [16] Samba (v6) on eth0         ALLOW IN    Anywhere (v6)
            """,
        )

    def test_comments(self):
        self.enable(ipv6=True)
        self.run_all(
            [
                "allow 22/tcp comment 'SSH port'",
                "deny out log to 1.2.3.4 port 25 proto tcp comment 'no smtp'",
                "route allow in on eth0 out on eth1 comment 'to the dmz'",
            ]
        )
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            22/tcp                     ALLOW       Anywhere                   # SSH port
            22/tcp (v6)                ALLOW       Anywhere (v6)              # SSH port

            1.2.3.4 25/tcp             DENY OUT    Anywhere                   (log) # no smtp

            Anywhere on eth1           ALLOW FWD   Anywhere on eth0           # to the dmz
            Anywhere (v6) on eth1      ALLOW FWD   Anywhere (v6) on eth0      # to the dmz
            """,
        )
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] 22/tcp                     ALLOW IN    Anywhere                   # SSH port
            [ 2] 1.2.3.4 25/tcp             DENY OUT    Anywhere                   (log, out) # no smtp
            [ 3] Anywhere on eth1           ALLOW FWD   Anywhere on eth0           # to the dmz
            [ 4] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # SSH port
            [ 5] Anywhere (v6) on eth1      ALLOW FWD   Anywhere (v6) on eth0      # to the dmz
            """,
        )


class StatusRouteTests(StatusTestCase):
    """The report for route rules (tests/root/live_route)."""

    RULES = ["route " + x for x in StatusTests.RULES]
    RULES_V6 = ["route " + x for x in StatusTests.RULES_V6]

    def test_route_rules(self):
        self.enable()
        self.run_all(self.RULES)
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            53                         ALLOW FWD   Anywhere
            23/tcp                     ALLOW FWD   Anywhere
            25/tcp                     ALLOW FWD   Anywhere
            80/tcp                     DENY FWD    Anywhere
            192.168.0.1 25/tcp         DENY FWD    10.0.0.0/8
            Anywhere                   ALLOW FWD   10.0.0.0/8
            514/udp                    DENY FWD    1.2.3.4
            1.2.3.4 5469/udp           ALLOW FWD   1.2.3.5 5469/udp
            13/tcp                     LIMIT FWD   Anywhere
            113                        REJECT FWD  Anywhere
            115/udp                    REJECT FWD  Anywhere
            """,
        )
        self.delete_all(self.RULES)
        self.assert_status("", "Status: active")

    def test_route_rules_ipv6(self):
        self.enable(ipv6=True)
        self.run_all(self.RULES + self.RULES_V6)
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] 53                         ALLOW FWD   Anywhere
            [ 2] 23/tcp                     ALLOW FWD   Anywhere
            [ 3] 25/tcp                     ALLOW FWD   Anywhere
            [ 4] 80/tcp                     DENY FWD    Anywhere
            [ 5] 192.168.0.1 25/tcp         DENY FWD    10.0.0.0/8
            [ 6] Anywhere                   ALLOW FWD   10.0.0.0/8
            [ 7] 514/udp                    DENY FWD    1.2.3.4
            [ 8] 1.2.3.4 5469/udp           ALLOW FWD   1.2.3.5 5469/udp
            [ 9] 13/tcp                     LIMIT FWD   Anywhere
            [10] 113                        REJECT FWD  Anywhere
            [11] 115/udp                    REJECT FWD  Anywhere
            [12] 53 (v6)                    ALLOW FWD   Anywhere (v6)
            [13] 23/tcp (v6)                ALLOW FWD   Anywhere (v6)
            [14] 25/tcp (v6)                ALLOW FWD   Anywhere (v6)
            [15] 80/tcp (v6)                DENY FWD    Anywhere (v6)
            [16] 113 (v6)                   REJECT FWD  Anywhere (v6)
            [17] 115/udp (v6)               REJECT FWD  Anywhere (v6)
            [18] 25/tcp                     DENY FWD    2001:db8::/32
            [19] 2001:db8:3:4:5:6:7:8       DENY FWD    2001:db8::/32 26
            """,
        )
        self.delete_all(self.RULES + self.RULES_V6)
        self.assert_status("", "Status: active")

    def _interface_rules(self, direction):
        # tests/root/live_route 'Testing interfaces'
        return [
            x % direction
            for x in (
                "route allow %s on fake0",
                "route reject %s on fake0 to 192.168.0.1 port 13",
                "route limit %s on fake0 from 10.0.0.1 port 80",
                "route allow %s on fake0 to 192.168.0.1 from 10.0.0.1",
                "route deny %s on fake0 to 192.168.0.1 port 13 from 10.0.0.1",
                "route reject %s on fake0 to 192.168.0.1 from 10.0.0.1 port 80",
                "route limit %s on fake0 to 192.168.0.1 port 13 from 10.0.0.1 port 80",
                "route allow %s on fake2 log",
                "route allow %s on fake0 log from 192.168.0.1 to 10.0.0.1 port 24"
                " proto tcp",
                "route deny %s on fake0 log-all from 192.168.0.1 to 10.0.0.1 port 25"
                " proto tcp",
                "route allow %s on fake0 to any app Samba",
            )
        ] + [
            # these give both interfaces
            "route allow in on fake0 out on fake1 from 192.168.0.1 port 25"
            " to 10.0.0.1 port 25 proto tcp",
            "route allow in on fake0 out on fake2",
        ]

    def test_route_interfaces_in(self):
        # For a route rule the report follows the packet: the incoming
        # interface is with the source ('From') and the outgoing interface
        # with the destination ('To'), the opposite of a non-route rule.
        self.enable(ipv6=True)
        rules = self._interface_rules("in")
        self.run_all(rules)
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] Anywhere                   ALLOW FWD   Anywhere on fake0
            [ 2] 192.168.0.1 13             REJECT FWD  Anywhere on fake0
            [ 3] Anywhere                   LIMIT FWD   10.0.0.1 80 on fake0
            [ 4] 192.168.0.1                ALLOW FWD   10.0.0.1 on fake0
            [ 5] 192.168.0.1 13             DENY FWD    10.0.0.1 on fake0
            [ 6] 192.168.0.1                REJECT FWD  10.0.0.1 80 on fake0
            [ 7] 192.168.0.1 13             LIMIT FWD   10.0.0.1 80 on fake0
            [ 8] Anywhere                   ALLOW FWD   Anywhere on fake2          (log)
            [ 9] 10.0.0.1 24/tcp            ALLOW FWD   192.168.0.1 on fake0       (log)
            [10] 10.0.0.1 25/tcp            DENY FWD    192.168.0.1 on fake0       (log-all)
            [11] Samba                      ALLOW FWD   Anywhere on fake0
            [12] 10.0.0.1 25/tcp on fake1   ALLOW FWD   192.168.0.1 25/tcp on fake0
            [13] Anywhere on fake2          ALLOW FWD   Anywhere on fake0
            [14] Anywhere (v6)              ALLOW FWD   Anywhere (v6) on fake0
            [15] Anywhere (v6)              ALLOW FWD   Anywhere (v6) on fake2     (log)
            [16] Samba (v6)                 ALLOW FWD   Anywhere (v6) on fake0
            [17] Anywhere (v6) on fake2     ALLOW FWD   Anywhere (v6) on fake0
            """,
        )
        self.delete_all(rules)
        self.assert_status("", "Status: active")

    def test_route_interfaces_out(self):
        self.enable(ipv6=True)
        rules = self._interface_rules("out")
        self.run_all(rules)
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] Anywhere on fake0          ALLOW FWD   Anywhere                   (out)
            [ 2] 192.168.0.1 13 on fake0    REJECT FWD  Anywhere                   (out)
            [ 3] Anywhere on fake0          LIMIT FWD   10.0.0.1 80                (out)
            [ 4] 192.168.0.1 on fake0       ALLOW FWD   10.0.0.1                   (out)
            [ 5] 192.168.0.1 13 on fake0    DENY FWD    10.0.0.1                   (out)
            [ 6] 192.168.0.1 on fake0       REJECT FWD  10.0.0.1 80                (out)
            [ 7] 192.168.0.1 13 on fake0    LIMIT FWD   10.0.0.1 80                (out)
            [ 8] Anywhere on fake2          ALLOW FWD   Anywhere                   (log, out)
            [ 9] 10.0.0.1 24/tcp on fake0   ALLOW FWD   192.168.0.1                (log, out)
            [10] 10.0.0.1 25/tcp on fake0   DENY FWD    192.168.0.1                (log-all, out)
            [11] Samba on fake0             ALLOW FWD   Anywhere                   (out)
            [12] 10.0.0.1 25/tcp on fake1   ALLOW FWD   192.168.0.1 25/tcp on fake0
            [13] Anywhere on fake2          ALLOW FWD   Anywhere on fake0
            [14] Anywhere (v6) on fake0     ALLOW FWD   Anywhere (v6)              (out)
            [15] Anywhere (v6) on fake2     ALLOW FWD   Anywhere (v6)              (log, out)
            [16] Samba (v6) on fake0        ALLOW FWD   Anywhere (v6)              (out)
            [17] Anywhere (v6) on fake2     ALLOW FWD   Anywhere (v6) on fake0
            """,
        )
        rules.append("route insert 8 allow out on fake2 to any app Samba")
        self.run_all(rules[-1:])
        self.assert_status(
            "numbered",
            """
            Status: active

                 To                         Action      From
                 --                         ------      ----
            [ 1] Anywhere on fake0          ALLOW FWD   Anywhere                   (out)
            [ 2] 192.168.0.1 13 on fake0    REJECT FWD  Anywhere                   (out)
            [ 3] Anywhere on fake0          LIMIT FWD   10.0.0.1 80                (out)
            [ 4] 192.168.0.1 on fake0       ALLOW FWD   10.0.0.1                   (out)
            [ 5] 192.168.0.1 13 on fake0    DENY FWD    10.0.0.1                   (out)
            [ 6] 192.168.0.1 on fake0       REJECT FWD  10.0.0.1 80                (out)
            [ 7] 192.168.0.1 13 on fake0    LIMIT FWD   10.0.0.1 80                (out)
            [ 8] Samba on fake2             ALLOW FWD   Anywhere                   (out)
            [ 9] Anywhere on fake2          ALLOW FWD   Anywhere                   (log, out)
            [10] 10.0.0.1 24/tcp on fake0   ALLOW FWD   192.168.0.1                (log, out)
            [11] 10.0.0.1 25/tcp on fake0   DENY FWD    192.168.0.1                (log-all, out)
            [12] Samba on fake0             ALLOW FWD   Anywhere                   (out)
            [13] 10.0.0.1 25/tcp on fake1   ALLOW FWD   192.168.0.1 25/tcp on fake0
            [14] Anywhere on fake2          ALLOW FWD   Anywhere on fake0
            [15] Anywhere (v6) on fake0     ALLOW FWD   Anywhere (v6)              (out)
            [16] Samba (v6) on fake2        ALLOW FWD   Anywhere (v6)              (out)
            [17] Anywhere (v6) on fake2     ALLOW FWD   Anywhere (v6)              (log, out)
            [18] Samba (v6) on fake0        ALLOW FWD   Anywhere (v6)              (out)
            [19] Anywhere (v6) on fake2     ALLOW FWD   Anywhere (v6) on fake0
            """,
        )
        self.delete_all(rules)
        self.assert_status("", "Status: active")

    def test_route_rules_are_listed_last(self):
        # The plain report lists incoming, then outgoing, then route rules.
        self.enable()
        self.run_all(
            ["route allow 80/tcp", "allow out 25/tcp", "allow 22/tcp", "route deny 23"]
        )
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            22/tcp                     ALLOW       Anywhere

            25/tcp                     ALLOW OUT   Anywhere

            80/tcp                     ALLOW FWD   Anywhere
            23                         DENY FWD    Anywhere
            """,
        )
        self.delete_all(["allow 22/tcp"])
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            25/tcp                     ALLOW OUT   Anywhere
            80/tcp                     ALLOW FWD   Anywhere
            23                         DENY FWD    Anywhere
            """,
        )


class StatusAppTests(StatusTestCase):
    """The report for application rules (tests/root/live_apps). The plain
    report gives the profile name and 'verbose' gives its ports as well."""

    def _app_rules(self, addr):
        return ["allow Apache"] + [
            x % {"loc": loc}
            for loc in ("any", addr)
            for x in (
                "allow to %(loc)s app Samba",
                "allow from %(loc)s app Samba",
                "allow to %(loc)s app Samba from %(loc)s app Bind9",
                "allow to %(loc)s app Samba from %(loc)s port 13",
                "allow to %(loc)s app Apache from %(loc)s port 88",
            )
        ]

    def test_apps(self):
        self.enable()
        rules = self._app_rules("192.168.2.0/24")
        self.run_all(rules)
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            Apache                     ALLOW       Anywhere
            Samba                      ALLOW       Anywhere
            Anywhere                   ALLOW       Samba
            Samba                      ALLOW       Bind9
            Samba                      ALLOW       13
            Apache                     ALLOW       88
            192.168.2.0/24 Samba       ALLOW       Anywhere
            Anywhere                   ALLOW       192.168.2.0/24 Samba
            192.168.2.0/24 Samba       ALLOW       192.168.2.0/24 Bind9
            192.168.2.0/24 Samba       ALLOW       192.168.2.0/24 13
            192.168.2.0/24 Apache      ALLOW       192.168.2.0/24 88
            """,
        )
        self.assert_status(
            "verbose",
            """
            Status: active
            Logging: on (low)
            Default: deny (incoming), allow (outgoing), disabled (routed)
            New profiles: skip

            To                         Action      From
            --                         ------      ----
            80/tcp (Apache)            ALLOW IN    Anywhere
            137,138/udp (Samba)        ALLOW IN    Anywhere
            139,445/tcp (Samba)        ALLOW IN    Anywhere
            Anywhere                   ALLOW IN    137,138/udp (Samba)
            Anywhere                   ALLOW IN    139,445/tcp (Samba)
            137,138/udp (Samba)        ALLOW IN    53/udp (Bind9)
            139,445/tcp (Samba)        ALLOW IN    53/tcp (Bind9)
            137,138/udp (Samba)        ALLOW IN    13/udp
            139,445/tcp (Samba)        ALLOW IN    13/tcp
            80/tcp (Apache)            ALLOW IN    88/tcp
            192.168.2.0/24 137,138/udp (Samba) ALLOW IN    Anywhere
            192.168.2.0/24 139,445/tcp (Samba) ALLOW IN    Anywhere
            Anywhere                   ALLOW IN    192.168.2.0/24 137,138/udp (Samba)
            Anywhere                   ALLOW IN    192.168.2.0/24 139,445/tcp (Samba)
            192.168.2.0/24 137,138/udp (Samba) ALLOW IN    192.168.2.0/24 53/udp (Bind9)
            192.168.2.0/24 139,445/tcp (Samba) ALLOW IN    192.168.2.0/24 53/tcp (Bind9)
            192.168.2.0/24 137,138/udp (Samba) ALLOW IN    192.168.2.0/24 13/udp
            192.168.2.0/24 139,445/tcp (Samba) ALLOW IN    192.168.2.0/24 13/tcp
            192.168.2.0/24 80/tcp (Apache) ALLOW IN    192.168.2.0/24 88/tcp
            """,
        )
        self.delete_all(rules)
        self.assert_status("", "Status: active")

    def test_apps_ipv6(self):
        self.enable(ipv6=True)
        rules = self._app_rules("2001:db8::/32")
        self.run_all(rules)
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            Apache                     ALLOW       Anywhere
            Samba                      ALLOW       Anywhere
            Anywhere                   ALLOW       Samba
            Samba                      ALLOW       Bind9
            Samba                      ALLOW       13
            Apache                     ALLOW       88
            Apache (v6)                ALLOW       Anywhere (v6)
            Samba (v6)                 ALLOW       Anywhere (v6)
            Anywhere (v6)              ALLOW       Samba (v6)
            Samba (v6)                 ALLOW       Bind9 (v6)
            Samba (v6)                 ALLOW       13 (v6)
            Apache (v6)                ALLOW       88 (v6)
            2001:db8::/32 Samba        ALLOW       Anywhere (v6)
            Anywhere (v6)              ALLOW       2001:db8::/32 Samba
            2001:db8::/32 Samba        ALLOW       2001:db8::/32 Bind9
            2001:db8::/32 Samba        ALLOW       2001:db8::/32 13
            2001:db8::/32 Apache       ALLOW       2001:db8::/32 88
            """,
        )
        self.assert_status(
            "verbose",
            """
            Status: active
            Logging: on (low)
            Default: deny (incoming), allow (outgoing), disabled (routed)
            New profiles: skip

            To                         Action      From
            --                         ------      ----
            80/tcp (Apache)            ALLOW IN    Anywhere
            137,138/udp (Samba)        ALLOW IN    Anywhere
            139,445/tcp (Samba)        ALLOW IN    Anywhere
            Anywhere                   ALLOW IN    137,138/udp (Samba)
            Anywhere                   ALLOW IN    139,445/tcp (Samba)
            137,138/udp (Samba)        ALLOW IN    53/udp (Bind9)
            139,445/tcp (Samba)        ALLOW IN    53/tcp (Bind9)
            137,138/udp (Samba)        ALLOW IN    13/udp
            139,445/tcp (Samba)        ALLOW IN    13/tcp
            80/tcp (Apache)            ALLOW IN    88/tcp
            80/tcp (Apache (v6))       ALLOW IN    Anywhere (v6)
            137,138/udp (Samba (v6))   ALLOW IN    Anywhere (v6)
            139,445/tcp (Samba (v6))   ALLOW IN    Anywhere (v6)
            Anywhere (v6)              ALLOW IN    137,138/udp (Samba (v6))
            Anywhere (v6)              ALLOW IN    139,445/tcp (Samba (v6))
            137,138/udp (Samba (v6))   ALLOW IN    53/udp (Bind9 (v6))
            139,445/tcp (Samba (v6))   ALLOW IN    53/tcp (Bind9 (v6))
            137,138/udp (Samba (v6))   ALLOW IN    13/udp (v6)
            139,445/tcp (Samba (v6))   ALLOW IN    13/tcp (v6)
            80/tcp (Apache (v6))       ALLOW IN    88/tcp (v6)
            2001:db8::/32 137,138/udp (Samba) ALLOW IN    Anywhere (v6)
            2001:db8::/32 139,445/tcp (Samba) ALLOW IN    Anywhere (v6)
            Anywhere (v6)              ALLOW IN    2001:db8::/32 137,138/udp (Samba)
            Anywhere (v6)              ALLOW IN    2001:db8::/32 139,445/tcp (Samba)
            2001:db8::/32 137,138/udp (Samba) ALLOW IN    2001:db8::/32 53/udp (Bind9)
            2001:db8::/32 139,445/tcp (Samba) ALLOW IN    2001:db8::/32 53/tcp (Bind9)
            2001:db8::/32 137,138/udp (Samba) ALLOW IN    2001:db8::/32 13/udp
            2001:db8::/32 139,445/tcp (Samba) ALLOW IN    2001:db8::/32 13/tcp
            2001:db8::/32 80/tcp (Apache) ALLOW IN    2001:db8::/32 88/tcp
            """,
        )
        self.delete_all(rules)
        self.assert_status("", "Status: active")

    def test_apps_after_profile_update(self):
        # 'app update' gives the existing rules the new ports of the profile
        self.enable(ipv6=True)
        self.run_all(["allow Apache", "allow from 2001:db8::/32 to any app Samba"])
        for name, old, new in (("samba", "137", "9999"), ("apache", "80", "8888")):
            path = self.app_profile_path(name)
            self.write_file(path, self.read(path).replace(old, new))
        self.run_all(["app update Apache", "app update Samba"])
        self.assert_status(
            "verbose",
            """
            Status: active
            Logging: on (low)
            Default: deny (incoming), allow (outgoing), disabled (routed)
            New profiles: skip

            To                         Action      From
            --                         ------      ----
            8888/tcp (Apache)          ALLOW IN    Anywhere
            8888/tcp (Apache (v6))     ALLOW IN    Anywhere (v6)
            138,9999/udp (Samba (v6))  ALLOW IN    2001:db8::/32
            139,445/tcp (Samba (v6))   ALLOW IN    2001:db8::/32
            """,
        )
        self.assertIn("--dport 8888 ", self.read(self.user_rules))
        self.assertIn("--dports 138,9999 ", self.read(self.user6_rules))

    def test_app_update_add_new(self):
        # 'app update --add-new' adds a rule with the default application
        # policy, which 'verbose' also reports ('New profiles')
        self.enable()
        self.run_all(
            [
                "app update Bind9",
                "app default allow",
                "app update --add-new Apache",
                "app default deny",
                "app update --add-new Samba",
            ]
        )
        self.assert_status(
            "verbose",
            """
            Status: active
            Logging: on (low)
            Default: deny (incoming), allow (outgoing), disabled (routed)
            New profiles: deny

            To                         Action      From
            --                         ------      ----
            80/tcp (Apache)            ALLOW IN    Anywhere
            137,138/udp (Samba)        DENY IN     Anywhere
            139,445/tcp (Samba)        DENY IN     Anywhere
            """,
        )
        self.run_all(["app default skip", "app update --add-new Bind9"])
        self.assert_status(
            "verbose",
            """
            Status: active
            Logging: on (low)
            Default: deny (incoming), allow (outgoing), disabled (routed)
            New profiles: skip

            To                         Action      From
            --                         ------      ----
            80/tcp (Apache)            ALLOW IN    Anywhere
            137,138/udp (Samba)        DENY IN     Anywhere
            139,445/tcp (Samba)        DENY IN     Anywhere
            """,
        )

    def test_app_names(self):
        # An exact match of the profile name wins. Otherwise the name is not
        # case sensitive and the report uses the name of the profile.
        for name, port in (("Runtest2", "23"), ("RunTest2", "24"), ("runtest", "26")):
            self.add_profile(
                name,
                "[%s]\ntitle=runtest title\ndescription=runtest description\n"
                "ports=%s/tcp\n" % (name, port),
            )
        self.enable()
        self.run_all(["allow RunTest2", "deny RunTest"])
        self.assert_status(
            "verbose",
            """
            Status: active
            Logging: on (low)
            Default: deny (incoming), allow (outgoing), disabled (routed)
            New profiles: skip

            To                         Action      From
            --                         ------      ----
            24/tcp (RunTest2)          ALLOW IN    Anywhere
            26/tcp (runtest)           DENY IN     Anywhere
            """,
        )
        self.run_all(["delete deny RUNTESt"])
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            RunTest2                   ALLOW       Anywhere
            """,
        )

    def test_app_reject_and_route(self):
        self.enable(ipv6=True)
        self.run_all(
            [
                "reject to any from any app Samba",
                "reject Samba",
                "allow out on eth0 to any app Samba",
                "route allow in on fake0 to any app Samba",
            ]
        )
        self.assert_status(
            "verbose",
            """
            Status: active
            Logging: on (low)
            Default: deny (incoming), allow (outgoing), disabled (routed)
            New profiles: skip

            To                         Action      From
            --                         ------      ----
            Anywhere                   REJECT IN   137,138/udp (Samba)
            Anywhere                   REJECT IN   139,445/tcp (Samba)
            137,138/udp (Samba)        REJECT IN   Anywhere
            139,445/tcp (Samba)        REJECT IN   Anywhere
            Anywhere (v6)              REJECT IN   137,138/udp (Samba (v6))
            Anywhere (v6)              REJECT IN   139,445/tcp (Samba (v6))
            137,138/udp (Samba (v6))   REJECT IN   Anywhere (v6)
            139,445/tcp (Samba (v6))   REJECT IN   Anywhere (v6)

            137,138/udp (Samba)        ALLOW OUT   Anywhere on eth0
            139,445/tcp (Samba)        ALLOW OUT   Anywhere on eth0
            137,138/udp (Samba (v6))   ALLOW OUT   Anywhere (v6) on eth0
            139,445/tcp (Samba (v6))   ALLOW OUT   Anywhere (v6) on eth0

            137,138/udp (Samba)        ALLOW FWD   Anywhere on fake0
            139,445/tcp (Samba)        ALLOW FWD   Anywhere on fake0
            137,138/udp (Samba (v6))   ALLOW FWD   Anywhere (v6) on fake0
            139,445/tcp (Samba (v6))   ALLOW FWD   Anywhere (v6) on fake0
            """,
        )


class StatusVerboseTests(StatusTestCase):
    """The header of 'status verbose'. Changing a default policy restarts an
    enabled firewall with ufw-init, which needs root, so those tests leave it
    disabled: the fake iptables says the chains are there either way."""

    def _header(self):
        return self.status("verbose")[:4]

    def test_logging(self):
        self.enable()
        for level, expected in (
            ("off", "Logging: off"),
            ("on", "Logging: on (low)"),
            ("medium", "Logging: on (medium)"),
            ("high", "Logging: on (high)"),
            ("full", "Logging: on (full)"),
        ):
            self.assert_ok("logging", level)
            self.assertEqual(expected, self._header()[1])

    def test_default_policy(self):
        # tests/root/bugs (LP: #273278)
        self.assertEqual(
            "Default: deny (incoming), allow (outgoing), disabled (routed)",
            self._header()[2],
        )
        self.run_all(["default allow", "default reject outgoing"])
        self.assertEqual(
            "Default: allow (incoming), reject (outgoing), disabled (routed)",
            self._header()[2],
        )

    def test_default_routed_policy(self):
        # The routed policy is only reported when the host forwards packets.
        self.set_forwarding(True)
        self.assertEqual(
            "Default: deny (incoming), allow (outgoing), deny (routed)",
            self._header()[2],
        )
        for policy in ("allow", "reject"):
            self.assert_ok("default", policy, "routed")
            self.assertEqual(
                "Default: deny (incoming), allow (outgoing), %s (routed)" % policy,
                self._header()[2],
            )

    def test_application_policy(self):
        self.enable()
        for policy in ("allow", "deny", "reject", "skip"):
            self.assert_ok("app", "default", policy)
            self.assertEqual("New profiles: %s" % policy, self._header()[3])


class StatusLimitIPv6Tests(StatusTestCase):
    """Rate limiting for IPv6 (tests/root_kern/limit6).

    ufw only uses 'limit' for IPv6 when ip6tables has the 'recent' match. It
    finds that out from the running system, as root, so everywhere else in the
    testsuite the IPv6 limit rule is skipped. Pretend to have the capability,
    which is how ufw runs on current systems."""

    RULES = [
        "limit 22/tcp",
        "limit from any port 24 proto udp",
        "limit in on eth1 to any port 23",
    ]

    def pretend_ipv6_limit(self):
        # initcaps() is internal, but what it reports comes from the kernel
        # and there is no other way to say the capability is there.
        def initcaps(backend):
            backend.caps = {"limit": {"4": True, "6": True}}

        patcher = unittest.mock.patch.object(
            ufw.backend.UFWBackend, "initcaps", initcaps
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_limit(self):
        self.pretend_ipv6_limit()
        self.enable(ipv6=True)
        for c in self.RULES:
            out = self.assert_ok(*shlex.split(c))
            self.assertIn("Rule added (v6)", out)
            self.assertNotIn("Skipping", out)
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            22/tcp                     LIMIT       Anywhere
            Anywhere                   LIMIT       24/udp
            23 on eth1                 LIMIT       Anywhere
            22/tcp (v6)                LIMIT       Anywhere (v6)
            Anywhere (v6)              LIMIT       24/udp (v6)
            23 (v6) on eth1            LIMIT       Anywhere (v6)
            """,
        )
        rules6 = self.read(self.user6_rules)
        for expected in (
            "### tuple ### limit tcp 22 ::/0 any ::/0 in\n"
            "-A ufw6-user-input -p tcp --dport 22 -m conntrack --ctstate NEW"
            " -m recent --set\n"
            "-A ufw6-user-input -p tcp --dport 22 -m conntrack --ctstate NEW"
            " -m recent --update --seconds 30 --hitcount 6 -j ufw6-user-limit\n"
            "-A ufw6-user-input -p tcp --dport 22 -j ufw6-user-limit-accept\n",
            ":ufw6-user-limit - [0:0]\n:ufw6-user-limit-accept - [0:0]\n",
            "### RATE LIMITING ###\n"
            "-A ufw6-user-limit -m limit --limit 3/minute -j LOG"
            ' --log-prefix "[UFW LIMIT BLOCK] "\n'
            "-A ufw6-user-limit -j REJECT\n"
            "-A ufw6-user-limit-accept -j ACCEPT\n"
            "### END RATE LIMITING ###\n",
        ):
            self.assertIn(expected, rules6)

        self.delete_all(self.RULES)
        self.assert_status("", "Status: active")
        self.assertEqual(0, self.tuple_count(self.user6_rules))

    def test_limit_without_capability(self):
        # Without the capability the IPv6 rule is skipped and said to be.
        self.enable(ipv6=True)
        out = self.assert_ok("limit", "22/tcp")
        self.assertIn("Skipping unsupported IPv6 'limit' rule", out)
        self.assert_status(
            "",
            """
            Status: active

            To                         Action      From
            --                         ------      ----
            22/tcp                     LIMIT       Anywhere
            """,
        )
        self.assertNotIn("ufw6-user-limit", self.read(self.user6_rules))


def test_main():
    tests.functional.support.run_unittest(
        StatusTests,
        StatusRouteTests,
        StatusAppTests,
        StatusVerboseTests,
        StatusLimitIPv6Tests,
    )


if __name__ == "__main__":
    unittest.main()
