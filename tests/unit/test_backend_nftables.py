# This file is part of ufw, the test suite.
#
# Copyright 2026 Canonical Ltd.
#
# SPDX-License-Identifier: GPL-3.0-only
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

import unittest
import tests.unit.support
import ufw.backend_nftables
import ufw.common
from ufw.backend_nftables import (
    format_rule_nft,
    format_log_stmt,
    NFT_TABLE,
    NFT_FAMILY,
)
from ufw.common import UFWRule


class FormatRuleNftTestCase(unittest.TestCase):
    """Tests for format_rule_nft() rule translation."""

    def _rule(
        self,
        action,
        protocol="any",
        dport="any",
        dst="0.0.0.0/0",
        sport="any",
        src="0.0.0.0/0",
        direction="in",
        v6=False,
    ):
        r = UFWRule(action, protocol, dport, dst, sport, src, direction)
        r.set_v6(v6)
        return r

    def test_allow_tcp_dport(self):
        r = self._rule("allow", "tcp", "22")
        out = format_rule_nft(r)
        self.assertIn("meta l4proto tcp", out)
        self.assertIn("tcp dport 22", out)
        self.assertIn("accept", out)

    def test_deny_any(self):
        r = self._rule("deny")
        out = format_rule_nft(r)
        self.assertIn("drop", out)
        self.assertNotIn("accept", out)
        self.assertNotIn("reject", out)

    def test_reject_tcp(self):
        r = self._rule("reject", "tcp", "80")
        out = format_rule_nft(r)
        self.assertIn("reject with tcp reset", out)

    def test_reject_udp(self):
        r = self._rule("reject", "udp", "53")
        out = format_rule_nft(r)
        self.assertIn("reject", out)
        self.assertNotIn("tcp reset", out)

    def test_src_dst_addresses_v4(self):
        r = self._rule("allow", "tcp", "80", dst="192.168.1.0/24", src="10.0.0.1")
        out = format_rule_nft(r)
        self.assertIn("ip saddr 10.0.0.1", out)
        self.assertIn("ip daddr 192.168.1.0/24", out)

    def test_src_dst_addresses_v6(self):
        r = self._rule(
            "allow", "tcp", "443", dst="2001:db8::/32", src="fe80::1", v6=True
        )
        out = format_rule_nft(r)
        self.assertIn("ip6 saddr fe80::1", out)
        self.assertIn("ip6 daddr 2001:db8::/32", out)

    def test_wildcard_addresses_omitted(self):
        r = self._rule("allow", "tcp", "22")
        out = format_rule_nft(r)
        self.assertNotIn("saddr", out)
        self.assertNotIn("daddr", out)

    def test_interface_in(self):
        r = self._rule("allow", "tcp", "22")
        r.set_interface("in", "eth0")
        out = format_rule_nft(r)
        self.assertIn('iifname "eth0"', out)

    def test_interface_out(self):
        r = self._rule("allow", "tcp", "80", direction="out")
        r.set_interface("out", "eth1")
        out = format_rule_nft(r)
        self.assertIn('oifname "eth1"', out)

    def test_multi_port(self):
        r = UFWRule("allow", "tcp", "80,443", "0.0.0.0/0", "any", "0.0.0.0/0", "in")
        r.multi = True
        out = format_rule_nft(r)
        self.assertIn("tcp dport { 80, 443 }", out)

    def test_port_range(self):
        r = self._rule("allow", "tcp", "8000:8080")
        out = format_rule_nft(r)
        # ufw uses ':' for port ranges; nftables set notation also uses ':'
        # A range like 8000:8080 is treated as multi=True by ufw and rendered
        # as a set { 8000:8080 }
        self.assertIn("tcp dport { 8000:8080 }", out)

    def test_sport(self):
        r = self._rule("allow", "udp", sport="53")
        out = format_rule_nft(r)
        self.assertIn("udp sport 53", out)

    def test_limit_action(self):
        r = self._rule("limit", "tcp", "22")
        out = format_rule_nft(r)
        self.assertIn("meter", out)
        self.assertIn("drop", out)

    def test_log_prefix_allow(self):
        r = self._rule("allow", "tcp", "22")
        r.set_logtype("log")
        out = format_rule_nft(r)
        self.assertIn('log prefix "[UFW ALLOW] "', out)
        self.assertIn("accept", out)

    def test_log_prefix_deny(self):
        r = self._rule("deny", "tcp", "22")
        r.set_logtype("log")
        out = format_rule_nft(r)
        self.assertIn('log prefix "[UFW BLOCK] "', out)
        self.assertIn("drop", out)

    def test_app_comment(self):
        r = self._rule("allow", "tcp", "22")
        r.dapp = "SSH"
        out = format_rule_nft(r)
        self.assertIn('comment "dapp_SSH"', out)

    def test_log_prefix_netfilter_backend(self):
        r = self._rule("deny", "tcp", "22")
        r.set_logtype("log")
        out = format_rule_nft(r, log_backend="netfilter")
        self.assertIn('log prefix "[UFW BLOCK] " group 0', out)


class FormatLogStmtTestCase(unittest.TestCase):
    """Tests for the format_log_stmt() helper."""

    def test_kernel_default(self):
        self.assertEqual(format_log_stmt("[UFW BLOCK] "), 'log prefix "[UFW BLOCK] "')

    def test_kernel_with_syslog_level(self):
        out = format_log_stmt("[UFW BLOCK] ", "kernel", "warning")
        self.assertEqual(out, 'log prefix "[UFW BLOCK] " level warning')

    def test_netfilter(self):
        out = format_log_stmt("[UFW ALLOW] ", "netfilter")
        self.assertEqual(out, 'log prefix "[UFW ALLOW] " group 0')


class BackendNftablesTestCase(unittest.TestCase):
    def setUp(self):
        ufw.common.do_checks = False
        self.backend = ufw.backend_nftables.UFWBackendNftables(dryrun=True)

    def tearDown(self):
        pass

    def test_init(self):
        """Test that the nftables backend initialises correctly."""
        self.assertEqual(self.backend.name, "nftables")
        self.assertTrue(self.backend.dryrun)
        self.assertIn("rules", self.backend.files)
        self.assertIn("before_rules", self.backend.files)
        self.assertIn("after_rules", self.backend.files)
        self.assertTrue(self.backend.files["rules"].endswith("user.nft"))
        self.assertTrue(self.backend.files["before_rules"].endswith("before.nft"))
        self.assertTrue(self.backend.files["after_rules"].endswith("after.nft"))

    def test_caps(self):
        """Rate limiting caps are always True for nftables."""
        self.assertTrue(self.backend.caps["limit"]["4"])
        self.assertTrue(self.backend.caps["limit"]["6"])

    def test_initcaps_noop(self):
        """initcaps() is a no-op for nftables (everything is supported)."""
        caps_before = self.backend.caps.copy()
        self.backend.initcaps()
        self.assertEqual(self.backend.caps, caps_before)

    def test_write_rules_dryrun(self):
        """_write_rules() in dryrun mode should not raise."""
        rule = UFWRule("allow", "tcp", "22", "0.0.0.0/0", "any", "0.0.0.0/0", "in")
        rule.set_v6(False)
        self.backend.rules = [rule]
        # dryrun writes to stdout; should not raise
        try:
            self.backend._write_rules(False)
        except Exception as e:
            self.fail("_write_rules raised unexpectedly: %s" % e)

    def test_write_rules_v6_skipped(self):
        """_write_rules(v6=True) is a no-op (all rules go in one file)."""
        rule = UFWRule("allow", "tcp", "22", "::/0", "any", "::/0", "in")
        rule.set_v6(True)
        self.backend.rules6 = [rule]
        # Should return without error, doing nothing
        try:
            self.backend._write_rules(True)
        except Exception as e:
            self.fail("_write_rules(v6=True) raised unexpectedly: %s" % e)

    def test_need_reload_dryrun(self):
        """_need_reload() always returns False in dryrun mode."""
        self.assertFalse(self.backend._need_reload(False))
        self.assertFalse(self.backend._need_reload(True))

    def test_reset_dryrun(self):
        """reset() in dryrun mode is a no-op that returns an empty string."""
        self.assertEqual(self.backend.reset(), "")

    def test_get_running_raw_dryrun(self):
        """get_running_raw() returns a dryrun message."""
        out = self.backend.get_running_raw("raw")
        self.assertIn("nftables", out)

    def test_nft_constants(self):
        """NFT_TABLE and NFT_FAMILY have expected values."""
        self.assertEqual(NFT_TABLE, "ufw")
        self.assertEqual(NFT_FAMILY, "inet")

    def test_set_rule_dryrun_adds_rule(self):
        """set_rule() in dryrun should add the rule to self.rules."""
        rule = UFWRule("allow", "tcp", "443", "0.0.0.0/0", "any", "0.0.0.0/0", "in")
        rule.set_v6(False)
        initial_count = len(self.backend.rules)
        self.backend.set_rule(rule)
        self.assertEqual(len(self.backend.rules), initial_count + 1)

    def test_set_rule_dryrun_removes_rule(self):
        """set_rule() with rule.remove=True removes the rule."""
        rule = UFWRule("allow", "tcp", "443", "0.0.0.0/0", "any", "0.0.0.0/0", "in")
        rule.set_v6(False)
        self.backend.set_rule(rule)
        count_after_add = len(self.backend.rules)

        rule2 = rule.dup_rule()
        rule2.remove = True
        self.backend.set_rule(rule2)
        self.assertEqual(len(self.backend.rules), count_after_add - 1)

    def test_set_rule_ipv6(self):
        """set_rule() handles IPv6 rules in rules6 list."""
        rule = UFWRule("allow", "tcp", "22", "::/0", "any", "::/0", "in")
        rule.set_v6(True)
        initial_count = len(self.backend.rules6)
        self.backend.set_rule(rule)
        self.assertEqual(len(self.backend.rules6), initial_count + 1)
        # IPv4 rules list should be unchanged
        self.assertEqual(len(self.backend.rules), 0)

    def test_installation_defaults(self):
        """Test that key defaults are present."""
        self.assertEqual(self.backend.defaults["default_input_policy"], "drop")
        self.assertEqual(self.backend.defaults["default_output_policy"], "accept")
        self.assertEqual(self.backend.defaults["default_forward_policy"], "drop")

    # -- logging --------------------------------------------------------------

    def test_logging_backend_info_kernel(self):
        """_logging_backend_info() defaults to kernel."""
        self.backend.defaults["logging_backend"] = "kernel"
        self.backend.defaults["kernel_syslog_level"] = ""
        self.assertEqual(self.backend._logging_backend_info(), ("kernel", ""))

    def test_logging_backend_info_kernel_syslog_level(self):
        """_logging_backend_info() returns the configured syslog level."""
        self.backend.defaults["logging_backend"] = "kernel"
        self.backend.defaults["kernel_syslog_level"] = "warning"
        self.assertEqual(self.backend._logging_backend_info(), ("kernel", "warning"))

    def test_logging_backend_info_netfilter(self):
        """_logging_backend_info() reports the netfilter backend."""
        self.backend.defaults["logging_backend"] = "netfilter"
        backend, _level = self.backend._logging_backend_info()
        self.assertEqual(backend, "netfilter")

    def test_get_logging_rules_off(self):
        """log level 'off' produces no logging statements."""
        self.assertEqual(self.backend._get_logging_rules("off"), [])

    def test_get_logging_rules_low_block(self):
        """low logs blocked packets only (default input policy is drop)."""
        rules = self.backend._get_logging_rules("low")
        flat = " ".join(s for (_c, s) in rules)
        self.assertIn("[UFW BLOCK] ", flat)
        self.assertNotIn("[UFW ALLOW] ", flat)
        self.assertNotIn("[UFW AUDIT] ", flat)
        # low is rate-limited
        self.assertIn("limit rate", flat)

    def test_get_logging_rules_medium_allow(self):
        """medium logs allowed packets for an accept policy direction."""
        rules = self.backend._get_logging_rules("medium")
        out_rules = [s for (c, s) in rules if c == "ufw-track-output"]
        flat = " ".join(out_rules)
        # default output policy is accept -> [UFW ALLOW]
        self.assertIn("[UFW ALLOW] ", flat)
        # medium audits new connections
        self.assertIn("ct state new", flat)
        self.assertIn("[UFW AUDIT] ", flat)

    def test_get_logging_rules_high_audits_all(self):
        """high audits every packet (no 'ct state new' qualifier)."""
        rules = self.backend._get_logging_rules("high")
        in_rules = [s for (c, s) in rules if c == "ufw-track-input"]
        audit = [s for s in in_rules if "[UFW AUDIT] " in s]
        self.assertTrue(audit)
        self.assertFalse(any(s.startswith("ct state new") for s in audit))
        # high is still rate-limited
        self.assertTrue(all("limit rate" in s for s in audit))

    def test_get_logging_rules_full_no_rate_limit(self):
        """full logs like high but without rate limiting."""
        rules = self.backend._get_logging_rules("full")
        flat = " ".join(s for (_c, s) in rules)
        self.assertIn("[UFW AUDIT] ", flat)
        self.assertNotIn("limit rate", flat)

    def test_get_logging_rules_netfilter_group(self):
        """netfilter backend emits 'log ... group N'."""
        self.backend.defaults["logging_backend"] = "netfilter"
        rules = self.backend._get_logging_rules("low")
        flat = " ".join(s for (_c, s) in rules)
        self.assertIn("group 0", flat)

    def test_update_logging_dryrun(self):
        """update_logging() in dryrun mode does not raise."""
        try:
            self.backend.update_logging("medium")
        except Exception as e:
            self.fail("update_logging raised unexpectedly: %s" % e)

    def test_update_logging_invalid_level(self):
        """update_logging() rejects an invalid level."""
        self.assertRaises(ufw.common.UFWError, self.backend.update_logging, "bogus")


def test_main():
    tests.unit.support.run_unittest(
        FormatRuleNftTestCase, FormatLogStmtTestCase, BackendNftablesTestCase
    )


if __name__ == "__main__":
    test_main()
