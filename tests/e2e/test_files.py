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
# The rules and configuration files, as installed and as ufw leaves them:
#  - ufw reads them as text and writes ASCII, so that is all they may have
#  - an update keeps their owner, group and mode

import glob
import os

import tests.functional.support
from tests.functional.support import E2ETestCase

PRINTABLE = set(range(0x20, 0x7F))


class FilesE2E(E2ETestCase):
    @property
    def shipped_rules(self):
        """The pristine rules files, which 'ufw reset' installs"""
        share = os.path.join(self.sandbox, "usr", "share", "ufw", "iptables")
        return sorted(glob.glob(os.path.join(share, "*.rules")))

    @property
    def config_files(self):
        confdir = os.path.join(self.etc, "ufw")
        return [self.default_ufw] + sorted(
            glob.glob(os.path.join(confdir, "*.rules"))
            + glob.glob(os.path.join(confdir, "*.conf"))
        )

    def _assert_clean(self, files):
        """The files consist of complete lines of printable ASCII and nothing
        is missing at the end of the rules files"""
        for fn in files:
            with open(fn, "rb") as f:
                lines = f.read().split(b"\n")
            for i, line in enumerate(lines, 1):
                odd = sorted(set(line) - PRINTABLE)
                self.assertEqual(odd, [], "%s, line %d: %r" % (fn, i, line))
            self.assertEqual(lines[-1], b"", "%s: no newline at the end" % fn)
            if fn.endswith(".rules"):
                self.assertEqual(lines[-2], b"COMMIT", fn)

    def test_installed_files_are_clean(self):
        """What we ship. A reset must be able to install it as is."""
        self.assertEqual(len(self.shipped_rules), 6, self.shipped_rules)
        self.assertEqual(len(self.config_files), 9, self.config_files)
        self._assert_clean(self.shipped_rules + self.config_files)

        self.assert_ok("default", "allow", "incoming")
        self.assert_ok("allow", "22/tcp")
        self.assert_ok("--force", "reset")
        for fn in self.shipped_rules:
            live = os.path.join(self.etc, "ufw", os.path.basename(fn))
            self.assertEqual(self.read(live), self.read(fn), live)

    def test_written_files_are_clean(self):
        """What ufw writes, also when given something else than ASCII"""
        self.enable_ipv6()
        self.assert_ok("--force", "enable")
        self.assert_ok("allow", "22/tcp", "comment", "für die Büros \u2603 \U0001f525")
        self.assert_ok("allow", "in", "on", "eth0", "to", "any", "app", "Samba")
        self.assert_ok("limit", "log", "2222/tcp")
        self.assert_ok("route", "deny", "log-all", "from", "2001:db8::/32")
        self.assert_ok("logging", "full")
        self.assert_ok("default", "reject", "incoming")
        self.assert_ok("app", "default", "deny")
        self.assert_ok("app", "update", "Samba")
        self.assertIn("comment=", self.read(self.user6_rules))
        self._assert_clean(self.config_files)

    def test_update_keeps_owner_group_and_mode(self):
        """New files in a setgid directory get its group. The rules and config
        files are replaced with new ones, but must keep what they had."""
        os.chown(os.path.join(self.etc, "ufw"), 0, 12345)
        os.chmod(os.path.join(self.etc, "ufw"), 0o2755)
        os.chown(self.user6_rules, 123, 456)
        os.chmod(self.user6_rules, 0o600)

        def stat(fn):
            st = os.stat(fn)
            return (st.st_uid, st.st_gid, st.st_mode & 0o7777)

        files = [self.user_rules, self.user6_rules, self.ufw_conf]
        before = [stat(fn) for fn in files]
        self.assertEqual(before[0][:2], (0, 0))
        inodes = [os.stat(fn).st_ino for fn in files]

        self.enable_ipv6()
        self.assert_ok("allow", "22/tcp")
        self.assert_ok("logging", "medium")
        self.assertEqual([stat(fn) for fn in files], before)
        for fn, inode in zip(files, inodes):
            self.assertNotEqual(os.stat(fn).st_ino, inode, fn)


def test_main():
    tests.functional.support.run_e2e(FilesE2E)
