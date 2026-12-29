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
# The rules and configuration files as ufw leaves them: an update keeps
# their owner, group and mode

import os

import tests.functional.support
from tests.functional.support import E2ETestCase


class FilesE2E(E2ETestCase):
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
