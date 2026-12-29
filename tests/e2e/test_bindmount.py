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
# Rules and config files that cannot be replaced atomically must fall back
# to being rewritten in place, with a warning:
#  - the file is itself a mount point (a single file bind mounted into a
#    container): the inode cannot be replaced by rename(2)
#  - the file's directory cannot take the staging file (read-only or
#    immutable), while the file itself is writable

import glob
import os
import re
import shutil
import subprocess
import tempfile

import tests.functional.support
from tests.functional.support import E2ETestCase, recursive_rm


class MountE2ETestCase(E2ETestCase):
    """Helpers for tests that mount over the sandbox's config files."""

    def setUp(self):
        super().setUp()
        self.backing_dir = tempfile.mkdtemp(prefix="ufw-e2e-bind-")
        # cleanups run last-in first-out: every umount precedes this
        self.addCleanup(recursive_rm, self.backing_dir)

    def _mount(self, *args):
        """Run mount with args; the last one is the mount point, which is
        unmounted again on cleanup."""
        subprocess.check_call(["mount"] + list(args))
        self.addCleanup(subprocess.check_call, ["umount", args[-1]])

    def _bind(self, path, backing_dir=None):
        """Bind mount a copy of path over path; return the backing file."""
        if backing_dir is None:
            backing_dir = self.backing_dir
        backing = os.path.join(backing_dir, os.path.basename(path))
        shutil.copy2(path, backing)
        self._mount("--bind", backing, path)
        return backing

    def _user_input_chain(self):
        return self.raw_iptables("-S", "ufw-user-input").out

    def _staging_leftovers(self):
        return glob.glob(os.path.join(self.etc, "ufw", ".*"))


class BindMountE2E(MountE2ETestCase):
    def _in_place_warning(self, path):
        return "WARN: '%s' is a mount point: updating in place (not atomic)" % (path)

    def test_rule_changes_with_bind_mounted_rules_file(self):
        """Adding and deleting a rule updates a bind-mounted user.rules, on
        disk (through the mount) and in the kernel."""
        backing = self._bind(self.user_rules)
        ino = os.stat(self.user_rules).st_ino
        self.assert_ok("--force", "enable")

        out = self.assert_ok("allow", "8080/tcp")
        # the non-atomic update is reported
        self.assertIn(self._in_place_warning(self.user_rules), out)
        content = self.read(backing)
        self.assertIn("--dport 8080", content)
        self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertEqual(os.stat(self.user_rules).st_ino, ino)
        self.assertIn("--dport 8080", self._user_input_chain())

        self.assert_ok("delete", "allow", "8080/tcp")
        content = self.read(backing)
        self.assertNotIn("--dport 8080", content)
        self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertNotIn("--dport 8080", self._user_input_chain())
        self.assertEqual(self._staging_leftovers(), [])

    def test_rule_changes_with_bind_mounted_v4_and_v6_rules_files(self):
        """With IPv6 enabled, both rules files can be bind mounted."""
        self.enable_ipv6()
        backing = self._bind(self.user_rules)
        backing6 = self._bind(self.user6_rules)
        self.assert_ok("--force", "enable")

        out = self.assert_ok("allow", "8080/tcp")
        self.assertIn(self._in_place_warning(self.user_rules), out)
        self.assertIn(self._in_place_warning(self.user6_rules), out)
        for fn in (backing, backing6):
            content = self.read(fn)
            self.assertIn("--dport 8080", content)
            self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertIn("--dport 8080", self._user_input_chain())
        self.assertIn(
            "--dport 8080", self.raw_iptables("-S", "ufw6-user-input", v6=True).out
        )
        self.assertEqual(self._staging_leftovers(), [])

    def test_rule_changes_with_rules_file_bind_mounted_from_other_filesystem(self):
        """The backing file may live on another filesystem (here, a tmpfs)."""
        other_fs = os.path.join(self.backing_dir, "tmpfs")
        os.mkdir(other_fs)
        self._mount("-t", "tmpfs", "tmpfs", other_fs)
        backing = self._bind(self.user_rules, backing_dir=other_fs)
        self.assertNotEqual(
            os.stat(backing).st_dev, os.stat(os.path.dirname(self.user_rules)).st_dev
        )

        out = self.assert_ok("allow", "8080/tcp")
        self.assertIn(self._in_place_warning(self.user_rules), out)
        content = self.read(backing)
        self.assertIn("--dport 8080", content)
        self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertEqual(self._staging_leftovers(), [])

    def test_rule_change_with_bind_mounted_rules_file_on_full_filesystem(self):
        """A bind-mounted user.rules on a filesystem without space for the new
        rule ends up truncated. The complete rules must still be somewhere and
        ufw says where."""
        self.assert_ok("allow", "22/tcp", "comment", "x")
        # ufw keeps the comment, so the file stays just below one page
        page = os.sysconf("SC_PAGESIZE")
        content = self.read(self.user_rules)
        pad = "78" * ((page - 10 - len(content)) // 2)
        with open(self.user_rules, "w") as f:
            f.write(content.replace("comment=78", "comment=78" + pad))
        one_page_fs = os.path.join(self.backing_dir, "tmpfs")
        os.mkdir(one_page_fs)
        self._mount("-t", "tmpfs", "-o", "size=%d" % page, "tmpfs", one_page_fs)
        self._bind(self.user_rules, backing_dir=one_page_fs)

        out = self.assert_fail("allow", "8080/tcp")
        m = re.search(
            "WARN: '%s' may be truncated: its complete content is in '(.*)'"
            % (re.escape(self.user_rules)),
            out,
        )
        assert m is not None, out
        self.assertEqual([m.group(1)], self._staging_leftovers())
        content = self.read(m.group(1))
        self.assertIn("--dport 22 ", content)
        self.assertIn("--dport 8080 ", content)
        self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertFalse(self.read(self.user_rules).endswith("COMMIT\n"))

    def test_read_only_bind_mounted_after_rules(self):
        """A read-only bind mount can't be updated. ufw fails, leaves the file
        as it is, doesn't claim otherwise and cleans up."""
        after_rules = os.path.join(self.etc, "ufw", "after.rules")
        self._mount("-o", "bind,ro", after_rules, after_rules)
        before = self.read(after_rules)

        out = self.assert_fail("default", "allow", "incoming")
        self.assertIn("Read-only file system", out)
        self.assertNotIn("truncated", out)
        self.assertEqual(self.read(after_rules), before)
        self.assertEqual(self._staging_leftovers(), [])

    def test_rule_changes_with_bind_mounted_parent_directory(self):
        """Bind mounting the directory (not the file) keeps the atomic
        rename: the inode is replaced and nothing is reported."""
        confdir = os.path.dirname(self.user_rules)
        backing = os.path.join(self.backing_dir, "ufw")
        shutil.copytree(confdir, backing)
        self._mount("--bind", backing, confdir)
        ino = os.stat(self.user_rules).st_ino

        out = self.assert_ok("allow", "8080/tcp")
        self.assertNotIn("updating in place", out)
        content = self.read(os.path.join(backing, "user.rules"))
        self.assertIn("--dport 8080", content)
        self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertNotEqual(os.stat(self.user_rules).st_ino, ino)
        self.assertEqual(self._staging_leftovers(), [])

    def test_rule_changes_without_mounts_are_not_reported(self):
        """Control: an ordinary rules file is renamed over, silently."""
        ino = os.stat(self.user_rules).st_ino
        out = self.assert_ok("allow", "8080/tcp")
        self.assertNotIn("updating in place", out)
        self.assertIn("--dport 8080", self.read(self.user_rules))
        self.assertNotEqual(os.stat(self.user_rules).st_ino, ino)

    def test_config_changes_with_bind_mounted_config_files(self):
        """ufw.conf and the defaults file can be bind mounted too."""
        conf = self._bind(self.ufw_conf)
        defaults = self._bind(self.default_ufw)

        out = self.assert_ok("logging", "medium")
        self.assertIn(self._in_place_warning(self.ufw_conf), out)
        self.assertIn("LOGLEVEL=medium\n", self.read(conf))
        out = self.assert_ok("default", "reject", "incoming")
        self.assertIn(self._in_place_warning(self.default_ufw), out)
        self.assertIn('DEFAULT_INPUT_POLICY="REJECT"\n', self.read(defaults))
        self.assertEqual(self._staging_leftovers(), [])

    def test_reset_with_bind_mounted_rules_file(self):
        """reset backs up and reinstalls a bind-mounted user.rules."""
        backing = self._bind(self.user_rules)
        ino = os.stat(self.user_rules).st_ino
        self.assert_ok("allow", "8080/tcp")

        out = self.assert_ok("--force", "reset")
        self.assertIn(self._in_place_warning(self.user_rules), out)
        content = self.read(backing)
        self.assertNotIn("--dport 8080", content)
        self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertEqual(os.stat(self.user_rules).st_ino, ino)

        backups = glob.glob(self.user_rules + ".2*")
        self.assertEqual(len(backups), 1, backups)
        self.assertIn("--dport 8080", self.read(backups[0]))
        self.assertEqual(self._staging_leftovers(), [])


class StagingDirE2E(MountE2ETestCase):
    """The config directory cannot take the staging file."""

    @property
    def confdir(self):
        return os.path.dirname(self.user_rules)

    def _in_place_warning(self, path):
        return "WARN: '%s' is not writable: updating '%s' in place (not atomic)" % (
            os.path.dirname(path),
            path,
        )

    def _make_read_only(self, d):
        """Turn directory d into a read-only mount of itself."""
        self._mount("--bind", d, d)
        subprocess.check_call(["mount", "-o", "remount,bind,ro", d])

    def test_rule_changes_with_read_only_directory(self):
        """A writable user.rules bind mounted into a read-only config
        directory (eg, a read-only container root) is updated in place, on
        disk and in the kernel."""
        self.assert_ok("--force", "enable")
        self._make_read_only(self.confdir)
        backing = self._bind(self.user_rules)
        ino = os.stat(self.user_rules).st_ino

        out = self.assert_ok("allow", "8080/tcp")
        self.assertIn(self._in_place_warning(self.user_rules), out)
        content = self.read(backing)
        self.assertIn("--dport 8080", content)
        self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertEqual(os.stat(self.user_rules).st_ino, ino)
        self.assertIn("--dport 8080", self._user_input_chain())

        out = self.assert_ok("delete", "allow", "8080/tcp")
        self.assertIn(self._in_place_warning(self.user_rules), out)
        content = self.read(backing)
        self.assertNotIn("--dport 8080", content)
        self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertNotIn("--dport 8080", self._user_input_chain())

    def test_config_changes_with_read_only_directory(self):
        """ufw.conf (and the rules files that a logging change rewrites)
        bind mounted into a read-only config directory."""
        self._make_read_only(self.confdir)
        conf = self._bind(self.ufw_conf)
        self._bind(self.user_rules)
        self._bind(self.user6_rules)

        out = self.assert_ok("logging", "medium")
        self.assertIn(self._in_place_warning(self.ufw_conf), out)
        self.assertIn("LOGLEVEL=medium\n", self.read(conf))

    def test_rule_changes_with_immutable_directory(self):
        """An immutable config directory still holds writable files."""
        if subprocess.call(["chattr", "+i", self.confdir]) != 0:
            self.skipTest("chattr +i is not supported here")
        self.addCleanup(subprocess.check_call, ["chattr", "-i", self.confdir])
        ino = os.stat(self.user_rules).st_ino

        out = self.assert_ok("allow", "8080/tcp")
        self.assertIn(self._in_place_warning(self.user_rules), out)
        content = self.read(self.user_rules)
        self.assertIn("--dport 8080", content)
        self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertEqual(os.stat(self.user_rules).st_ino, ino)

    def test_read_only_rules_file_is_a_clean_error(self):
        """Nothing to fall back to when the file itself is read-only."""
        self._make_read_only(self.confdir)
        before = self.read(self.user_rules)

        out = self.assert_fail("allow", "8080/tcp")
        self.assertIn("is not writable", out)
        self.assertNotIn("Traceback", out)
        self.assertEqual(self.read(self.user_rules), before)

    def test_reset_with_read_only_directory_leaves_rules_intact(self):
        """reset cannot write its backups to a read-only directory: it must
        fail without touching the live rules."""
        self._make_read_only(self.confdir)
        backing = self._bind(self.user_rules)
        self.assert_ok("allow", "8080/tcp")
        before = self.read(backing)

        r = self.ufw("--force", "reset")
        self.assertNotEqual(r.rc, 0, r.out)
        self.assertEqual(self.read(backing), before)
        self.assertIn("--dport 8080", before)


def test_main():
    tests.functional.support.run_e2e(BindMountE2E, StagingDirE2E)
