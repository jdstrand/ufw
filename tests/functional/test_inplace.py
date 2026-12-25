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
# In-place updates: when the configuration directory cannot take the staging
# file for an atomic update, ufw must stage elsewhere, rewrite the file in
# place and say so. (The suite runs non-root, so directory permissions bind.)

import glob
import os
import tempfile
import unittest.mock

import tests.functional.support
from tests.functional.support import FunctionalTestCase


class InPlaceUpdateTests(FunctionalTestCase):
    """Unwritable configuration directory: stage in TMPDIR, update in place."""

    class_name = None

    @property
    def confdir(self):
        return os.path.dirname(self.user_rules)

    def _make_confdir_unwritable(self):
        os.chmod(self.confdir, 0o500)
        self.addCleanup(os.chmod, self.confdir, 0o755)

    def _warning(self, path):
        return "WARN: '%s' is not writable: updating '%s' in place (not atomic)" % (
            os.path.dirname(path),
            path,
        )

    def test_rule_changes_with_unwritable_config_directory(self):
        """rules are added and deleted in place, with a warning"""
        self._make_confdir_unwritable()
        ino = os.stat(self.user_rules).st_ino

        out = self.assert_ok("allow", "443")
        self.assertIn(self._warning(self.user_rules), out)
        content = self.read(self.user_rules)
        self.assertIn("--dport 443", content)
        self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertEqual(os.stat(self.user_rules).st_ino, ino)

        out = self.assert_ok("delete", "allow", "443")
        self.assertIn(self._warning(self.user_rules), out)
        content = self.read(self.user_rules)
        self.assertNotIn("--dport 443", content)
        self.assertTrue(content.endswith("COMMIT\n"), content)
        self.assertEqual(glob.glob(os.path.join(self.confdir, ".*")), [])

    def test_config_changes_with_unwritable_config_directory(self):
        """ufw.conf is updated in place, with a warning"""
        self._make_confdir_unwritable()

        out = self.assert_ok("logging", "medium")
        self.assertIn(self._warning(self.ufw_conf), out)
        self.assertIn("LOGLEVEL=medium\n", self.read(self.ufw_conf))

    def test_writable_config_directory_is_not_reported(self):
        """control: the normal, atomic update says nothing"""
        ino = os.stat(self.user_rules).st_ino
        out = self.assert_ok("allow", "443")
        self.assertNotIn("updating", out)
        self.assertNotEqual(os.stat(self.user_rules).st_ino, ino)

    def test_no_usable_staging_directory_is_a_clean_error(self):
        """neither the directory nor TMPDIR can stage: refuse, change nothing"""
        self._make_confdir_unwritable()
        before = self.read(self.user_rules)

        missing = os.path.join(self.confdir, "nonexistent")
        with unittest.mock.patch.object(tempfile, "tempdir", missing):
            out = self.assert_fail("allow", "443")
        self.assertIn("Couldn't create temporary file to update", out)
        self.assertNotIn("Traceback", out)
        self.assertEqual(self.read(self.user_rules), before)


def test_main():
    tests.functional.support.run_unittest(InPlaceUpdateTests)
