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
# tests/check-requirements is what the README gives people to find out if
# their kernel and iptables have what ufw needs. Run it against the REAL
# backend (tests/root/requirements): it has to work, and the host the e2e
# tests run on has to pass it or their results mean little.

import os
import subprocess

import tests.functional.support
from tests.functional.support import E2ETestCase, REPO_ROOT


class RequirementsE2E(E2ETestCase):
    def test_check_requirements(self):
        p = subprocess.run(
            [os.path.join(REPO_ROOT, "tests", "check-requirements"), "-f"],
            cwd=REPO_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
        self.assertEqual(0, p.returncode, p.stdout)
        self.assertNotIn("FAIL", p.stdout)
        self.assertIn("All tests passed", p.stdout)
        # it cleans up after itself
        self.assert_no_ufw_chains()


def test_main():
    tests.functional.support.run_e2e(RequirementsE2E)
