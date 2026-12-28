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

import configparser
import os
import re
import unittest

import tests.unit.support


class SetupTestCase(unittest.TestCase):
    def test_setup_cfg_options(self):
        """Test that setup.cfg has the options that we think it has"""
        setup_cfg = os.path.join(os.path.dirname(__file__), "..", "..", "setup.cfg")
        config = configparser.ConfigParser()
        self.assertEqual([setup_cfg], config.read(setup_cfg))

        # 'option >= value' is read as the unknown option 'option >', which
        # setuptools then ignores
        for section in ("metadata", "options"):
            for option in config[section]:
                self.assertTrue(re.match(r"^[a-z_]+$", option), option)

        # what the CI matrix starts with and AGENTS.md has for typing
        self.assertEqual(">=3.8", config["options"]["python_requires"])


def test_main():  # used by runner.py
    tests.unit.support.run_unittest(SetupTestCase)


if __name__ == "__main__":  # used when standalone
    unittest.main()
