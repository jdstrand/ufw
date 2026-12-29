#
# Copyright 2012-2024 Canonical Ltd.
# Copyright 2025 Jamie Strandboge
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

import io
import os
import runpy
import sys
import tempfile
import unittest
import unittest.mock
import warnings
import tests.unit.support
import ufw.common
import ufw.frontend
import ufw.main
import ufw.util


class MainTestCase(unittest.TestCase):
    """Drive main_ufw(argv) for the paths the functional suite can't reach
    (it repoints ufw.common.* directly, so it never passes --rootdir or
    --datadir, and it never mocks the frontend out from under main)."""

    def setUp(self):
        self.tmpdir = None
        # the frontend is mocked or checks are tested explicitly
        self.do_checks = ufw.common.do_checks
        ufw.common.do_checks = False

    def tearDown(self):
        ufw.common.do_checks = self.do_checks
        if self.tmpdir and os.path.isdir(self.tmpdir):
            tests.unit.support.recursive_rm(self.tmpdir)

    def _run_main(self, args):
        """Run main_ufw() in-process, returning (rc, output) with msg() and
        stderr captured (same technique as tests/functional/support.py)"""
        buf = io.StringIO()
        old_msg_output = ufw.util.msg_output
        old_stderr = sys.stderr
        ufw.util.msg_output = buf
        sys.stderr = buf
        rc = 0
        try:
            ufw.main.main_ufw(["ufw"] + args)
        except SystemExit as e:
            rc = e.code if isinstance(e.code, int) else 1
        finally:
            ufw.util.msg_output = old_msg_output
            sys.stderr = old_stderr
        return (rc, buf.getvalue())

    def _fake_ui(self):
        ui = unittest.mock.MagicMock()
        ui.continue_under_ssh.return_value = True
        ui.do_action.return_value = ""
        return ui

    def test_argv_defaults_to_sys_argv(self):
        """Test main_ufw() - argv defaults to sys.argv"""
        with unittest.mock.patch.object(sys, "argv", ["ufw", "version"]):
            buf = io.StringIO()
            old_msg_output = ufw.util.msg_output
            ufw.util.msg_output = buf
            try:
                with self.assertRaises(SystemExit) as cm:
                    ufw.main.main_ufw()
            finally:
                ufw.util.msg_output = old_msg_output
        self.assertEqual(cm.exception.code, 0)
        self.assertTrue(ufw.common.programName in buf.getvalue())

    def test_rootdir_and_datadir_args(self):
        """Test main_ufw() - --rootdir/--datadir parsing"""
        # 'version' exits before the frontend is built, so the paths need
        # not exist; this exercises just the argument parsing
        (rc, out) = self._run_main(["--rootdir=/nonexistent", "version"])
        self.assertEqual(rc, 0)
        (rc, out) = self._run_main(["--datadir=/nonexistent", "version"])
        self.assertEqual(rc, 0)

        # a second '=' makes the split fail the length check
        (rc, out) = self._run_main(["--rootdir=a=b", "version"])
        self.assertEqual(rc, 1)
        self.assertTrue("--rootdir is empty" in out)
        (rc, out) = self._run_main(["--datadir=a=b", "version"])
        self.assertEqual(rc, 1)
        self.assertTrue("--datadir is empty" in out)

    def test_parse_command_ufwerror(self):
        """Test main_ufw() - UFWError from parse_command()"""
        with unittest.mock.patch.object(
            ufw.frontend,
            "parse_command",
            side_effect=ufw.common.UFWError("parse boom"),
        ):
            (rc, out) = self._run_main(["status"])
        self.assertEqual(rc, 1)
        self.assertTrue("parse boom" in out)

    def test_frontend_exception_reraised(self):
        """Test main_ufw() - non-UFWError from UFWFrontend is re-raised"""
        with unittest.mock.patch.object(
            ufw.frontend, "UFWFrontend", side_effect=RuntimeError("init boom")
        ):
            self.assertRaises(
                RuntimeError, ufw.main.main_ufw, ["ufw", "--dry-run", "status"]
            )

    def test_datadir_lockfile(self):
        """Test main_ufw() - lockfile is placed under --datadir"""
        ui = self._fake_ui()
        with unittest.mock.patch.object(ufw.frontend, "UFWFrontend", return_value=ui):
            (rc, out) = self._run_main(
                ["--dry-run", "--datadir=/nonexistent", "status"]
            )
        self.assertEqual(rc, 0)
        ui.do_action.assert_called_once_with("status", "", "", False)

    def test_enable_aborted_under_ssh(self):
        """Test main_ufw() - enable is aborted when under ssh"""
        ui = self._fake_ui()
        ui.continue_under_ssh.return_value = False
        with unittest.mock.patch.object(ufw.frontend, "UFWFrontend", return_value=ui):
            (rc, out) = self._run_main(["--dry-run", "enable"])
        self.assertEqual(rc, 0)
        self.assertTrue("Aborted" in out)
        self.assertFalse(ui.do_action.called)

    def test_do_action_exception_reraised(self):
        """Test main_ufw() - non-UFWError from do_action is re-raised"""
        ui = self._fake_ui()
        ui.do_action.side_effect = RuntimeError("action boom")
        with unittest.mock.patch.object(ufw.frontend, "UFWFrontend", return_value=ui):
            self.assertRaises(
                RuntimeError, ufw.main.main_ufw, ["ufw", "--dry-run", "status"]
            )

    def test_lock_taken_before_frontend(self):
        """Test main_ufw() - the lock is taken before any state is read
        (UFWFrontend construction parses the rules and config files)"""
        calls = []
        ui = self._fake_ui()

        def fake_lock(lockfile, dryrun):
            calls.append("create_lock")
            return None

        def fake_frontend(*args, **kwargs):
            calls.append("frontend")
            return ui

        # patch create_lock where main uses it (it is imported by name)
        with unittest.mock.patch.object(ufw.main, "create_lock", side_effect=fake_lock):
            with unittest.mock.patch.object(
                ufw.frontend, "UFWFrontend", side_effect=fake_frontend
            ):
                (rc, out) = self._run_main(["--dry-run", "status"])
        self.assertEqual(rc, 0)
        self.assertEqual(calls, ["create_lock", "frontend"])

    def test_lockfile_not_creatable_errors(self):
        """Test main_ufw() - never runs unlocked: an uncreatable lockfile is
        an error before any state is read"""
        with unittest.mock.patch.object(
            ufw.main, "create_lock", side_effect=OSError("read-only /run")
        ):
            with unittest.mock.patch.object(
                ufw.frontend, "UFWFrontend", return_value=self._fake_ui()
            ) as fe:
                (rc, out) = self._run_main(["status"])
        self.assertEqual(rc, 1)
        self.assertTrue("Couldn't create lock" in out, out)
        self.assertFalse(fe.called)

    def test_non_root_errors_before_lock(self):
        """Test main_ufw() - with checks enabled, a non-root user gets the
        root error before the lock or any state is touched"""
        ufw.common.do_checks = True
        with unittest.mock.patch("os.getuid", return_value=1000):
            with unittest.mock.patch.object(ufw.main, "create_lock") as lock:
                with unittest.mock.patch.object(
                    ufw.frontend, "UFWFrontend", return_value=self._fake_ui()
                ) as fe:
                    (rc, out) = self._run_main(["status"])
        self.assertEqual(rc, 1)
        self.assertTrue("You need to be root" in out, out)
        self.assertFalse("lock" in out, out)
        self.assertFalse(lock.called)
        self.assertFalse(fe.called)

    def test_root_passes_root_check(self):
        """Test main_ufw() - with checks enabled, root goes on to the lock
        and the frontend"""
        ufw.common.do_checks = True
        ui = self._fake_ui()
        with unittest.mock.patch("os.getuid", return_value=0):
            with unittest.mock.patch.object(
                ufw.frontend, "UFWFrontend", return_value=ui
            ):
                (rc, out) = self._run_main(["--dry-run", "status"])
        self.assertEqual(rc, 0)
        ui.do_action.assert_called_once_with("status", "", "", False)

    def test_help_does_not_need_root(self):
        """Test main_ufw() - help exits before the root check"""
        ufw.common.do_checks = True
        with unittest.mock.patch("os.getuid", return_value=1000):
            (rc, out) = self._run_main(["help"])
        self.assertEqual(rc, 0)
        self.assertFalse("You need to be root" in out, out)

    def test_datadir_lockfile_created_and_released(self):
        """Test main_ufw() - a real lockfile is created under --datadir"""
        self.tmpdir = tempfile.mkdtemp()
        lockdir = ufw.util._findpath(ufw.common.state_dir, self.tmpdir)
        os.makedirs(lockdir)
        lockfile = os.path.join(lockdir, "ufw.lock")

        # Keep a reference to the lock, or it is gone with main_ufw()'s
        # variables even when that didn't release it. Taking the lock again
        # wouldn't tell either since a process doesn't block itself
        locks = []
        real_create_lock = ufw.main.create_lock

        def create_lock(**kwargs):
            locks.append(real_create_lock(**kwargs))
            return locks[0]

        ui = self._fake_ui()
        with unittest.mock.patch.object(ufw.frontend, "UFWFrontend", return_value=ui):
            with unittest.mock.patch.object(
                ufw.main, "create_lock", side_effect=create_lock
            ):
                # no --dry-run: create_lock() really locks the file
                (rc, out) = self._run_main(["--datadir=%s" % self.tmpdir, "status"])
        self.assertEqual(rc, 0)
        self.assertEqual([lock.name for lock in locks], [lockfile])
        self.assertTrue(locks[0].closed)

    def test_run_as_script(self):
        """Test main.py - __main__ invokes main_ufw()"""
        buf = io.StringIO()
        old_msg_output = ufw.util.msg_output
        ufw.util.msg_output = buf
        try:
            with unittest.mock.patch.object(sys, "argv", ["ufw", "version"]):
                with warnings.catch_warnings():
                    # runpy warns that ufw.main is already imported
                    warnings.simplefilter("ignore")
                    with self.assertRaises(SystemExit) as cm:
                        runpy.run_module("ufw.main", run_name="__main__")
        finally:
            ufw.util.msg_output = old_msg_output
        self.assertEqual(cm.exception.code, 0)
        self.assertTrue(ufw.common.programName in buf.getvalue())


def test_main():  # used by runner.py
    tests.unit.support.run_unittest(MainTestCase)


if __name__ == "__main__":  # used when standalone
    unittest.main()
