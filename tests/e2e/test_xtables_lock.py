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
# ufw and ufw-init use -w, and so wait when another program has the xtables
# lock, against the REAL iptables backend (LP: #1911637). Only iptables-legacy
# has this lock, so ufw uses that here, whatever the host uses. It does so in
# its own network and mount namespaces, to not leave legacy tables on the host.

import fcntl
import os
import subprocess
import sys
import time

import tests.functional.support
from tests.functional.support import E2ETestCase, REPO_ROOT

COMMANDS = """
real() { realpath "$(command -v "$1")"; }
mount --bind "$(real iptables-legacy)" "$(real iptables)"

ufw() { "$PYTHON" "$UFW" "$@"; }
ufw --force enable
ufw allow 22/tcp
ufw limit 23/tcp
ufw insert 1 deny 24/tcp
ufw status
"$UFW_INIT" stop
"$UFW_INIT" start
iptables -w -S ufw-user-input
"""


class XtablesLockE2E(E2ETestCase):
    def _waiting(self, lock):
        """The pid of the command that waits for the lock"""
        st = os.fstat(lock.fileno())
        name = "%02x:%02x:%d" % (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
        with open("/proc/locks") as f:
            for ln in f:
                # 1: -> FLOCK ADVISORY WRITE <pid> <major>:<minor>:<inode> 0 EOF
                fields = ln.split()
                if fields[1] == "->" and fields[6] == name:
                    return fields[5]
        return None

    def test_wait(self):
        """Another program has the lock each time that iptables needs it, and
        only releases it once iptables is waiting"""
        unshare = ["unshare", "--net", "--mount"]
        if subprocess.call(
            unshare + ["iptables-legacy", "-S"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ):
            self.skipTest("iptables-legacy does not work here")

        self.enable_ipv6()
        env = self._env()
        env["PYTHON"] = sys.executable
        env["UFW"] = self.ufw_bin
        env["UFW_INIT"] = os.path.join(self.sandbox, "lib", "ufw", "ufw-init")

        waited = []
        with open("/run/xtables.lock") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            p = subprocess.Popen(
                unshare + ["sh", "-ec", COMMANDS],
                cwd=REPO_ROOT,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                universal_newlines=True,
            )
            while p.poll() is None:
                pid = self._waiting(lock)
                if pid is not None:
                    waited.append(self.read("/proc/%s/cmdline" % pid).split("\0"))
                    fcntl.flock(lock, fcntl.LOCK_UN)
                    # enough for this iptables to get it, but not for the next one
                    time.sleep(0.0001)
                    fcntl.flock(lock, fcntl.LOCK_EX)
                time.sleep(0.001)
        out = p.communicate()[0]
        self.assertEqual(0, p.returncode, out)
        self.assertTrue(waited, "nothing waited for the lock")
        self.assertEqual([], [cmd for cmd in waited if "-w" not in cmd])
        self.assertIn("--dport 22 ", out)


def test_main():
    tests.functional.support.run_e2e(XtablesLockE2E)
