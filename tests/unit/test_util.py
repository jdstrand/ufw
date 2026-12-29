# -*- coding: utf-8 -*-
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

import contextlib
import io
import unittest
import unittest.mock
import tests.unit.support
import ufw.util
import ufw.common

import configparser
import errno
import os
import re
import socket
from io import StringIO
import sys
import tempfile
import warnings


def release(version):
    """The leading numbers of a version: '0.38.0-rc.1' is (0, 38, 0)"""
    parts = []
    for part in version.split("."):
        m = re.match(r"\d+", part)
        if m is None:
            break
        parts.append(int(m.group()))
        if m.group() != part:
            break
    return tuple(parts)


def deprecations_due(version, deprecations):
    """The names in deprecations that 'version' should no longer have"""
    return sorted(
        name
        for name, (_, removed_in) in deprecations.items()
        if release(version)[:2] >= release(removed_in)
    )


class UtilTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = None

    def tearDown(self):
        if self.tmpdir and os.path.isdir(self.tmpdir):
            tests.unit.support.recursive_rm(self.tmpdir)

    def test_get_services_proto(self):
        """Test get_services_proto()"""
        # 'any'
        # socket.getservbyname("echo") succeeds
        # socket.getservbyname("echo", "tcp") succeeds
        # socket.getservbyname("echo", "udp") succeeds
        res = ufw.util.get_services_proto("echo")
        self.assertTrue(res == "any", res)

        # 'tcp'
        # socket.getservbyname("tcpmux") succeeds
        # socket.getservbyname("tcpmux", "tcp") succeeds
        # socket.getservbyname("tcpmux", "udp") fails
        res = ufw.util.get_services_proto("tcpmux")
        self.assertTrue(res == "tcp", res)

        # 'udp'
        # socket.getservbyname("fsp") succeeds
        # socket.getservbyname("fsp", "tcp") fails
        # socket.getservbyname("fsp", "udp") succeeds
        res = ufw.util.get_services_proto("fsp")
        self.assertTrue(res == "udp", res)

        # not found
        # socket.getservbyname("ufw-nonexistent") fails
        # socket.getservbyname("ufw-nonexistent", "tcp") fails
        # socket.getservbyname("ufw-nonexistent", "udp") fails
        tests.unit.support.check_for_exception(
            self, socket.error, ufw.util.get_services_proto, "ufw-nonexistent"
        )

    def test_parse_port_proto(self):
        """Test parse_port_proto()"""
        (s, p) = ufw.util.parse_port_proto("7")
        self.assertTrue(s == "7", s)
        self.assertTrue(p == "any", p)

        (s, p) = ufw.util.parse_port_proto("7/tcp")
        self.assertTrue(s == "7", s)
        self.assertTrue(p == "tcp", p)

        (s, p) = ufw.util.parse_port_proto("7/udp")
        self.assertTrue(s == "7", s)
        self.assertTrue(p == "udp", p)

        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util.parse_port_proto, "7/tcp/udp"
        )

    def test_valid_address6(self):
        """Test valid_address6()"""
        prev = socket.has_ipv6
        socket.has_ipv6 = False
        self.assertFalse(ufw.util.valid_address6("::1"))
        print("(IPv6 support warning is intentional)")
        socket.has_ipv6 = prev

        if not socket.has_ipv6:
            return tests.unit.support.skipped(self, "ipv6 not enabled")

        bad = [
            ":::1",
            "fe80::-1",
            "000000000000000000000000000000000000000000000000001",
            "2001:db8:::/32",
            "2001:db8::/129",
            "2001:gb8::/32",
            "2001:db8:3:4:5:6:7:8:9",
            "foo",
            "xxx:xxx:xxx:xx:xxx:xxx:xxx:xxx",
            "g001:db8:3:4:5:6:7:8",
            "2001:gb8:3:4:5:6:7:8",
            "2001:db8:g:4:5:6:7:8",
            "2001:db8:3:g:5:6:7:8",
            "2001:db8:3:4:g:6:7:8",
            "2001:db8:3:4:5:g:7:8",
            "2001:db8:3:4:5:6:g:8",
            "2001:db8:3:4:5:6:7:g",
            "2001:0db8:0000:0000:0000:0000:0000:0000/129",
            "2001:0db8:0000:0000:0000:0000:0000:00000/128",
            "2001:0db8:0000:0000:0000:0000:0000:00000/12a",
            "::1/128/128",
        ]

        for b in bad:
            self.assertFalse(ufw.util.valid_address6(b), b)

        good = [
            "2001:db8::/32",
            "2001:db8:3:4:5:6:7:8",
            "2001:db8:85a3:8d3:1319:8a2e:370:734",
            "::1",
            "::1/0",
            "::1/32",
            "::1/128",
        ]

        for g in good:
            self.assertTrue(ufw.util.valid_address6(g), g)

    def test_valid_address4(self):
        """Test valid_address4()"""
        bad = [
            "192.168.0.-1",
            "192.168.0.1/32/32",
            "192.168.256.1",
            "192.s55.0.1",
            ".168.0.1",
            "2001:db8::/32",
            "2001:db8:3:4:5:6:7:8",
            "2001:db8:85a3:8d3:1319:8a2e:370:734",
        ]

        for b in bad:
            self.assertFalse(ufw.util.valid_address4(b), b)

        good = [
            "192.168.0.0",
            "192.168.0.1",
            "192.168.0.254",
            "192.168.0.255",
            "192.168.0.128",
            "192.168.1.128",
            "192.168.254.128",
            "192.168.255.128",
            "192.0.128.128",
            "192.1.128.128",
            "192.254.128.128",
            "192.255.128.128",
            "0.128.128.128",
            "1.128.128.128",
            "254.128.128.128",
            "255.128.128.128",
        ]

        for g in good:
            self.assertTrue(ufw.util.valid_address4(g), g)

    def test_valid_netmask(self):
        """Test valid_netmask()"""
        # v4
        bad = [
            "a",
            "-1",
            "33",
            "255.255.255.255.0",
            "255.255.255.256",
        ]

        for b in bad:
            self.assertFalse(ufw.util.valid_netmask(b, v6=False), b)

        good = [
            "0",
            "1",
            "16",
            "31",
            "32",
            "255.255.255.0",
            "255.255.128.0",
            "255.64.255.0",
            "32.255.255.0",
        ]

        for g in good:
            self.assertTrue(ufw.util.valid_netmask(g, v6=False), g)

        # v6
        bad = [
            "129",
            "12a",
            "a",
            "-1",
        ]

        for b in bad:
            self.assertFalse(ufw.util.valid_netmask(b, v6=True), b)

        good = [
            "0",
            "1",
            "31",
            "32",
            "33",
            "127",
            "128",
        ]

        for g in good:
            self.assertTrue(ufw.util.valid_netmask(g, v6=True), g)

    def test_valid_address(self):
        """Test valid_address()"""
        # BAD ADDRESSES
        for v in ["4", "any"]:
            for b in ["16a", "33", "-1"]:
                self.assertFalse(ufw.util.valid_address("192.168.0.1/%s" % b, v))

            for b in ["256", "s55", "-1"]:
                self.assertFalse(ufw.util.valid_address("192.168.0.%s" % b, v))
                self.assertFalse(ufw.util.valid_address("192.168.%s.1" % b, v))
                self.assertFalse(ufw.util.valid_address("192.%s.0.1" % b, v))
                self.assertFalse(ufw.util.valid_address("%s.168.0.1" % b, v))
                self.assertFalse(
                    ufw.util.valid_address("%s.%s.%s.%s" % (b, b, b, b), v)
                )
                self.assertFalse(
                    ufw.util.valid_address("192.168.0.1/255.255.255.%s" % b, v)
                )
                self.assertFalse(
                    ufw.util.valid_address("192.168.0.1/255.255.%s.255" % b, v)
                )
                self.assertFalse(
                    ufw.util.valid_address("192.168.0.1/255.%s.255.255" % b, v)
                )
                self.assertFalse(
                    ufw.util.valid_address("192.168.0.1/%s.255.255.255" % b, v)
                )
                self.assertFalse(
                    ufw.util.valid_address("192.168.0.1/%s.%s.%s.%s" % (b, b, b, b), v)
                )
                self.assertFalse(
                    ufw.util.valid_address("%s.168.0.1/255.255.255.%s" % (b, b), v)
                )
                self.assertFalse(
                    ufw.util.valid_address("192.%s.0.1/255.255.%s.255" % (b, b), v)
                )
                self.assertFalse(
                    ufw.util.valid_address("192.168.%s.1/255.%s.255.255" % (b, b), v)
                )
                self.assertFalse(
                    ufw.util.valid_address("192.168.0.%s/%s.255.255.255" % (b, b), v)
                )
                self.assertFalse(
                    ufw.util.valid_address(
                        "%s.%s.%s.%s/%s.%s.%s.%s" % (b, b, b, b, b, b, b, b), v
                    )
                )

        for b in ["129", "s55", "-1"]:
            self.assertFalse(ufw.util.valid_address("::1/%s" % b, "6"))

        for b in [":::1", "fe80::-1", ".168.0.1"]:
            self.assertFalse(ufw.util.valid_address(b, "any"), b)
            self.assertFalse(ufw.util.valid_address(b, "4"), b)
            self.assertFalse(ufw.util.valid_address(b, "6"), b)
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util.valid_address, "::1", "7"
        )

        # VALID ADDRESSES
        for v in ["4", "any"]:
            self.assertTrue(ufw.util.valid_address("0.0.0.0", v))
            self.assertTrue(ufw.util.valid_address("0.0.0.0/0", v))
            self.assertTrue(ufw.util.valid_address("0.0.0.0/0.0.0.0", v))
            self.assertTrue(ufw.util.valid_address("10.0.0.1", v))
            self.assertTrue(ufw.util.valid_address("10.0.0.1/32", v))
            self.assertTrue(ufw.util.valid_address("10.0.0.1/255.255.255.255", v))
            for i in range(0, 33):
                self.assertTrue(ufw.util.valid_address("192.168.0.1/%s" % i, v))
            for i in range(0, 256):
                self.assertTrue(
                    ufw.util.valid_address("192.168.0.1/255.255.255.%s" % i, v)
                )
                self.assertTrue(
                    ufw.util.valid_address("192.168.0.1/255.255.%s.255" % i, v)
                )
                self.assertTrue(
                    ufw.util.valid_address("192.168.0.1/255.%s.255.255" % i, v)
                )
                self.assertTrue(
                    ufw.util.valid_address("192.168.0.1/%s.255.255.255" % i, v)
                )
                self.assertTrue(
                    ufw.util.valid_address("192.168.0.1/%s.%s.%s.%s" % (i, i, i, i), v)
                )

        for i in range(0, 129):
            self.assertTrue(ufw.util.valid_address("::1/%s" % i, "6"))

        good = [
            "192.168.128.128/255.255.255.129",
            "192.168.0.1",
            "192.168.0.254",
            "192.168.0.255",
            "2001:db8::/32",
            "2001:db8:3:4:5:6:7:8",
            "2001:db8:85a3:8d3:1319:8a2e:370:734",
            "::1",
        ]

        for g in good:
            self.assertTrue(ufw.util.valid_address(g, "any"), g)
            if ":" in g:
                self.assertTrue(ufw.util.valid_address(g, "6"), g)
            else:
                self.assertTrue(ufw.util.valid_address(g, "4"), g)

    def _run_normalize_address(self, data):
        """Run ufw.util.normalize_address() on data. Data should be in form
        of:
        data = [(v6, ip, expected_ip), (v6, ip2, expected_ip2)]
        """
        error_str = ""
        for v6, ip, expected in data:
            res = ufw.util.normalize_address(ip, v6)[0]
            if expected != res:
                error_str += "'%s' != '%s' (v6=%s)\n" % (res, expected, v6)
        return error_str

    def test_normalize_address_host_netmask(self):
        """Test normalize_address() with host_netmask"""
        data = [
            (False, "192.168.0.1", "192.168.0.1"),
            (False, "192.168.0.1/32", "192.168.0.1"),
            (False, "192.168.0.1/255.255.255.255", "192.168.0.1"),
            (True, "::1", "::1"),
            (True, "::1/128", "::1"),
        ]

        error_str = self._run_normalize_address(data)
        self.assertEqual(error_str, "", error_str)

    def test_normalize_address_netmask_to_cidr(self):
        """Test normalize_address() with netmask_to_cidr"""
        data = [
            (False, "192.168.0.1/255.255.255.255", "192.168.0.1"),
            (False, "192.168.0.0/255.255.255.254", "192.168.0.0/31"),
            (False, "192.168.0.0/255.255.255.252", "192.168.0.0/30"),
            (False, "192.168.0.0/255.255.255.248", "192.168.0.0/29"),
            (False, "192.168.0.0/255.255.255.240", "192.168.0.0/28"),
            (False, "192.168.0.0/255.255.255.224", "192.168.0.0/27"),
            (False, "192.168.0.0/255.255.255.192", "192.168.0.0/26"),
            (False, "192.168.0.0/255.255.255.128", "192.168.0.0/25"),
            (False, "192.168.0.0/255.255.255.0", "192.168.0.0/24"),
            (False, "192.168.0.0/255.255.254.0", "192.168.0.0/23"),
            (False, "192.168.0.0/255.255.252.0", "192.168.0.0/22"),
            (False, "192.168.0.0/255.255.248.0", "192.168.0.0/21"),
            (False, "192.168.0.0/255.255.240.0", "192.168.0.0/20"),
            (False, "192.168.0.0/255.255.224.0", "192.168.0.0/19"),
            (False, "192.168.0.0/255.255.192.0", "192.168.0.0/18"),
            (False, "192.168.0.0/255.255.128.0", "192.168.0.0/17"),
            (False, "192.168.0.0/255.255.0.0", "192.168.0.0/16"),
            (False, "192.168.0.0/255.254.0.0", "192.168.0.0/15"),
            (False, "192.168.0.0/255.252.0.0", "192.168.0.0/14"),
            (False, "192.168.0.0/255.248.0.0", "192.168.0.0/13"),
            (False, "192.168.0.0/255.240.0.0", "192.160.0.0/12"),
            (False, "192.168.0.0/255.224.0.0", "192.160.0.0/11"),
            (False, "192.168.0.0/255.192.0.0", "192.128.0.0/10"),
            (False, "192.168.0.0/255.128.0.0", "192.128.0.0/9"),
            (False, "192.168.0.0/255.0.0.0", "192.0.0.0/8"),
            (False, "192.168.0.0/254.0.0.0", "192.0.0.0/7"),
            (False, "192.168.0.0/252.0.0.0", "192.0.0.0/6"),
            (False, "192.168.0.0/248.0.0.0", "192.0.0.0/5"),
            (False, "192.168.0.0/240.0.0.0", "192.0.0.0/4"),
            (False, "192.168.0.0/224.0.0.0", "192.0.0.0/3"),
            (False, "192.168.0.0/192.0.0.0", "192.0.0.0/2"),
            (False, "192.168.0.0/128.0.0.0", "128.0.0.0/1"),
        ]

        error_str = self._run_normalize_address(data)
        self.assertEqual(error_str, "", error_str)

    def test_normalize_address_ipv6_cidr(self):
        """Test normalize_address() with ipv6_cidr"""
        data = []
        for cidr in range(0, 128):
            data.append((True, "::1/%d" % cidr, "::1/%d" % cidr))
        error_str = self._run_normalize_address(data)
        self.assertEqual(error_str, "", error_str)

    def test_normalize_address_valid_netmask_to_non_cidr(self):
        """Test normalize_address() with valid_netmask_to_non_cidr"""
        data = []

        cidrs = [252, 248, 240, 224, 192, 128]
        for i in range(1, 254):
            if i in cidrs:
                continue
            data.append(
                (
                    False,
                    "192.168.0.0/255.255.255.%d" % i,
                    "192.168.0.0/255.255.255.%d" % i,
                )
            )
            if i < 8:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.0.0.0/255.%d.0.0" % i)
                )
            elif i < 16:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.8.0.0/255.%d.0.0" % i)
                )
            elif i < 24:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.0.0.0/255.%d.0.0" % i)
                )
            elif i < 32:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.8.0.0/255.%d.0.0" % i)
                )
            elif i < 40:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.32.0.0/255.%d.0.0" % i)
                )
            elif i < 48:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.40.0.0/255.%d.0.0" % i)
                )
            elif i < 56:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.32.0.0/255.%d.0.0" % i)
                )
            elif i < 64:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.40.0.0/255.%d.0.0" % i)
                )
            elif i < 72:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.0.0.0/255.%d.0.0" % i)
                )
            elif i < 80:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.8.0.0/255.%d.0.0" % i)
                )
            elif i < 88:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.0.0.0/255.%d.0.0" % i)
                )
            elif i < 96:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.8.0.0/255.%d.0.0" % i)
                )
            elif i < 104:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.32.0.0/255.%d.0.0" % i)
                )
            elif i < 112:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.40.0.0/255.%d.0.0" % i)
                )
            elif i < 120:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.32.0.0/255.%d.0.0" % i)
                )
            elif i < 128:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.40.0.0/255.%d.0.0" % i)
                )
            elif i < 136:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.128.0.0/255.%d.0.0" % i)
                )
            elif i < 144:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.136.0.0/255.%d.0.0" % i)
                )
            elif i < 152:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.128.0.0/255.%d.0.0" % i)
                )
            elif i < 160:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.136.0.0/255.%d.0.0" % i)
                )
            elif i < 168:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.160.0.0/255.%d.0.0" % i)
                )
            elif i < 176:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.168.0.0/255.%d.0.0" % i)
                )
            elif i < 184:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.160.0.0/255.%d.0.0" % i)
                )
            elif i < 192:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.168.0.0/255.%d.0.0" % i)
                )
            elif i < 200:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.128.0.0/255.%d.0.0" % i)
                )
            elif i < 208:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.136.0.0/255.%d.0.0" % i)
                )
            elif i < 216:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.128.0.0/255.%d.0.0" % i)
                )
            elif i < 224:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.136.0.0/255.%d.0.0" % i)
                )
            elif i < 232:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.160.0.0/255.%d.0.0" % i)
                )
            elif i < 240:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.168.0.0/255.%d.0.0" % i)
                )
            elif i < 248:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.160.0.0/255.%d.0.0" % i)
                )
            elif i < 256:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.168.0.0/255.%d.0.0" % i)
                )
            else:
                data.append(
                    (False, "192.168.0.0/255.%d.0.0" % i, "192.168.0.0/255.%d.0.0" % i)
                )

            if i < 64:
                data.append((False, "192.168.0.0/%d.0.0.0" % i, "0.0.0.0/%d.0.0.0" % i))
            elif i < 128:
                data.append(
                    (False, "192.168.0.0/%d.0.0.0" % i, "64.0.0.0/%d.0.0.0" % i)
                )
            elif i < 192:
                data.append(
                    (False, "192.168.0.0/%d.0.0.0" % i, "128.0.0.0/%d.0.0.0" % i)
                )
            else:
                data.append(
                    (False, "192.168.0.0/%d.0.0.0" % i, "192.0.0.0/%d.0.0.0" % i)
                )

        error_str = self._run_normalize_address(data)
        self.assertEqual(error_str, "", error_str)

    def test_normalize_address_ipv6_short_notation(self):
        """Test normalize_address() with ipv6_short_notation"""
        data = [
            (
                True,
                "fe80:0000:0000:0000:0211:aaaa:bbbb:d54c",
                "fe80::211:aaaa:bbbb:d54c",
            ),
            (
                True,
                "2001:0db8:85a3:08d3:1319:8a2e:0370:734",
                "2001:db8:85a3:8d3:1319:8a2e:370:734",
            ),
        ]
        error_str = self._run_normalize_address(data)
        self.assertEqual(error_str, "", error_str)

    def test_normalize_address_invalid_netmask(self):
        """Test normalize_address() with invalid_netmask"""
        data = [
            (True, "::1/-1", ValueError),
            (True, "::1/129", ValueError),
            (True, "::1/3e", ValueError),
            (False, "192.168.0.1/-1", socket.error),
            (False, "192.168.0.1/33", ValueError),
            (False, "192.168.0.1/e1", socket.error),
        ]
        for v6, ip, expected in data:
            tests.unit.support.check_for_exception(
                self, expected, ufw.util.normalize_address, ip, v6
            )

    def test_open_file_read(self):
        """Test open_file_read()"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "foo")
        f = open(tmp, "w")
        f.close()

        tests.unit.support.check_for_exception(
            self, IOError, ufw.util.open_file_read, tmp + "nonexistent"
        )

        f = ufw.util.open_file_read(tmp)
        f.close()

    def test_open_files(self):
        """Test open_files()"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "foo")
        f = open(tmp, "w")
        f.close()

        tests.unit.support.check_for_exception(
            self, IOError, ufw.util.open_files, tmp + "nonexistent"
        )

        fns = ufw.util.open_files(tmp)
        fns["orig"].close()
        os.close(fns["tmp"])
        os.unlink(fns["tmpname"])

    def test_write_to_file(self):
        """Test write_to_file()"""
        tests.unit.support.check_for_exception(
            self, OSError, ufw.util.write_to_file, None, "foo"
        )

        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "foo")
        f = open(tmp, "w")
        f.close()

        fns = ufw.util.open_files(tmp)
        ufw.util.write_to_file(fns["tmp"], "")
        ufw.util.write_to_file(fns["tmp"], "test")

        fns["orig"].close()
        os.close(fns["tmp"])
        os.unlink(fns["tmpname"])

        search = "test string"
        ufw.util.msg_output = StringIO()
        ufw.util.write_to_file(sys.stdout.fileno(), search)
        out = bytes(ufw.util.msg_output.getvalue(), "ascii")
        self.assertEqual(out, bytes(search, "ascii"))
        ufw.util.msg_output.close()
        ufw.util.msg_output = None

    def test_write_to_file_short_writes(self):
        """Test write_to_file() - goes on after a write(2) that wrote less than
        it was given, and errors out when there is no space for the rest"""
        self.tmpdir = tempfile.mkdtemp()
        fn = os.path.join(self.tmpdir, "foo")
        content = "0123456789\nCOMMIT\n"
        real_write = os.write

        with open(fn, "wb") as f:
            with unittest.mock.patch(
                "os.write", side_effect=lambda fd, data: real_write(fd, data[:7])
            ) as fake_write:
                ufw.util.write_to_file(f.fileno(), content)
        self.assertEqual(fake_write.call_count, 3)
        with open(fn) as f:
            self.assertEqual(f.read(), content)

        with open(fn, "wb") as f:
            with tests.unit.support.max_file_size(7):
                self.assertRaises(OSError, ufw.util.write_to_file, f.fileno(), content)
        # it was a short write: part of it is there
        self.assertEqual(os.path.getsize(fn), 7)

    def test_close_files(self):
        """Test close_files()"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "foo")
        f = open(tmp, "w")
        f.close()

        fns = ufw.util.open_files(tmp)
        ufw.util.close_files(fns)

        fns = ufw.util.open_files(tmp)
        ufw.util.close_files(fns, update=False)

        fns = ufw.util.open_files(tmp)
        os.unlink(fns["origname"])
        tests.unit.support.check_for_exception(
            self, OSError, ufw.util.close_files, fns, True
        )

        f = open(tmp, "w")
        f.close()

        fns = ufw.util.open_files(tmp)
        os.unlink(fns["tmpname"])
        tests.unit.support.check_for_exception(
            self, OSError, ufw.util.close_files, fns, False
        )

    def test_close_files_atomic_replace(self):
        """Test close_files() - replaces the original atomically"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "user.rules")
        with open(tmp, "w") as f:
            f.write("old content\nCOMMIT\n")
        os.chmod(tmp, 0o640)
        os.utime(tmp, (1, 1))  # ancient mtime: the update must refresh it

        fns = ufw.util.open_files(tmp)
        self.assertFalse(fns["in_place"])
        # the tempfile must be in the same directory as the original so the
        # replacement can be a rename (atomic), not a copy (truncate + write)
        self.assertEqual(
            os.path.dirname(fns["tmpname"]), os.path.dirname(os.path.realpath(tmp))
        )
        tmp_ino = os.fstat(fns["tmp"]).st_ino
        ufw.util.write_to_file(fns["tmp"], "new content\nCOMMIT\n")
        ufw.util.close_files(fns)

        with open(tmp) as f:
            self.assertEqual(f.read(), "new content\nCOMMIT\n")
        st = os.stat(tmp)
        # rename semantics: the original path now carries the tempfile's inode
        self.assertEqual(st.st_ino, tmp_ino)
        # the original's permissions were preserved ...
        self.assertEqual(st.st_mode & 0o7777, 0o640)
        # ... but not its mtime: the content is new
        self.assertGreater(st.st_mtime, 1)
        self.assertFalse(os.path.exists(fns["tmpname"]))

    def test_close_files_updates_symlink_target(self):
        """Test close_files() - a symlinked original is updated through the
        link (the rename must not replace the symlink with a plain file)"""
        self.tmpdir = tempfile.mkdtemp()
        real = os.path.join(self.tmpdir, "real.rules")
        with open(real, "w") as f:
            f.write("old\n")
        link = os.path.join(self.tmpdir, "user.rules")
        os.symlink("real.rules", link)

        fns = ufw.util.open_files(link)
        # resolved to the target: staged beside it, renamed over it
        self.assertEqual(fns["origname"], os.path.realpath(real))
        ufw.util.write_to_file(fns["tmp"], "new\n")
        ufw.util.close_files(fns)

        self.assertTrue(os.path.islink(link))
        with open(real) as f:
            self.assertEqual(f.read(), "new\n")

    def test_close_files_original_intact_on_failure(self):
        """Test close_files() - a failed update never touches the original"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "user.rules")
        orig_content = "old content\nCOMMIT\n"
        with open(tmp, "w") as f:
            f.write(orig_content)

        # a failing rename leaves the original untouched (all writing happened
        # off to the side) and cleans up the tempfile. Same for a failure
        # before the rename (the content's fsync, setting the metadata) and
        # for Ctrl-C
        for func in ("os.rename", "os.fsync", "shutil.copystat"):
            for exc in (OSError("boom"), SystemExit(), KeyboardInterrupt()):
                fns = ufw.util.open_files(tmp)
                ufw.util.write_to_file(fns["tmp"], "partial")
                with unittest.mock.patch(func, side_effect=exc):
                    self.assertRaises(type(exc), ufw.util.close_files, fns, True)
                with open(tmp) as f:
                    self.assertEqual(f.read(), orig_content)
                self.assertFalse(os.path.exists(fns["tmpname"]))

        # and for a failed close of the tempfile after a good fsync
        fns = ufw.util.open_files(tmp)
        ufw.util.write_to_file(fns["tmp"], "partial")
        with unittest.mock.patch("os.close", side_effect=OSError("boom")):
            tests.unit.support.check_for_exception(
                self, OSError, ufw.util.close_files, fns, True
            )
        os.close(fns["tmp"])  # the mocked close didn't really close it
        with open(tmp) as f:
            self.assertEqual(f.read(), orig_content)
        self.assertFalse(os.path.exists(fns["tmpname"]))

    def test_close_files_interrupted_after_rename(self):
        """Test close_files() - Ctrl-C during the rename is seen when that is
        done: ufw is interrupted, the update didn't fail"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "user.rules")
        with open(tmp, "w") as f:
            f.write("old content\nCOMMIT\n")
        real_rename = os.rename

        def rename(src, dst):
            real_rename(src, dst)
            raise KeyboardInterrupt()

        fns = ufw.util.open_files(tmp)
        ufw.util.write_to_file(fns["tmp"], "new content\nCOMMIT\n")
        with unittest.mock.patch("os.rename", side_effect=rename):
            self.assertRaises(KeyboardInterrupt, ufw.util.close_files, fns, True)
        with open(tmp) as f:
            self.assertEqual(f.read(), "new content\nCOMMIT\n")
        self.assertEqual(os.listdir(self.tmpdir), ["user.rules"])

    def test_close_files_durability(self):
        """Test close_files() - content is fsynced; dir fsync is best effort"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "user.rules")
        with open(tmp, "w") as f:
            f.write("old\n")

        fns = ufw.util.open_files(tmp)
        ufw.util.write_to_file(fns["tmp"], "new\n")
        with unittest.mock.patch("os.fsync") as fake_fsync:
            ufw.util.close_files(fns)
        # once for the tempfile's content, once for the directory's rename
        self.assertEqual(fake_fsync.call_count, 2)
        self.assertEqual(fake_fsync.call_args_list[0][0][0], fns["tmp"])
        with open(tmp) as f:
            self.assertEqual(f.read(), "new\n")

        # an unopenable directory must not fail an already-complete update
        fns = ufw.util.open_files(tmp)
        ufw.util.write_to_file(fns["tmp"], "newer\n")
        with unittest.mock.patch("os.open", side_effect=OSError("boom")):
            ufw.util.close_files(fns)
        with open(tmp) as f:
            self.assertEqual(f.read(), "newer\n")

    def test_close_files_preserves_foreign_ownership(self):
        """Test close_files() - ownership of a foreign-owned file is kept"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "user.rules")
        with open(tmp, "w") as f:
            f.write("old\n")

        st = os.stat(tmp)
        # pretend that the tempfile isn't owned like the original: root
        # replaces another user's file or, for the group, the directory is
        # setgid. Verify the chown since non-root cannot perform it
        for uid, gid in ((1, 0), (0, 1)):
            tmp_st = unittest.mock.Mock(st_uid=st.st_uid + uid, st_gid=st.st_gid + gid)
            fns = ufw.util.open_files(tmp)
            ufw.util.write_to_file(fns["tmp"], "new\n")
            with unittest.mock.patch("os.fchown") as fake_chown:
                with unittest.mock.patch("os.fstat", return_value=tmp_st):
                    ufw.util.close_files(fns)
            fake_chown.assert_called_once_with(fns["tmp"], st.st_uid, st.st_gid)
            with open(tmp) as f:
                self.assertEqual(f.read(), "new\n")

        # nothing to do when it is
        fns = ufw.util.open_files(tmp)
        with unittest.mock.patch("os.fchown") as fake_chown:
            ufw.util.close_files(fns)
        fake_chown.assert_not_called()

    def test_close_files_foreign_ownership_keeps_setgid(self):
        """Test close_files() - ownership is set before the mode copy, so
        the chown cannot strip a setgid bit (chown(2) clears setuid/setgid)"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "user.rules")
        with open(tmp, "w") as f:
            f.write("old\n")
        # setgid + group-execute: exactly the combination a chown strips
        os.chmod(tmp, 0o2750)

        fns = ufw.util.open_files(tmp)
        ufw.util.write_to_file(fns["tmp"], "new\n")
        st = os.stat(tmp)
        # pretending the tempfile's owner differs forces the ownership branch;
        # the fchown to our own uid/gid is real (permitted without privilege)
        # and really clears setuid/setgid from the fd's current mode
        tmp_st = unittest.mock.Mock(st_uid=st.st_uid + 1, st_gid=st.st_gid)
        with unittest.mock.patch("os.fstat", return_value=tmp_st):
            ufw.util.close_files(fns)
        self.assertEqual(os.stat(tmp).st_mode & 0o7777, 0o2750)

    def test_close_files_mount_point_updates_in_place(self):
        """Test close_files() - an original that cannot be renamed over (a
        mount point, eg a bind-mounted file) is rewritten in place"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "user.rules")
        with open(tmp, "w") as f:
            f.write("old content, longer than the new\nCOMMIT\n")
        os.chmod(tmp, 0o640)
        orig_ino = os.stat(tmp).st_ino

        fns = ufw.util.open_files(tmp)
        ufw.util.write_to_file(fns["tmp"], "new content\nCOMMIT\n")
        # rename(2) onto a mount point fails with EBUSY
        err = io.StringIO()
        with unittest.mock.patch("os.rename", side_effect=OSError(errno.EBUSY, "busy")):
            with contextlib.redirect_stderr(err):
                ufw.util.close_files(fns)

        # the non-atomic update is reported
        self.assertEqual(
            err.getvalue(),
            "WARN: '%s' is a mount point: updating in place (not atomic)\n"
            % (os.path.realpath(tmp)),
        )
        with open(tmp) as f:
            self.assertEqual(f.read(), "new content\nCOMMIT\n")
        st = os.stat(tmp)
        # in-place semantics: the original inode (ie, the mount) is kept
        self.assertEqual(st.st_ino, orig_ino)
        self.assertEqual(st.st_mode & 0o7777, 0o640)
        self.assertFalse(os.path.exists(fns["tmpname"]))

    def _assert_kept(self, fns, stderr):
        """The tempfile is still there, complete, and the warning names it"""
        with open(fns["tmpname"]) as f:
            self.assertEqual(f.read(), "new content\nCOMMIT\n")
        self.assertTrue(
            stderr.endswith(
                "WARN: '%s' may be truncated: its complete content is in '%s'\n"
                % (fns["origname"], fns["tmpname"])
            ),
            stderr,
        )

    def test_close_files_mount_point_failure_keeps_tempfile(self):
        """Test close_files() - a failed in-place update raises. The original
        is truncated, never a mix of old and new, so the tempfile is the only
        complete copy"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "user.rules")
        with open(tmp, "w") as f:
            f.write("old content\nCOMMIT\n")

        for exc in (OSError("boom"), SystemExit(), KeyboardInterrupt()):
            fns = ufw.util.open_files(tmp)
            ufw.util.write_to_file(fns["tmp"], "new content\nCOMMIT\n")
            err = io.StringIO()
            with unittest.mock.patch(
                "os.rename", side_effect=OSError(errno.EBUSY, "busy")
            ):
                with unittest.mock.patch("shutil.copyfileobj", side_effect=exc):
                    with contextlib.redirect_stderr(err):
                        self.assertRaises(type(exc), ufw.util.close_files, fns, True)
            self._assert_kept(fns, err.getvalue())
            with open(tmp) as f:
                self.assertEqual(f.read(), "")

    def test_close_files_mount_point_not_writable(self):
        """Test close_files() - a mount point that can't be written (eg, a
        read-only bind mount) isn't touched, so there is nothing to keep"""
        self.tmpdir = tempfile.mkdtemp()
        tmp = os.path.join(self.tmpdir, "user.rules")
        with open(tmp, "w") as f:
            f.write("old content\nCOMMIT\n")
        os.chmod(tmp, 0o400)

        fns = ufw.util.open_files(tmp)
        ufw.util.write_to_file(fns["tmp"], "new content\nCOMMIT\n")
        err = io.StringIO()
        with unittest.mock.patch("os.rename", side_effect=OSError(errno.EBUSY, "busy")):
            with contextlib.redirect_stderr(err):
                self.assertRaises(PermissionError, ufw.util.close_files, fns, True)
        self.assertNotIn("truncated", err.getvalue())
        self.assertEqual(os.listdir(self.tmpdir), ["user.rules"])
        with open(tmp) as f:
            self.assertEqual(f.read(), "old content\nCOMMIT\n")

    def test_copy_backup(self):
        """Test copy_backup() - private, exclusive copy with the mode kept"""
        self.tmpdir = tempfile.mkdtemp()
        src = os.path.join(self.tmpdir, "user.rules")
        dst = src + ".20260706_120000"
        with open(src, "w") as f:
            f.write("content\nCOMMIT\n")
        os.chmod(src, 0o640)

        ufw.util.copy_backup(src, dst)
        with open(dst) as f:
            self.assertEqual(f.read(), "content\nCOMMIT\n")
        self.assertEqual(os.stat(dst).st_mode & 0o7777, 0o640)
        self.assertNotEqual(os.stat(dst).st_ino, os.stat(src).st_ino)

        # an existing destination is never overwritten
        tests.unit.support.check_for_exception(
            self, OSError, ufw.util.copy_backup, src, dst
        )

    @contextlib.contextmanager
    def _file_in_unwritable_dir(self):
        """Yield a writable file whose directory cannot take a staging file
        (the runner guarantees non-root, which would bypass the permissions)"""
        self.tmpdir = tempfile.mkdtemp()
        d = os.path.join(self.tmpdir, "conf")
        os.mkdir(d)
        fn = os.path.join(d, "user.rules")
        with open(fn, "w") as f:
            f.write("old content, longer than the new\nCOMMIT\n")
        os.chmod(fn, 0o640)
        os.chmod(d, 0o500)
        try:
            yield fn
        finally:
            os.chmod(d, 0o755)

    def test_open_files_unwritable_dir(self):
        """Test open_files() - when the directory cannot take the staging
        file, it is staged in TMPDIR and the original rewritten in place"""
        with self._file_in_unwritable_dir() as fn:
            orig_ino = os.stat(fn).st_ino

            fns = ufw.util.open_files(fn)
            self.assertTrue(fns["in_place"])
            self.assertNotEqual(
                os.path.dirname(fns["tmpname"]), os.path.dirname(os.path.realpath(fn))
            )
            ufw.util.write_to_file(fns["tmp"], "new content\nCOMMIT\n")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                ufw.util.close_files(fns)

            # the non-atomic update is reported
            real = os.path.realpath(fn)
            self.assertEqual(
                err.getvalue(),
                "WARN: '%s' is not writable: updating '%s' in place (not atomic)\n"
                % (os.path.dirname(real), real),
            )
            with open(fn) as f:
                self.assertEqual(f.read(), "new content\nCOMMIT\n")
            st = os.stat(fn)
            # in-place semantics: the original inode and mode are kept
            self.assertEqual(st.st_ino, orig_ino)
            self.assertEqual(st.st_mode & 0o7777, 0o640)
            self.assertFalse(os.path.exists(fns["tmpname"]))

    def test_open_files_unwritable_dir_no_update(self):
        """Test close_files() - discarding a TMPDIR-staged update is silent
        and leaves the original alone"""
        with self._file_in_unwritable_dir() as fn:
            fns = ufw.util.open_files(fn)
            ufw.util.write_to_file(fns["tmp"], "new content\nCOMMIT\n")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                ufw.util.close_files(fns, False)

            self.assertEqual(err.getvalue(), "")
            with open(fn) as f:
                self.assertEqual(f.read(), "old content, longer than the new\nCOMMIT\n")
            self.assertFalse(os.path.exists(fns["tmpname"]))

    def test_open_files_unwritable_dir_failure_keeps_tempfile(self):
        """Test close_files() - a failed in-place update of a TMPDIR-staged
        file raises and keeps the tempfile"""
        with self._file_in_unwritable_dir() as fn:
            fns = ufw.util.open_files(fn)
            self.addCleanup(os.unlink, fns["tmpname"])
            ufw.util.write_to_file(fns["tmp"], "new content\nCOMMIT\n")
            err = io.StringIO()
            with unittest.mock.patch("shutil.copyfileobj", side_effect=OSError("boom")):
                with contextlib.redirect_stderr(err):
                    self.assertRaises(OSError, ufw.util.close_files, fns, True)
            self._assert_kept(fns, err.getvalue())

    def test_open_files_staging_failure(self):
        """Test open_files() - only a directory that refuses the staging file
        falls back to TMPDIR; any other failure is a friendly error"""
        self.tmpdir = tempfile.mkdtemp()
        fn = os.path.join(self.tmpdir, "user.rules")
        with open(fn, "w") as f:
            f.write("old\n")

        with unittest.mock.patch(
            "ufw.util.mkstemp", side_effect=OSError(errno.ENOSPC, "full")
        ) as fake_mkstemp:
            try:
                ufw.util.open_files(fn)
            except ufw.common.UFWError as e:
                self.assertIn(
                    "Couldn't create temporary file to update '%s'"
                    % (os.path.realpath(fn)),
                    e.value,
                )
            else:
                self.fail("UFWError not raised")
        self.assertEqual(fake_mkstemp.call_count, 1)

    def test_open_files_fallback_staging_failure(self):
        """Test open_files() - a failed TMPDIR fallback is a friendly error"""
        self.tmpdir = tempfile.mkdtemp()
        fn = os.path.join(self.tmpdir, "user.rules")
        with open(fn, "w") as f:
            f.write("old\n")

        for first in (errno.EACCES, errno.EPERM, errno.EROFS):
            with unittest.mock.patch(
                "ufw.util.mkstemp",
                side_effect=[OSError(first, "no"), OSError(errno.ENOENT, "no tmp")],
            ) as fake_mkstemp:
                tests.unit.support.check_for_exception(
                    self, ufw.common.UFWError, ufw.util.open_files, fn
                )
            # the directory, then TMPDIR
            self.assertEqual(fake_mkstemp.call_count, 2)
            self.assertEqual(fake_mkstemp.call_args_list[1], unittest.mock.call())

    def test_create_lock_lockf_failure_closes_file(self):
        """Test create_lock() - a failed lockf doesn't leak the lockfile"""
        self.tmpdir = tempfile.mkdtemp()
        lockfile = os.path.join(self.tmpdir, "ufw.lock")

        opened = []
        real_open = open

        def spy(*args, **kwargs):
            f = real_open(*args, **kwargs)
            opened.append(f)
            return f

        with unittest.mock.patch("builtins.open", side_effect=spy):
            with unittest.mock.patch("fcntl.lockf", side_effect=OSError("boom")):
                tests.unit.support.check_for_exception(
                    self, OSError, ufw.util.create_lock, lockfile, False
                )
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0].closed)

    def test_cmd(self):
        """Test cmd()"""
        (rc, report) = ufw.util.cmd(["ls", "/"])
        self.assertEqual(rc, 0, "Unexpected return code: %d" % rc)
        self.assertTrue("etc" in str(report), "Could not find 'etc'in:\n%s" % report)
        (rc, report) = ufw.util.cmd(["./nonexistent-command"])
        self.assertEqual(rc, 127, "Unexpected return code: %d" % rc)

    def test_cmd_pipe(self):
        """Test cmd_pipe()"""
        (rc, _) = ufw.util.cmd_pipe(["ls", "/"], ["grep", "-q", "etc"])
        self.assertEqual(rc, 0, "Unexpected return code: %d" % rc)
        (rc, _) = ufw.util.cmd_pipe(["./nonexistent-command"], ["grep", "-q", "etc"])
        self.assertEqual(rc, 127, "Unexpected return code: %d" % rc)
        (rc, _) = ufw.util.cmd_pipe(["ls", "/"], ["./nonexistent-command"])
        self.assertEqual(rc, 127, "Unexpected return code: %d" % rc)

    def test_cmd_pipe_does_not_leak(self):
        """Test cmd_pipe() closes its pipe and reaps the first command"""
        import gc
        import warnings

        # Python reports an unclosed pipe and a child that was not waited for
        # with a ResourceWarning when it frees them. In the second case
        # command2 exits without reading, so command1 must be told to stop.
        # Free what earlier tests left behind first, so that it isn't
        # reported here.
        gc.collect()
        for command1, command2 in (
            (["ls", "/"], ["grep", "-q", "etc"]),
            (["cat", "/dev/zero"], ["true"]),
            (["ls", "/"], ["./nonexistent-command"]),
        ):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                ufw.util.cmd_pipe(command1, command2)
                gc.collect()
            self.assertEqual([], [str(w.message) for w in caught])

    def test_error(self):
        """Test error()"""
        ufw.util.error("test error()", do_exit=False)
        print("('ERROR: test error()' output is intentional)")

    def test_warn(self):
        """Test warn()"""
        ufw.util.warn("test warn()")
        print("('WARN: test warn()' output is intentional)")

    def test_msg(self):
        """Test msg()"""
        ufw.util.msg("test msg()")
        print("('test msg()' output is intentional)")

        ufw.util.msg("test msg()", newline=False)
        print("\n('test msg()' output is intentional)")

        search = "test string"
        ufw.util.msg_output = StringIO()
        ufw.util.msg(search, newline=False)
        out = bytes(ufw.util.msg_output.getvalue(), "ascii")
        self.assertEqual(out, bytes(search, "ascii"))
        ufw.util.msg_output.close()
        ufw.util.msg_output = None

    def test_debug(self):
        """Test debug()"""
        prev = ufw.util.DEBUGGING
        ufw.util.DEBUGGING = True
        ufw.util.debug("test debug()")
        print("('DEBUG: test debug()' output is intentional)")
        ufw.util.DEBUGGING = prev

    def test_word_wrap(self):
        """Test word_wrap()"""
        s = ufw.util.word_wrap("foo\nbar baz", 3)
        expected = "foo\nbar\nbaz"
        self.assertEqual(s, expected, "'%s' != '%s'" % (s, expected))

    def test_wrap_text(self):
        """Test wrap_text()"""
        t = """
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA AAA
"""
        expected = """
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAA
"""
        s = ufw.util.wrap_text(t)
        self.assertEqual(s, expected, "'%s' != '%s'" % (s, expected))

    def test_human_sort(self):
        """Test human_sort()"""
        s = "80,a222,a32,a2,b1,443,telnet,3,ZZZ,http"
        expected = "3,80,443,a2,a32,a222,b1,http,telnet,ZZZ"

        tmp: list[str] = s.split(",")  # type: ignore[assignment]
        ufw.util.human_sort(tmp)
        res = ",".join(tmp)
        self.assertEqual(str(res), expected)

    def test_get_ppid(self):
        """Test get_ppid()"""
        ufw.util.get_ppid()
        ppid = ufw.util.get_ppid(1)
        self.assertEqual(ppid, 0, "%d' != '0'" % ppid)

        tests.unit.support.check_for_exception(self, ValueError, ufw.util.get_ppid, "a")
        tests.unit.support.check_for_exception(self, IOError, ufw.util.get_ppid, 0)

    def test_get_ppid_no_space(self):
        """Test get_ppid() no space"""
        import unittest.mock

        m = unittest.mock.mock_open(read_data="9983 (cmd) S 923 9983 ...\n")
        with unittest.mock.patch("builtins.open", m):
            with unittest.mock.patch("os.path.isfile", return_value=True):
                ppid = ufw.util.get_ppid(9983)
                self.assertEqual(ppid, 923, "%d' != '923'" % ppid)

    def test_get_ppid_with_space(self):
        """Test get_ppid() with space"""
        import unittest.mock

        m = unittest.mock.mock_open(read_data="9983 (cmd with space) S 923 9983 ...\n")
        with unittest.mock.patch("builtins.open", m):
            with unittest.mock.patch("os.path.isfile", return_value=True):
                ppid = ufw.util.get_ppid(9983)
                self.assertEqual(ppid, 923, "%d' != '923'" % ppid)

    def test_get_ppid_with_parens(self):
        """Test get_ppid() with parens"""
        import unittest.mock

        m = unittest.mock.mock_open(read_data="9983 (cmd(paren)) S 923 9983 ...\n")
        with unittest.mock.patch("builtins.open", m):
            with unittest.mock.patch("os.path.isfile", return_value=True):
                ppid = ufw.util.get_ppid(9983)
                self.assertEqual(ppid, 923, "%d' != '923'" % ppid)

    def test_under_ssh(self):
        """Test under_ssh()"""
        # this test could be running under ssh, so can't do anything more
        ufw.util.under_ssh()

        self.assertFalse(ufw.util.under_ssh(1))
        self.assertFalse(ufw.util.under_ssh(0))
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util.under_ssh, "a"
        )

    def test__valid_cidr_netmask(self):
        """Test _valid_cidr_netmask()"""
        self.assertFalse(ufw.util._valid_cidr_netmask("a", False))
        self.assertFalse(ufw.util._valid_cidr_netmask("a", True))
        self.assertFalse(ufw.util._valid_cidr_netmask("-1", False))
        self.assertFalse(ufw.util._valid_cidr_netmask("-1", True))
        self.assertFalse(ufw.util._valid_cidr_netmask("33", False))
        self.assertFalse(ufw.util._valid_cidr_netmask("129", True))
        self.assertTrue(ufw.util._valid_cidr_netmask("0", False))
        self.assertTrue(ufw.util._valid_cidr_netmask("15", False))
        self.assertTrue(ufw.util._valid_cidr_netmask("16", False))
        self.assertTrue(ufw.util._valid_cidr_netmask("17", False))
        self.assertTrue(ufw.util._valid_cidr_netmask("32", False))
        self.assertTrue(ufw.util._valid_cidr_netmask("0", True))
        self.assertTrue(ufw.util._valid_cidr_netmask("31", True))
        self.assertTrue(ufw.util._valid_cidr_netmask("32", True))
        self.assertTrue(ufw.util._valid_cidr_netmask("33", True))
        self.assertTrue(ufw.util._valid_cidr_netmask("63", True))
        self.assertTrue(ufw.util._valid_cidr_netmask("64", True))
        self.assertTrue(ufw.util._valid_cidr_netmask("65", True))
        self.assertTrue(ufw.util._valid_cidr_netmask("128", True))

    def test__valid_dotted_quads(self):
        """Test _valid_dotted_quads()"""
        # Fill in gaps that can't be tested via other tests
        self.assertFalse(ufw.util._valid_dotted_quads("255.255.255.255", True))
        self.assertFalse(ufw.util._valid_dotted_quads("a.255.255.255", False))
        self.assertFalse(ufw.util._valid_dotted_quads("255.255.255", False))
        self.assertFalse(ufw.util._valid_dotted_quads("255.255.255", False))
        self.assertFalse(ufw.util._valid_dotted_quads("255.255.255.256", False))
        self.assertTrue(ufw.util._valid_dotted_quads("255.255.255.255", False))

    def test__dotted_netmask_to_cidr(self):
        """Test _dotted_netmask_to_cidr()"""
        # Fill in gaps that can't be tested via other tests
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util._dotted_netmask_to_cidr, "255.255.255.255", True
        )
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util._dotted_netmask_to_cidr, "255.255.255.256", False
        )

    def test__cidr_to_dotted_netmask(self):
        """Test _cidr_to_dotted_netmask()"""
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util._cidr_to_dotted_netmask, "32", True
        )
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util._cidr_to_dotted_netmask, "33", False
        )

    def test_cidr_to_dotted_to_cidr(self):
        """Test _cidr_to_dotted_netmask() and _dotted_netmask_to_cidr()"""
        for m in range(0, 33):
            cidr = str(m)
            dotted = ufw.util._cidr_to_dotted_netmask(cidr, False)
            reverse = ufw.util._dotted_netmask_to_cidr(dotted, False)
            self.assertEqual(
                cidr,
                reverse,
                "cidr=%s, dotted=%s, reverse=%s" % (cidr, dotted, reverse),
            )

    def test__address4_to_network(self):
        """Test _address4_to_network()"""
        n = ufw.util._address4_to_network("192.168.1.1/16")
        self.assertEqual(n, "192.168.0.0/16")
        n = "192.168.1.1"
        self.assertEqual(n, ufw.util._address4_to_network(n))
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util._address4_to_network, "192.168.1.1/16/16"
        )

    def test__address6_to_network(self):
        """Test _address6_to_network()"""
        n = ufw.util._address6_to_network("ff81::1/15")
        self.assertEqual(n, "ff80::/15")
        n = "ff80::1"
        self.assertEqual(n, ufw.util._address6_to_network(n))
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util._address6_to_network, "ff80::1/16/16"
        )

    def test_in_network(self):
        """Test in_network()"""
        for i in range(0, 33):
            self.assertTrue(ufw.util.in_network("10.2.0.1", "10.2.0.1/%d" % i, False))
        self.assertFalse(ufw.util.in_network("10.2.0.1", "10.2.0.0/32", False))
        self.assertTrue(ufw.util.in_network("11.0.0.1", "10.2.0.1/7", False))
        self.assertFalse(ufw.util.in_network("11.0.0.1", "10.2.0.1/8", False))
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util.in_network, "10.2.0.1", "10.2.0.1/33", False
        )
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util.in_network, "10.2.0.1234", "10.2.0.1/24", False
        )
        self.assertTrue(ufw.util.in_network("10.2.0.1", "0.0.0.0/0", False))
        self.assertTrue(ufw.util.in_network("10.2.0.1/26", "10.2.0.1/24", False))
        tests.unit.support.check_for_exception(
            self,
            ValueError,
            ufw.util.in_network,
            "10.2.0.1/16/16",
            "10.2.0.1/24",
            False,
        )
        self.assertTrue(ufw.util.in_network("0.0.0.0", "10.2.0.1/24", False))

        for i in range(0, 129):
            self.assertTrue(ufw.util.in_network("ff80::1", "ff80::1/%d" % i, True))
        self.assertFalse(ufw.util.in_network("ff80::1", "ff80::0/128", True))
        self.assertTrue(ufw.util.in_network("ff81::1", "ff80::1/15", True))
        self.assertFalse(ufw.util.in_network("ff81::1", "ff80::1/16", True))
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util.in_network, "ff80::1", "ff80::1/129", True
        )
        tests.unit.support.check_for_exception(
            self, ValueError, ufw.util.in_network, "gf80::1", "ff80::1/64", True
        )
        self.assertTrue(ufw.util.in_network("ff80::1", "::/0", True))
        self.assertTrue(ufw.util.in_network("::/0", "ff80::1/64", True))

    def test__find_system_iptables(self):
        """Test _find_system_iptables()"""
        import unittest.mock

        # pin os.path.exists both ways so the result doesn't depend on
        # whether the host has iptables installed
        with unittest.mock.patch("os.path.exists", return_value=True):
            self.assertEqual(ufw.util._find_system_iptables(), "/sbin/iptables")

        with unittest.mock.patch("os.path.exists", return_value=False):
            tests.unit.support.check_for_exception(
                self, OSError, ufw.util._find_system_iptables
            )

    def test_get_iptables_version(self):
        """Test get_iptables_version()"""
        tests.unit.support.check_for_exception(
            self, OSError, ufw.util.get_iptables_version, "iptables-nonexistent"
        )
        try:
            v = ufw.util.get_iptables_version()
        except OSError:
            # No real iptables on the host; use the harness's fake.
            v = ufw.util.get_iptables_version(
                os.path.join(ufw.common.iptables_dir, "iptables")
            )
        self.assertTrue(re.match(r"^[0-9]", v))

    def test_get_netfilter_capabilities(self):
        """Test get_netfilter_capabilities()"""
        # Verify we are root check
        tests.unit.support.check_for_exception(
            self, OSError, ufw.util.get_netfilter_capabilities
        )

        # use fake iptables to verify other bits of the code
        exe = os.path.join(ufw.common.iptables_dir, "iptables")
        ufw.util.get_netfilter_capabilities(exe=exe, do_checks=False)

        exe = os.path.join(ufw.common.iptables_dir, "ip6tables")
        ufw.util.get_netfilter_capabilities(exe=exe, do_checks=False)

        # exe=None resolves via _find_system_iptables(); pin it to the
        # harness fake so the result is host-independent
        import unittest.mock

        with unittest.mock.patch.object(
            ufw.util,
            "_find_system_iptables",
            return_value=os.path.join(ufw.common.iptables_dir, "iptables"),
        ):
            caps = ufw.util.get_netfilter_capabilities(exe=None, do_checks=False)
        self.assertTrue(isinstance(caps, list))

    def test_parse_netstat_output(self):
        """Test parse_netstat_output()"""
        # parse_netstat_output only returns LISTEN sockets, which may not
        # exist in all test environments. Just verify it doesn't crash
        # and returns a valid dict (empty is valid).
        s = ufw.util.parse_netstat_output(False)
        self.assertTrue(isinstance(s, dict))
        s = ufw.util.parse_netstat_output(True)
        self.assertTrue(isinstance(s, dict))

    def test_parse_netstat_output_mocked(self):
        """Test parse_netstat_output() with mocked /proc/net data"""
        import unittest.mock as mock
        import tempfile
        import os

        # Real /proc/net data captured from live listeners
        # TCP: port 9999 (270F hex) LISTEN (0A), port 80 (0050 hex) LISTEN (0A),
        #      port 8080 (1F90 hex) TIME_WAIT (06) - should be filtered out
        tcp_data = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:270F 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 42166299 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   2: 0100007F:1F90 00000000:0000 06 00000000:00000000 03:00001063 00000000     0        0 67890 3 0000000000000000
"""

        # UDP: port 9998 (270E hex), port 53 (0035 hex) - all states included
        udp_data = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
 6033: 0100007F:270E 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 42166317 2 0000000000000000 0
 6034: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 23456 2 0000000000000000 0
"""

        # TCP6: port 9997 (270D hex) LISTEN (0A), port 80 (0050 hex) LISTEN (0A)
        tcp6_data = """  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:270D 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 42162559 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 34567 1 0000000000000000 100 0 0 10 0
"""

        # UDP6: port 9996 (270C hex), port 53 (0035 hex)
        udp6_data = """  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
 6031: 00000000000000000000000001000000:270C 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 42161567 2 0000000000000000 0
 6032: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 45678 2 0000000000000000 0
"""

        with tempfile.TemporaryDirectory() as tmpdir:
            # Create mock /proc/net files
            proc_net = os.path.join(tmpdir, "net")
            os.makedirs(proc_net)

            with open(os.path.join(proc_net, "tcp"), "w") as f:
                f.write(tcp_data)
            with open(os.path.join(proc_net, "udp"), "w") as f:
                f.write(udp_data)
            with open(os.path.join(proc_net, "tcp6"), "w") as f:
                f.write(tcp6_data)
            with open(os.path.join(proc_net, "udp6"), "w") as f:
                f.write(udp6_data)

            # Patch open() to redirect /proc/net/* to our tmpdir
            original_open = open

            def mock_open(filename, *args, **kwargs):
                if isinstance(filename, str) and filename.startswith("/proc/net/"):
                    protocol = os.path.basename(filename)
                    mock_file = os.path.join(proc_net, protocol)
                    return original_open(mock_file, *args, **kwargs)
                return original_open(filename, *args, **kwargs)

            with mock.patch("builtins.open", side_effect=mock_open):
                # Test IPv4 (tcp + udp)
                result = ufw.util.parse_netstat_output(False)

                # Should have entries for tcp and udp protocols
                self.assertTrue(len(result) > 0, "Expected non-empty result for IPv4")

                # Check for TCP entries (ports 9999=270F and 80=0050)
                self.assertTrue("tcp" in result, "Expected tcp protocol in result")
                self.assertTrue(
                    "9999" in result["tcp"] or "80" in result["tcp"],
                    "Expected port 9999 or 80 in tcp results",
                )

                # Check for UDP entries (ports 9998=270E and 53=0035)
                self.assertTrue("udp" in result, "Expected udp protocol in result")
                self.assertTrue(
                    "9998" in result["udp"] or "53" in result["udp"],
                    "Expected port 9998 or 53 in udp results",
                )

                # Test IPv6 (tcp6 + udp6)
                result6 = ufw.util.parse_netstat_output(True)

                # Should have entries for tcp6 and udp6 protocols
                self.assertTrue(len(result6) > 0, "Expected non-empty result for IPv6")

                # Check for TCP6 entries (ports 9997=270D and 80=0050)
                self.assertTrue(
                    "tcp6" in result6 or "tcp" in result6,
                    "Expected tcp6 or tcp protocol in IPv6 result",
                )
                # Get the tcp6 dict (could be keyed as "tcp6" or "tcp")
                tcp6_dict = result6.get("tcp6", result6.get("tcp", {}))
                self.assertTrue(
                    "9997" in tcp6_dict or "80" in tcp6_dict,
                    "Expected port 9997 or 80 in tcp6 results",
                )

                # Check for UDP6 entries (ports 9996=270C and 53=0035)
                self.assertTrue(
                    "udp6" in result6 or "udp" in result6,
                    "Expected udp6 or udp protocol in IPv6 result",
                )
                # Get the udp6 dict (could be keyed as "udp6" or "udp")
                udp6_dict = result6.get("udp6", result6.get("udp", {}))
                self.assertTrue(
                    "9996" in udp6_dict or "53" in udp6_dict,
                    "Expected port 9996 or 53 in udp6 results",
                )

    def _fake_ioctl(self, addrs):
        """An ioctl that answers SIOCGIFADDR like the kernel: the interface
        name comes first in the buffer and the address is returned at bytes
        20:24. An interface that is not in addrs has no address."""

        def fake_ioctl(_fd, _request, arg):
            ifname = arg.split(b"\0", 1)[0].decode()
            if ifname not in addrs:
                raise IOError(errno.EADDRNOTAVAIL, "Cannot assign requested address")
            return b"\0" * 20 + socket.inet_aton(addrs[ifname])

        return fake_ioctl

    def test_get_ip_from_if(self):
        """Test get_ip_from_if()"""
        import gc
        import unittest.mock
        import warnings

        # mock the SIOCGIFADDR ioctl so the result doesn't depend on the
        # host's interfaces; the str -> bytes struct.pack() argument
        # conversion still runs for real. The socket used for the ioctl must
        # be closed whether the interface has an address or not. Free what
        # earlier tests left behind first, so that it isn't reported here.
        gc.collect()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with unittest.mock.patch(
                "fcntl.ioctl", self._fake_ioctl({"lo": "127.0.0.1"})
            ):
                ip = ufw.util.get_ip_from_if("lo", False)
                tests.unit.support.check_for_exception(
                    self, IOError, ufw.util.get_ip_from_if, "eth0", False
                )
            gc.collect()
        self.assertEqual(ip, "127.0.0.1")
        self.assertEqual([], [str(w.message) for w in caught])

        tests.unit.support.check_for_exception(
            self, IOError, ufw.util.get_ip_from_if, "nonexistent", False
        )

        # a socket that can't be created is not a missing device: the error
        # is passed on as it is
        with unittest.mock.patch(
            "socket.socket", side_effect=OSError(errno.EMFILE, "Too many open files")
        ):
            with self.assertRaises(OSError) as cm:
                ufw.util.get_ip_from_if("lo", False)
        self.assertEqual(cm.exception.errno, errno.EMFILE)

    # lo has one address. eth0 has a link-local address and then a global
    # one: the last address of an interface is the one that is used.
    PROC_IF_INET6 = (
        "00000000000000000000000000000001 01 80 10 80       lo\n"
        "fe80000000000000505400fffe35925b 02 40 20 80     eth0\n"
        "20010db8000000000000000000000001 02 40 00 00     eth0\n"
    )

    def test_get_ip_from_if_v6(self):
        """Test get_ip_from_if() - IPv6"""
        import unittest.mock

        # crafted /proc/net/if_inet6, so the result doesn't depend on the
        # host having IPv6: the address is normalized and has the prefix
        # length unless it is a host address (/128)
        with unittest.mock.patch("os.path.exists", return_value=True):
            for ifname, expected in (("lo", "::1"), ("eth0", "2001:db8::1/64")):
                m = unittest.mock.mock_open(read_data=self.PROC_IF_INET6)
                with unittest.mock.patch("builtins.open", m):
                    self.assertEqual(ufw.util.get_ip_from_if(ifname, True), expected)
                m.assert_called_once_with("/proc/net/if_inet6")

            # no such interface
            m = unittest.mock.mock_open(read_data=self.PROC_IF_INET6)
            with unittest.mock.patch("builtins.open", m):
                tests.unit.support.check_for_exception(
                    self, IOError, ufw.util.get_ip_from_if, "eth1", True
                )

        # no IPv6 on the host
        with unittest.mock.patch("os.path.exists", return_value=False):
            tests.unit.support.check_for_exception(
                self, OSError, ufw.util.get_ip_from_if, "lo", True
            )

    def test_get_if_from_ip(self):
        """Test get_if_from_ip()"""
        import unittest.mock

        # not an address at all
        tests.unit.support.check_for_exception(
            self, IOError, ufw.util.get_if_from_ip, "nonexistent"
        )

        # IPv4: crafted /proc/net/dev (headers have no ':' and are skipped)
        # with the address of each interface from a mocked ioctl. eth1 has
        # no address and is skipped.
        proc_net_dev = (
            "Inter-|   Receive                    |  Transmit\n"
            " face |bytes    packets errs        |bytes    packets errs\n"
            "    lo: 1912 21    0    0    0     0. 1912 21    0    0    0\n"
            "  eth1:    0  0    0    0    0     0.    0  0    0    0    0\n"
            "  eth0: 4919 41    0    0    0     0. 4919 41    0    0    0\n"
        )
        fake_ioctl = self._fake_ioctl({"lo": "127.0.0.1", "eth0": "10.0.0.1"})

        for addr, expected in (
            ("10.0.0.1", "eth0"),
            ("127.0.0.1", "lo"),
            ("127.255.255.255", ""),
        ):
            m = unittest.mock.mock_open(read_data=proc_net_dev)
            with unittest.mock.patch("builtins.open", m):
                with unittest.mock.patch("fcntl.ioctl", fake_ioctl):
                    self.assertEqual(ufw.util.get_if_from_ip(addr), expected)
            m.assert_called_once_with("/proc/net/dev")

        # IPv6: crafted /proc/net/if_inet6 (the eth0 entries match by their
        # /64 networks)
        with unittest.mock.patch("os.path.exists", return_value=True):
            for addr, expected in (
                ("2001:db8::42", "eth0"),
                ("fe80::1", "eth0"),
                ("2001:db9::1", ""),
            ):
                m = unittest.mock.mock_open(read_data=self.PROC_IF_INET6)
                with unittest.mock.patch("builtins.open", m):
                    self.assertEqual(ufw.util.get_if_from_ip(addr), expected)
                m.assert_called_once_with("/proc/net/if_inet6")

        # no IPv6 on the host
        with unittest.mock.patch("os.path.exists", return_value=False):
            tests.unit.support.check_for_exception(
                self, OSError, ufw.util.get_if_from_ip, "::1"
            )

    def test__get_proc_inodes(self):
        """Test _get_proc_inodes()"""
        inodes = ufw.util._get_proc_inodes()
        self.assertTrue(len(inodes) > 0)

    def test__read_proc_net_protocol(self):
        """Test _read_proc_net_protocol()"""
        res = ufw.util._read_proc_net_protocol("tcp")
        # self.assertTrue(len(res) > 0)
        if len(res) <= 0:
            print("(TODO: fake-netstat) could not find tcp entries")

        res = ufw.util._read_proc_net_protocol("udp")
        # self.assertTrue(len(res) > 0)
        if len(res) <= 0:
            print("(TODO: fake-netstat) could not find udp entries")

    # covered by other tests
    # def test_convert_proc_address(self):
    #    '''Test convert_proc_address()'''

    def test_get_netstat_output(self):
        """Test get_netstat_output()"""
        s = ufw.util.get_netstat_output(True)
        # self.assertTrue("tcp" in s)
        # self.assertTrue("udp" in s)
        if "tcp" not in s:
            print("(TODO: fake-netstat) could not find tcp in:\n%s" % s)
        if "udp" not in s:
            print("(TODO: fake-netstat) could not find udp in:\n%s" % s)

        s = ufw.util.get_netstat_output(False)
        # self.assertTrue("tcp" in s)
        # self.assertTrue("udp" in s)
        if "tcp" not in s:
            print("(TODO: fake-netstat) could not find tcp in:\n%s" % s)
        if "udp" not in s:
            print("(TODO: fake-netstat) could not find udp in:\n%s" % s)

    def test_hex_encode(self):
        """Test hex_encode() output"""
        s = "foo👍bar字baz"
        expected = "666f6ff09f918d626172e5ad9762617a"

        result = ufw.util.hex_encode(s)
        self.assertEqual(expected, result)

    def test_hex_decode(self):
        """Test hex_decode() output"""
        s = "666f6ff09f918d626172e5ad9762617a"
        expected = "foo👍bar字baz"
        result = ufw.util.hex_decode(s)
        self.assertEqual(expected, result)

        # test odd length string mitigation by truncating one hex-digit. This
        # should result in the last (odd) hex digit being dropped and a decoded
        # string of one less character
        expected = "foo👍bar字ba"
        result = ufw.util.hex_decode(s[:-1])
        self.assertEqual(expected, result)

        # test odd length string mitigation by removing first hex-digit. This
        # should result in the last (odd) hex digit being dropped, but since
        # the first hex digit was removed, the byte sequence is shifted by one
        # which causes the whole string to be 'backslashreplace'd.
        expected = "f\\xf6\\xff\t\\xf9\x18\\xd6&\x17.Z\\xd9v&\x17"
        result = ufw.util.hex_decode(s[1:])
        self.assertEqual(expected, result)

    def test_create_lock(self):
        """Test create_lock()"""
        lock = ufw.util.create_lock(dryrun=True)
        self.assertTrue(lock is None)
        ufw.util.release_lock(lock)

        self.tmpdir = tempfile.mkdtemp()
        fn = os.path.join(self.tmpdir, "lock")
        lock = ufw.util.create_lock(lockfile=fn, dryrun=False)
        self.assertTrue(lock is not None)
        ufw.util.release_lock(lock)

    def test__findpath(self):
        """Test _findpath()"""
        self.assertEqual(ufw.util._findpath("/etc/ufw", None), "/etc/ufw")
        self.assertEqual(ufw.util._findpath("/", "/prefix"), "/prefix")
        self.assertEqual(ufw.util._findpath("/etc/ufw", "/prefix"), "/prefix/etc/ufw")
        self.assertEqual(ufw.util._findpath("etc/ufw", "/prefix"), "/prefix/etc/ufw")

    def test_deprecated(self):
        """Test deprecated()"""

        def has_deprecated_arg():
            ufw.util.deprecated("ufw-test")

        table = {"ufw-test": ("some_func(): arg=None", "1.2")}
        with unittest.mock.patch.dict(ufw.util.DEPRECATIONS, table, clear=True):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                has_deprecated_arg()
                lineno = sys._getframe().f_lineno - 1
            self.assertRaises(KeyError, ufw.util.deprecated, "nonexistent")

        caught = tests.unit.support.deprecation_warnings(caught)
        self.assertEqual(1, len(caught), caught)
        self.assertIs(DeprecationWarning, caught[0].category)
        self.assertEqual(
            "some_func(): arg=None is deprecated and will be removed in ufw 1.2",
            str(caught[0].message),
        )
        # reported against the caller of the function with what is deprecated
        self.assertEqual((__file__, lineno), (caught[0].filename, caught[0].lineno))

    def test_deprecations_due_check(self):
        """Test the check that test_deprecations_not_due() relies on"""
        self.assertEqual((0, 36, 3), release("0.36.3"))
        self.assertEqual((0, 37, 0), release("0.37.0-rc.1"))
        self.assertEqual((0, 38), release("0.38rc1"))
        self.assertEqual((1,), release("1"))
        self.assertEqual((), release("#VERSION#"))

        table = {
            "b": ("b()", "0.38"),
            "a": ("a()", "0.38"),
            "later": ("later()", "0.40"),
            "next-major": ("major()", "1.0"),
        }
        for version in ("0.36.3", "0.37", "0.37.0-rc.1", "0.37.99"):
            self.assertEqual([], deprecations_due(version, table), version)
        for version in ("0.38", "0.38.0-rc.1", "0.38rc1", "0.38.1", "0.39.2"):
            self.assertEqual(["a", "b"], deprecations_due(version, table), version)
        self.assertEqual(["a", "b", "later"], deprecations_due("0.40", table))
        for version in ("1.0", "1.0.0-rc.1", "2.1"):
            self.assertEqual(
                ["a", "b", "later", "next-major"],
                deprecations_due(version, table),
                version,
            )

    def test_deprecations_not_due(self):
        """Test that nothing in DEPRECATIONS outlives its release"""
        for name, (what, removed_in) in ufw.util.DEPRECATIONS.items():
            self.assertTrue(what, name)
            # removals are for a 'major.minor' release
            self.assertRegex(removed_in, r"^\d+\.\d+$", name)

        setup_cfg = os.path.join(os.path.dirname(__file__), "..", "..", "setup.cfg")
        config = configparser.ConfigParser()
        self.assertEqual([setup_cfg], config.read(setup_cfg))
        version = config["metadata"]["version"]
        self.assertEqual(3, len(release(version)), version)

        self.assertEqual(
            [],
            deprecations_due(version, ufw.util.DEPRECATIONS),
            "ufw %s still has what was to be removed: remove it and its "
            "entry in ufw.util.DEPRECATIONS" % version,
        )


def test_main():  # used by runner.py
    tests.unit.support.run_unittest(UtilTestCase)


if __name__ == "__main__":  # used when standalone
    unittest.main()
