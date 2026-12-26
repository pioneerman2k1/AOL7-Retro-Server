"""Tests the parts of setup-tool/aol7setup.c that change files. Needs Windows and LLVM."""
import ctypes
import os
import random
import re
import shutil
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

import patch_client
from test_patch_client import program

TOOL = Path(__file__).with_name("setup-tool")
CLANG = shutil.which("clang") or shutil.which("clang", path=r"C:\Program Files\LLVM\bin")


@unittest.skipUnless(os.name == "nt" and CLANG, "needs Windows and clang")
class SetupToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = Path(tempfile.mkdtemp())
        library = cls.folder / "tool.dll"
        subprocess.run([CLANG, "-shared", "-DTEST", "-Wno-deprecated-declarations", "-o", library, TOOL / "aol7setup.c",
                        "-luser32", "-lshell32", "-ladvapi32", "-lwsock32"], check=True, capture_output=True)
        cls.tool = ctypes.CDLL(str(library))
        cls.tool.crc32.restype = ctypes.c_uint32
        cls.tool.patch_client.restype = cls.tool.change_hosts.restype = ctypes.c_char_p

    @classmethod
    def tearDownClass(cls):
        ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(cls.tool._handle))
        shutil.rmtree(cls.folder)

    def setUp(self):
        self.aol = Path(tempfile.mkdtemp(dir=self.folder))
        (self.aol / "tool").mkdir()
        self.file, self.hosts = self.aol / "tool" / "sec.cct", self.aol / "hosts"

    def patch(self, data, undo=False):
        self.file.write_bytes(data)
        known = ctypes.c_int(0)
        problem = self.tool.patch_client(os.fsencode(self.aol), undo, ctypes.byref(known))
        return problem, self.file.read_bytes(), known.value

    def test_same_result_as_patch_client(self):
        data = program()
        off = patch_client.patch(data)
        self.assertNotEqual(off, data)
        self.assertEqual(self.patch(data), (None, off, 0))
        self.assertEqual(self.patch(off), (None, off, 0))
        self.assertEqual(self.patch(off, undo=True), (None, data, 0))

    def test_same_opinion_on_damaged_files(self):
        data, rng = program(), random.Random(7)
        for _ in range(3000):
            bad = bytearray(data[:rng.choice([len(data), rng.randrange(len(data))])])
            for _ in range(rng.randrange(1, 6)):
                if bad:
                    bad[rng.randrange(len(bad))] = rng.choice([0, 1, 0x7F, 0xFF, rng.randrange(256)])
            try:
                expected = patch_client.find_flag(bytes(bad))
            except ValueError:
                expected = 0
            self.assertEqual(self.tool.find_flag(bytes(bad), len(bad)), expected)

    def test_unsupported_missing_or_open_file(self):
        problem, after, _ = self.patch(b"MZ something else")
        self.assertIn(b"not supported", problem)
        self.assertEqual(after, b"MZ something else")
        self.assertIn(b"not supported", self.patch(b"")[0])
        with open(self.file, "rb"):
            self.assertIn(b"Close AOL", self.tool.patch_client(os.fsencode(self.aol), 0, ctypes.byref(ctypes.c_int())))
        self.file.unlink()
        self.assertIn(b"not found", self.tool.patch_client(os.fsencode(self.aol), 0, ctypes.byref(ctypes.c_int())))
        self.assertIn(b"Choose", self.tool.patch_client(b"", 0, ctypes.byref(ctypes.c_int())))
        self.assertIn(b"Choose", self.tool.patch_client(b"x" * 5000, 0, ctypes.byref(ctypes.c_int())))

    def test_tested_builds_are_listed(self):
        self.assertEqual(self.tool.crc32(b"123456789", 9), zlib.crc32(b"123456789"))
        self.assertEqual(len(re.findall(r"#define CRC_", (TOOL / "aol7setup.h").read_text())), len(patch_client.TESTED))

    def test_addresses(self):
        def read(text):
            address = ctypes.create_string_buffer(16)
            return address.value.decode() if self.tool.read_address(text.encode(), address) else None
        for text, expected in (("192.0.2.10", "192.0.2.10"), (" 192.0.2.10\r\n", "192.0.2.10"), ("010.000.002.007", "10.0.2.7")):
            self.assertEqual(read(text), expected)
        for text in ("", "192.0.2", "192.0.2.256", "192.0.2.1.5", "1.2.3.", "a.b.c.d", "example.com", "192.0.2.1:5190",
                     "1..2.3", "-1.2.3.4", "0.0.0.0", "255.255.255.255", "1.2.3.4 5", "99999999999.1.1.1"):
            self.assertIsNone(read(text), text)

    def change(self, before, address):
        if before is not None:
            self.hosts.write_bytes(before)
        self.assertIsNone(self.tool.change_hosts(os.fsencode(self.hosts), address))
        self.assertFalse(self.hosts.with_name("hosts.new").exists())
        return self.hosts.read_bytes() if self.hosts.exists() else None

    def test_hosts(self):
        line = b"192.0.2.10\tAmericaOnline.aol.com\r\n"
        for before, after in (
                (None, line),
                (b"", line),
                (b"127.0.0.1 localhost\r\n", b"127.0.0.1 localhost\r\n" + line),
                (b"127.0.0.1 localhost", b"127.0.0.1 localhost\r\n" + line),
                (b"10.0.0.1 americaonline.AOL.com\r\n# note\r\n\r\n", b"# note\r\n\r\n" + line),
                (b"10.0.0.1 nas AmericaOnline.aol.com # mine\n", b"10.0.0.1 nas  # mine\n" + line),
                (b"10.0.0.1 AmericaOnline.aol.com nas\n", b"10.0.0.1  nas\n" + line),
                (b"# 10.0.0.1 AmericaOnline.aol.com\r\n", b"# 10.0.0.1 AmericaOnline.aol.com\r\n" + line),
                (b"10.0.0.1 xAmericaOnline.aol.com\r\n", b"10.0.0.1 xAmericaOnline.aol.com\r\n" + line)):
            with self.subTest(before):
                self.assertEqual(self.change(before, b"192.0.2.10"), after)
                self.assertEqual(self.change(None, b"192.0.2.10"), after)  # again changes nothing more
                self.assertEqual(self.change(None, None), after[:-len(line)])
                self.hosts.unlink()

    def test_large_hosts_file_is_kept(self):
        many = b"".join(b"0.0.0.0 ad%d.example\r\n" % i for i in range(100000))
        self.assertTrue(self.change(many, b"192.0.2.10").startswith(many))
        self.assertEqual(self.change(None, None), many)

    def test_first_original_is_kept_and_read_only_stays(self):
        self.hosts.write_bytes(b"127.0.0.1 localhost\r\n")
        self.hosts.chmod(0o444)
        self.change(None, b"192.0.2.10")
        self.change(None, b"192.0.2.11")
        self.assertFalse(os.access(self.hosts, os.W_OK))
        self.assertIn(b"192.0.2.11", self.hosts.read_bytes())
        old = self.hosts.with_name("hosts.old")
        self.assertEqual(old.read_bytes(), b"127.0.0.1 localhost\r\n")
        self.hosts.chmod(0o666)
        old.chmod(0o666)

    def test_undo_without_hosts_file(self):
        self.assertIsNone(self.change(None, None))


if __name__ == "__main__":
    unittest.main()
