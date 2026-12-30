"""Tests the parts of setup-tool/aol7patch.c that change files. Needs Windows and LLVM."""
import ctypes
import os
import random
import re
import shutil
import struct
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
        subprocess.run([CLANG, "-shared", "-DTEST", "-Wno-deprecated-declarations", "-o", library, TOOL / "aol7patch.c",
                        "-luser32", "-lshell32", "-ladvapi32", "-lwsock32", "-lole32", "-Wl,/export:tr", "-Wl,/export:speak_german"], check=True, capture_output=True)
        cls.tool = ctypes.CDLL(str(library))
        cls.tool.crc32.restype = ctypes.c_uint32
        cls.tool.patch_client.restype = cls.tool.change_hosts.restype = cls.tool.set_sounds.restype = cls.tool.set_servers.restype = ctypes.c_char_p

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
        self.assertEqual(len(re.findall(r"#define CRC_", (TOOL / "aol7patch.h").read_text())), len(patch_client.TESTED))

    def test_addresses(self):
        def read(text):
            address = ctypes.create_string_buffer(16)
            return address.value.decode() if self.tool.read_address(text.encode(), address) else None
        for text, expected in (("192.0.2.10", "192.0.2.10"), (" 192.0.2.10\r\n", "192.0.2.10"), ("010.000.002.007", "10.0.2.7")):
            self.assertEqual(read(text), expected)
        for text in ("", "192.0.2", "192.0.2.256", "192.0.2.1.5", "1.2.3.", "a.b.c.d", "example.com", "192.0.2.1:5190",
                     "1..2.3", "-1.2.3.4", "0.0.0.0", "255.255.255.255", "1.2.3.4 5", "99999999999.1.1.1"):
            self.assertIsNone(read(text), text)

    def servers(self, text):
        found = ((ctypes.c_char * 16) * 8)()
        count = self.tool.read_servers(text, found)
        return [found[i].value.decode() for i in range(count)] if count >= 0 else None

    def test_server_lists(self):
        self.assertEqual(self.servers(b""), [])
        self.assertEqual(self.servers(b"192.0.2.10"), ["192.0.2.10"])
        self.assertEqual(self.servers(b"# mine\r\n 192.0.2.11 \r\n\r\n192.0.2.10\n192.0.2.011\n"), ["192.0.2.11", "192.0.2.10"])
        for bad in (b"192.0.2.10\nexample.com", b"x" * 500, b"192.0.2.10 192.0.2.11", b"192.0.2.10" + b" " * 90 + b"9",
                    b"".join(b"192.0.2.%d\n" % i for i in range(9))):
            expected = ["192.0.2.10"] if b" " * 90 in bad else None  # beyond a line's length nothing is read
            self.assertEqual(self.servers(bad), expected, bad[:30])
        self.assertEqual(len(self.servers(b"".join(b"192.0.2.%d\n" % i for i in range(8)))), 8)

    def keep(self, *addresses, encrypted=False):
        found = ((ctypes.c_char * 16) * 8)(*((ctypes.c_char * 16)(*a) for a in addresses))
        return self.tool.set_servers(os.fsencode(self.aol), os.fsencode(self.desktop), os.fsencode(self.program), found, len(addresses), encrypted)

    def test_starter_comes_and_goes_with_the_list(self):
        self.desktop, self.program = self.aol / "desktop", self.aol / "setup.exe"
        self.desktop.mkdir()
        self.program.write_bytes(b"program")
        link, starter, kept = self.desktop / "Start AOL.lnk", self.aol / "aol7start.exe", self.aol / "aol7servers.txt"
        before = self.contents()
        self.assertIsNone(self.keep(b"192.0.2.10"))
        self.assertEqual(kept.read_bytes(), b"192.0.2.10\r\n")
        self.assertFalse(link.exists() or starter.exists())
        for order in ((b"192.0.2.11", b"192.0.2.10"), (b"192.0.2.10", b"192.0.2.11")):
            self.assertIsNone(self.keep(*order))
            self.assertEqual(kept.read_bytes(), b"\r\n".join(order) + b"\r\n")
            self.assertEqual(starter.read_bytes(), b"program")
            self.assertIn("aol7start.exe".encode("utf-16le"), link.read_bytes())
        self.assertIsNone(self.keep())
        self.assertEqual(self.contents(), before)
        link.write_bytes(b"the player's own")
        self.assertIsNone(self.keep())
        self.assertTrue(link.exists())

    def test_encrypted_server_needs_the_starter(self):
        self.desktop, self.program = self.aol / "desktop", self.aol / "setup.exe"
        self.desktop.mkdir()
        self.program.write_bytes(b"program")
        before = self.contents()
        self.assertIsNone(self.keep(b"192.0.2.10", encrypted=True))
        for _ in range(2):  # again over the read-only copy a CD leaves
            (self.aol / "aol7start.exe").chmod(0o444)
            self.assertIsNone(self.keep(b"192.0.2.10", encrypted=True))
        (self.aol / "aol7start.exe").chmod(0o444)
        self.assertTrue((self.desktop / "Start AOL.lnk").exists() and (self.aol / "aol7start.exe").exists())
        (self.aol / "192.0.2.10.crt").write_bytes(b"certificate")
        self.assertIsNone(self.keep())
        self.assertEqual(self.contents(), before)

    def test_language(self):
        """English unless German was chosen; Start AOL asks for the same choice."""
        folder, before = os.fsencode(self.aol), self.contents()
        self.assertFalse(self.tool.wants_german(folder) or self.tool.wants_german(b""))
        for _ in range(2):
            self.assertTrue(self.tool.save_language(folder, True))
            self.assertTrue(self.tool.wants_german(folder))
        for _ in range(2):  # English, and Undo
            self.assertTrue(self.tool.save_language(folder, False))
            self.assertEqual(self.contents(), before)
        self.tool.tr.restype = ctypes.c_char_p
        self.assertEqual(self.tool.tr(b"&Remove"), b"&Remove")
        self.tool.speak_german(True)
        self.assertEqual(self.tool.tr(b"Close"), "Schließen".encode("cp1252"))
        self.assertEqual(self.tool.tr(b"not known"), b"not known")
        self.tool.speak_german(False)
        self.assertEqual(self.tool.tr(b"Close"), b"Close")

    def shortcut(self, path, target):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.assertTrue(self.tool.make_shortcut(os.fsencode(path), os.fsencode(target), os.fsencode(target.parent), os.fsencode(target)))

    def opens(self, path):
        target = ctypes.create_string_buffer(260)
        return Path(os.fsdecode(target.value)).name if self.tool.shortcut_target(os.fsencode(path), target) else None

    def icons(self):
        """A PC with AOL's shortcuts and others. Returns the folder of its menus."""
        for name in ("aol.exe", "aoltray.exe", "aol7start.exe", "other.exe"):
            (self.aol / name).write_bytes(b"program")
        second = self.aol / "AOL 6" / "aol.exe"
        second.parent.mkdir()
        second.write_bytes(b"program")
        menu = self.aol / "menu"
        self.shortcut(menu / "America Online 7.0.lnk", self.aol / "aol.exe")
        self.shortcut(menu / "Programs" / "America Online" / "America Online 7.0.lnk", self.aol / "aol.exe")
        self.shortcut(menu / "Programs" / "America Online" / "System Information.lnk", self.aol / "other.exe")
        self.shortcut(menu / "Programs" / "StartUp" / "Tray Icon.lnk", self.aol / "aoltray.exe")
        self.shortcut(menu / "Programs" / "AOL 6.lnk", second)
        (menu / "broken.lnk").write_bytes(b"no shortcut")
        return menu

    def replace(self, menu, deep=8):
        return self.tool.replace_shortcuts(os.fsencode(self.aol), os.fsencode(menu), deep)

    def test_start_aol_replaces_the_icons(self):
        menu = self.icons()
        before = self.contents()
        for _ in range(2):  # the second time there is nothing to do
            self.assertTrue(self.replace(menu))
            self.assertEqual({str(p.relative_to(menu)): self.opens(p) for p in menu.rglob("*.lnk")}, {
                "Start AOL.lnk": "aol7start.exe", r"Programs\America Online\Start AOL.lnk": "aol7start.exe",
                r"Programs\America Online\System Information.lnk": "other.exe", r"Programs\AOL 6.lnk": "aol.exe", "broken.lnk": None})
            self.assertEqual(len(list((self.aol / "aol7icons").iterdir())), 6)
        self.assertTrue(self.tool.restore_shortcuts(os.fsencode(self.aol)))
        self.assertEqual(self.contents(), before)
        self.assertFalse((self.aol / "aol7icons").exists())
        self.assertTrue(self.tool.restore_shortcuts(os.fsencode(self.aol)))

    def test_only_this_folder(self):
        menu = self.icons()
        self.assertTrue(self.replace(menu, 0))
        self.assertTrue((menu / "Start AOL.lnk").exists())
        self.assertTrue((menu / "Programs" / "America Online" / "America Online 7.0.lnk").exists())

    def test_offer_of_windows_98(self):
        menu, offer = self.icons(), self.aol / "Online Services" / "AOL" / "AOLSETUP.EXE"
        offer.parent.mkdir(parents=True)
        offer.write_bytes(b"program")
        for place in (menu, menu / "Programs" / "Online Services"):
            self.shortcut(place / "America Online.lnk", offer)
        self.shortcut(menu / "Free Trial.lnk", offer)
        before = self.contents()
        self.assertTrue(self.replace(menu))  # as the Start menu: the folder with offers stays
        self.assertTrue((menu / "America Online.lnk").exists())
        self.assertTrue(self.replace(menu, 0))  # as the desktop
        self.assertFalse((menu / "America Online.lnk").exists())
        self.assertFalse((menu / "Free Trial.lnk").exists())
        self.assertTrue((menu / "Programs" / "Online Services" / "America Online.lnk").exists())
        self.assertTrue(self.tool.restore_shortcuts(os.fsencode(self.aol)))
        self.assertEqual(self.contents(), before)

    def test_icons_that_changed_meanwhile(self):
        menu = self.icons()
        self.shortcut(menu / "Programs" / "America Online" / "Start AOL.lnk", self.aol / "other.exe")  # the player's own
        self.assertTrue(self.replace(menu))
        self.assertEqual(self.opens(menu / "Programs" / "America Online" / "Start AOL.lnk"), "other.exe")
        self.shortcut(menu / "America Online 7.0.lnk", self.aol / "aol.exe")  # AOL was installed again
        self.assertTrue(self.replace(menu))
        self.assertFalse((menu / "America Online 7.0.lnk").exists())
        shutil.rmtree(menu / "Programs" / "StartUp")
        self.assertFalse(self.tool.restore_shortcuts(os.fsencode(self.aol)))  # nowhere to put it, so it is not lost
        self.assertEqual(self.opens(next((self.aol / "aol7icons").glob("*.lnk"))), "aoltray.exe")
        self.assertEqual(self.opens(menu / "America Online 7.0.lnk"), "aol.exe")
        self.assertFalse((menu / "Start AOL.lnk").exists())
        self.assertEqual(self.opens(menu / "Programs" / "America Online" / "Start AOL.lnk"), "other.exe")

    def test_hosts_file_that_is_right_is_not_written(self):
        after = self.change(b"127.0.0.1 localhost\r\n", b"192.0.2.10")
        with open(self.hosts, "rb"):  # cannot be replaced now
            os.utime(self.hosts, (1, 1))
            self.assertEqual(self.change(None, b"192.0.2.10"), after)
        self.assertEqual(self.hosts.stat().st_mtime, 1)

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

    def script_runner(self, size=0x8040):
        """A stand-in for AOL's csl.cct: the same layout, random contents, and its fingerprint set as known."""
        data = bytearray(random.Random(1).randbytes(0x6000).ljust(size, b"\1"))
        data[0xE0:0x400] = bytes(0x320)
        for at, value in ((0x3C, 0xE0), (0xE0, 0x4550), (0xE6, 5), (0x130, 0xA000), (0x160, 0x40FC), (0x164, 0x78),
                          (0x1210, 0x6AD01166), (0x50F4, 0x6AD024A0)):
            struct.pack_into("<I", data, at, value)
        for name, start, end in (("csl_code_crc", 0x1000, 0x4000), ("csl_data_crc", 0x5000, 0x6000)):
            ctypes.c_uint32.in_dll(self.tool, name).value = zlib.crc32(data[start:end])
        return bytes(data)

    def sounds(self, wav=b"sound"):
        return self.tool.set_sounds(os.fsencode(self.aol), wav, len(wav or b""))

    def install(self, runner, script=None, title="Direct TCP/IP Connection"):
        (self.aol / "csl").mkdir(exist_ok=True)
        source = (TOOL / "dialup.c").read_text()
        lines = re.search(r"SCRIPT\[\] =(.*?);", source, re.S)[1].replace("TITLE_LINE", re.search(r"define TITLE_LINE (.*)", source)[1])
        self.script = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', lines)).encode().decode("unicode_escape").replace("%s", title).encode()
        self.files = [self.aol / "tool" / "csl.cct", self.aol / "csl" / "tcp.csl"]
        self.files[0].write_bytes(runner)
        self.files[1].write_bytes(self.script if script is None else script)

    def contents(self):
        return {str(p.relative_to(self.aol)): p.read_bytes() for p in self.aol.rglob("*") if p.is_file()}

    def test_sounds_and_undo(self):
        for size in (0x8000, 0x803D, 0x8040, 0x9000):
            with self.subTest(size):
                self.install(self.script_runner(size))
                before = self.contents()
                self.assertFalse(self.tool.has_sounds(os.fsencode(self.aol)))
                self.assertIsNone(self.sounds(None))  # nothing to undo
                self.assertEqual(self.contents(), before)
                self.assertIsNone(self.sounds())
                self.assertTrue(self.tool.has_sounds(os.fsencode(self.aol)))
                after = self.contents()
                self.assertEqual(after["dialup.wav"], b"sound")
                self.assertIn(b'TITLE "%s\\dialup.wav"' % os.fsencode(self.aol), after["csl\\tcp.csl"])
                self.assertEqual(len(after["tool\\csl.cct"]), 0xA000)
                self.assertIsNone(self.sounds())  # again changes nothing more
                self.assertEqual(self.contents(), after)
                self.assertIsNone(self.sounds(None))
                self.assertEqual(self.contents(), before)

    def test_sounds_in_german(self):
        self.install(self.script_runner(), title="Direkte TCP/IP Verbindung")
        before = self.contents()
        for _ in range(2):  # again changes nothing more
            self.assertIsNone(self.sounds())
            self.assertTrue(self.tool.has_sounds(os.fsencode(self.aol)))
            script = self.files[1].read_bytes()
            for text in ('TITLE       "Direkte TCP/IP Verbindung"', "Schritt 2: Wähle 555-0100...", "Schritt 3: Verbunden mit"):
                self.assertIn(text.encode("cp1252"), script)
            self.assertNotIn(b"%", script)
            self.assertLess(len(script), 1024 - 200)  # wsprintf's limit, with the longest folder
        self.assertIsNone(self.sounds(None))
        self.assertEqual(self.contents(), before)
        self.install(self.script_runner(), title="Connexion TCP/IP directe")  # not known
        self.assertIn(b"different", self.sounds())

    def test_sounds_are_on_unless_turned_off(self):
        wants = lambda: bool(self.tool.wants_sounds(os.fsencode(self.aol)))
        self.install(self.script_runner(0x8000))
        self.assertTrue(wants() and self.tool.wants_sounds(b""))
        kept = self.aol / "aol7servers.txt"
        kept.write_bytes(b"192.0.2.10\r\n")  # set up without them
        self.assertFalse(wants())
        self.assertIsNone(self.sounds())
        self.assertTrue(wants())
        self.assertIsNone(self.sounds(None))
        kept.unlink()  # Undo
        self.assertTrue(wants())

    def test_sounds_refuse_unknown_files(self):
        runner = self.script_runner()
        changed = bytearray(runner)
        changed[0x2000] ^= 1
        for contents in ((bytes(changed), None), (runner, b"SUCCESS\r\n"), (b"", None), (runner[:0x7000], None), (runner + bytes(0x2000), None)):
            self.install(*contents)
            before = self.contents()
            self.assertIn(b"different", self.sounds())
            self.assertIsNone(self.sounds(None))
            self.assertEqual(self.contents(), before)
        self.files[0].unlink()
        self.assertIn(b"not found", self.sounds())
        self.assertIsNone(self.sounds(None))

    def test_sounds_while_aol_is_open(self):
        self.install(self.script_runner())
        before = self.contents()
        for busy in self.files:
            with open(busy, "rb"):
                self.assertIn(b"Close AOL", self.sounds())
            self.assertEqual(self.contents(), before)


if __name__ == "__main__":
    unittest.main()
