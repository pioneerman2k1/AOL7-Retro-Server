"""Tests the relay for Windows 98 (setup-tool/relay98.c, secure.c, mail98.c, im98.c) on this PC, against the real server.

Needs Windows, and setup-tool/build.bat to have run once: it fetches and builds the encryption libraries.
"""
import html
import os
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock
import zlib
from pathlib import Path

import accounts
import bot
import chat
import fdo
import files
import mail
import names
import oscar
import p3
import sealed
import server
import test_files
import tunnel
import windows
from test_tunnel import Caller
from tunnel import ACK, SYN

TOOL = Path(__file__).with_name("setup-tool")
OBJECTS = TOOL / "libs" / "obj"
CLANG = shutil.which("clang") or shutil.which("clang", path=r"C:\Program Files\LLVM\bin")
HELPERS = sorted(Path(r"C:\Program Files\Microsoft Visual Studio").glob("*/*/VC/Tools/MSVC/*/lib/x86/libcmt.lib"))
OPENSSL = shutil.which("openssl")
MAIN = """
#include <windows.h>
#include "picotls.h"
#include "relay98.h"
#include "words.h"
void start(void) {
    static BYTE cert[MAX_CERT];
    size_t size;
    speak_german(GetFileAttributes("german") != 0xFFFFFFFF);
    if (relay_certificate("server.crt", cert, &size)) relay_run(relay_open(), ".", "127.0.0.1", cert, size);
    ExitProcess(1);
}
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def certificate(folder: Path, name: str):
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
                    "-subj", "/CN=aol7", "-keyout", folder / f"{name}.key", "-out", folder / f"{name}.crt"],
                   check=True, capture_output=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})


class Relay:
    """The relay program with its own folder, as on one PC."""

    def __init__(self, folder: Path, far: int):
        self.folder, self.port = folder, free_port()
        folder.mkdir()
        shutil.copy(folder.parent / "server.crt", folder)
        (folder / "main.c").write_text(MAIN)
        libs, cifra = TOOL / "libs" / "picotls", TOOL / "libs" / "picotls" / "deps" / "cifra" / "src"
        includes = (TOOL / "libc98", TOOL, libs / "include", cifra, libs / "deps" / "micro-ecc", TOOL / "libs" / "mlkem-native" / "mlkem")
        sources = [TOOL / f"{name}.c" for name in ("words", "relay98", "secure", "mail98", "im98", "buddies98", "styled98", "seal", "unpack")]
        subprocess.run([CLANG, "--target=i686-pc-windows-msvc", "-march=pentium", "-Os", "-ffreestanding", "-fno-builtin", "-nostdlib",
                        "-fno-stack-protector", "-fuse-ld=lld", "-Wno-everything", "-DLIBC98_NET", "-DTEST", "-DSILENCE=4",
                        "-D__thread=", "-DPTLS_HAVE_LOG=0", "-DPTLS_MINICRYPTO_HAVE_X25519MLKEM768=1", "-DuECC_PLATFORM=uECC_arch_other",
                        f"-DLOCAL_PORT={self.port}", f"-DSECURE_PORT={far}", *(f"-I{p}" for p in includes),
                        "-o", folder / "relay.exe", folder / "main.c", *sources, TOOL / "libc98" / "libc98.c", *OBJECTS.glob("*.obj"),
                        "-lkernel32", "-luser32", "-ladvapi32", "-lwsock32", HELPERS[-1],
                        "-Xlinker", "/entry:start", "-Xlinker", "/subsystem:console", "-Xlinker", "/safeseh:no"],
                       check=True, capture_output=True)
        self.start()

    def start(self):
        self.process = subprocess.Popen([self.folder / "relay.exe"], cwd=self.folder)
        time.sleep(0.3)

    def stop(self):
        self.process.kill()
        self.process.wait()


READY = os.name == "nt" and CLANG and HELPERS and OPENSSL and OBJECTS.exists()


@unittest.skipUnless(READY, "needs setup-tool/build.bat to have run")
class Relay98Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = Path(tempfile.mkdtemp())
        cls.far = free_port()
        for name in ("server", "other"):
            certificate(cls.folder, name)
        cls.relay = Relay(cls.folder / "pc", cls.far)
        cls.near = cls.relay.port

    @classmethod
    def tearDownClass(cls):
        cls.relay.stop()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def listen(self, name):
        """One connection of a server with this certificate; returns what it saw."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.folder / f"{name}.crt", self.folder / f"{name}.key")
        door = socket.create_server(("127.0.0.1", self.far))
        self.addCleanup(door.close)
        seen = {}

        def serve():
            raw, _ = door.accept()
            try:
                with context.wrap_socket(raw, server_side=True) as s:
                    seen.update(version=s.version(), cipher=s.cipher()[0])
                    while data := s.recv(65536):
                        s.sendall(data)
            except OSError as error:
                seen["error"] = error

        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()
        return seen

    def aol(self):
        s = socket.create_connection(("127.0.0.1", self.near), 5)
        s.settimeout(15)
        self.addCleanup(s.close)
        return s

    def test_everything_arrives_both_ways(self):
        seen, s, data = self.listen("server"), self.aol(), os.urandom(300000)  # this server knows nothing of locked mail
        threading.Thread(target=s.sendall, args=(data,), daemon=True).start()
        got = b""
        while len(got) < len(data):
            got += s.recv(65536)
        self.assertEqual(got, data)
        self.assertEqual((seen["version"], seen["cipher"]), ("TLSv1.3", "TLS_CHACHA20_POLY1305_SHA256"))
        s.close()
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive())  # the end of AOL's connection reached the server

    def test_another_server_gets_nothing(self):
        seen, s = self.listen("other"), self.aol()
        try:
            s.sendall(b"password")
            self.assertEqual(s.recv(10), b"")
        except ConnectionError:
            pass
        self.thread.join(5)
        self.assertIn("error", seen)
        self.assertNotIn("version", seen)

    def test_server_that_is_gone(self):
        self.assertEqual(self.aol().recv(10), b"")

    def test_aol_is_opened_again_at_once(self):
        """The program of the AOL that was just closed still runs for a few seconds, so the new one has to wait for it."""
        old = self.relay.process
        self.relay.start()
        time.sleep(1.5)
        self.assertIsNone(self.relay.process.poll())  # it waits, and has not given up
        old.kill()
        old.wait()
        time.sleep(1)
        self.assertIsNone(self.relay.process.poll())
        self.test_everything_arrives_both_ways()

    def test_real_server_signs_on(self):
        members = accounts.Accounts(self.folder / "accounts.json")
        context = server.tls_context(self.folder / "server.crt", self.folder / "server.key")
        with server.Server(("127.0.0.1", self.far), self.folder / "captures", context, members) as real:
            threading.Thread(target=real.serve_forever, daemon=True).start()
            s = self.aol()
            s.sendall(bytes.fromhex("2a010000000400000001"))
            self.assertEqual(s.recv(100)[:2], b"\x2a\x01")
            s.close()
            real.shutdown()


class Aol:
    """What AOL says to the relay: FLAP frames like US builds, or P3 frames like UK builds."""

    def __init__(self, port: int, name: str, flap: bool):
        self.packets, self.lines = [], []
        self.flap, self.buf, self.tx = flap, bytearray(), p3.SEQ_MAX
        self.s = socket.create_connection(("127.0.0.1", port), 5)
        self.s.settimeout(20)
        self.say(b"Dd", *(fdo.atom(fdo.DE_DATA, v) for v in (name.encode(), b"secret1")))
        self.say(names.ANSWER, fdo.atom(fdo.DE_DATA, b"New User"))  # AOL's list is empty
        heard = []
        while not any(data.startswith(b"\1Welcome") for _, data in heard):
            heard = self.hear()
        while (fdo.WAIT_OFF, b"") not in heard:  # the window comes in several pieces
            heard = self.hear()

    def say(self, token: bytes, *atoms: bytes):
        self.frame(token + b"\0\0" + b"".join(atoms))

    def frame(self, data: bytes):
        if self.flap:
            self.s.sendall(b"\x2a\2\0\0" + len(data).to_bytes(2, "big") + data)
        else:
            self.tx = p3.next_seq(self.tx)
            self.s.sendall(p3.encode(p3.Frame(self.tx, 0x7F, p3.DATA | 0x80, data)))

    def ask(self, token: bytes, *atoms: bytes) -> list:
        """The atoms of the answer, up to and including the one that ends the hourglass."""
        self.say(token, *atoms)
        found = []
        while (fdo.WAIT_OFF, b"") not in found:
            found += self.hear()
        return found

    def hear(self) -> list:
        while True:
            if self.flap and len(self.buf) >= 6 and len(self.buf) >= (end := 6 + int.from_bytes(self.buf[4:6], "big")):
                data, self.buf = bytes(self.buf[6:end]), self.buf[end:]
            elif not self.flap and (frame := p3.decode(self.buf)) is not None:
                assert isinstance(frame, p3.Frame) and frame.crc_ok, frame
                data, self.last_tx = frame.payload, frame.tx
            else:
                more = self.s.recv(65536)
                assert more, "connection closed"
                self.buf += more
                continue
            if data[:2] == b"yc":
                self.packets += [packet for _, packet in tunnel.fields(data[2:])]
                return []
            if data[:2] in (chat.ARRIVED, chat.LEFT, chat.LINE, chat.ANNOUNCED):
                self.lines.append(data)
                return []
            if data[:2] in (b"aT", b"at"):
                return fdo.decode(data[2 if data[:2] == b"aT" else 6:])

    def chat(self, count: int = 1) -> list:
        """The next things that happen in the chat room."""
        while len(self.lines) < count:
            self.hear()
        found, self.lines = self.lines[:count], self.lines[count:]
        return found

    def send(self, to: list, subject: bytes, body: bytes) -> list:
        a, packed = fdo.atom, zlib.compress(body)
        self.say(mail.SEND, a(fdo.START), a(mail.START, b"\0\0\0\1"), a(mail.TYPE, mail.PACKED_TEXT), a(mail.LARGE, bytes(mail.BODY)))
        for i in range(0, len(packed), 500):
            self.say(mail.SEND, a(mail.LARGE_PART, packed[i:i + 500]))
        return self.ask(mail.SEND, a(mail.LARGE_END), a(mail.KIND, b"\0\0"), *(a(mail.ADDRESS, n) for n in to),
                        a(mail.SUBJECT, subject), a(mail.END), a(fdo.END))

    def raw(self) -> bytes:
        """The next request from the server that is about a file, as it is."""
        while True:
            if self.flap and len(self.buf) >= 6 and len(self.buf) >= (end := 6 + int.from_bytes(self.buf[4:6], "big")):
                data, self.buf = bytes(self.buf[6:end]), self.buf[end:]
            elif not self.flap and (frame := p3.decode(self.buf)) is not None:
                assert isinstance(frame, p3.Frame) and frame.crc_ok, frame
                data, self.last_tx = frame.payload, frame.tx
            else:
                more = self.s.recv(65536)
                assert more, "connection closed"
                self.buf += more
                continue
            if data and data[:2] not in (b"yc", b"aT", b"at"):
                return data

    def attach(self, to: bytes, name: bytes, data: bytes, piece: int = 118) -> list:
        a = fdo.atom
        self.say(mail.SEND, a(fdo.START), a(mail.START, b"\0\0\0\1"), a(mail.BODY, b"see the file"))
        self.say(mail.SEND, a(mail.ATTACHED), a(mail.ATTACHED_KIND, mail.A_FILE), a(mail.FILE_NAME, name),
                 a(mail.FILE_SIZE, len(data).to_bytes(4, "big")), a(mail.ATTACHED_END), a(fdo.END))
        self.say(mail.SEND, a(mail.KIND, b"\0\0"), a(mail.ADDRESS, to), a(mail.SUBJECT, b"a file"), a(mail.END), a(fdo.END))
        assert (got := self.raw()) == files.ABOUT + files.INFO, got
        self.frame(files.INFO + b"\0" + len(data).to_bytes(4, "little") + bytes(14) + name[:6] + b"\0\0")
        assert (got := self.raw())[:3] == b"tf\xa0", got
        for number, request in enumerate(test_files.requests(data, piece), 1):
            self.frame(files.BLOCKS + request)
            assert (got := self.raw())[:6] == files.MORE + number.to_bytes(4, "big"), got
        assert (got := self.raw()) == files.over(), got
        return self.hear()

    def take(self, number: int) -> tuple:
        """Name and contents of the file of a message."""
        self.say(files.TAKE, fdo.atom(mail.ABOUT, number.to_bytes(4, "big")))
        while (start := self.raw())[:2] != files.START:
            pass
        blocks = []
        while not blocks or blocks[-1][:2] != files.LAST:
            if not blocks or blocks[-1][:2] == files.GROUP_END:
                self.frame(files.GO + b"\0\0")
            blocks.append(self.raw())
        size = start[10]
        return start[21:21 + size], test_files.taken(blocks)

    def list(self, token: bytes) -> list:
        """[(number, subject), ...]"""
        atoms = self.ask(token)
        numbers = [int.from_bytes(d, "big") for k, d in atoms if k == mail.ROW_ID]
        return list(zip(numbers, [d.rstrip(b"\0") for k, d in atoms if k == mail.ROW_TEXT][1::2]))

    def open(self, number: int) -> tuple:
        atoms = self.ask(mail.OPEN, fdo.atom(mail.WHICH, number.to_bytes(4, "big")))
        return dict(atoms)[mail.SUBJECT].rstrip(b"\0"), b"".join(d for k, d in atoms if k == mail.BODY)


class Buddy:
    """The copy of AIM inside AOL: a signed-on Aol with its messaging connection. ``piece`` is the most it puts in a packet."""

    def __init__(self, aol: Aol, piece: int = 536, port: int = 1030):
        self.aol, self.piece, self.caller, self.windows, self.read = aol, piece, Caller(self, port), [], 0
        self.caller.send(SYN)
        self.wait(1)
        self.stream(b"\x2a\1\0\0\0\5\0\0\0\1x")
        self.request(1, 2)
        self.request(1, 0x0E)
        while not self.answers(1, 0x0F):
            pass

    def receive(self, packet: bytes):  # what Caller sends
        self.aol.frame(b"yc" + tunnel.field(0, packet))

    def take(self) -> list:
        found, self.aol.packets = self.aol.packets, []
        return found

    def wait(self, size: int):
        while len(self.caller.got) < size:
            self.windows += self.aol.hear()
            self.caller.hear()

    def stream(self, data: bytes):
        for i in range(0, len(data), self.piece):
            self.caller.send(ACK, data[i:i + self.piece])

    def request(self, family: int, kind: int, data: bytes = b""):
        body = bytes([0, family, 0, kind]) + bytes(6) + data
        self.stream(b"\x2a\2\0\0" + len(body).to_bytes(2, "big") + body)

    def answers(self, *wanted) -> list:
        """The next frame, if it is of this kind."""
        self.wait(self.read + 6)
        self.wait(end := self.read + 6 + int.from_bytes(self.caller.got[self.read + 4:self.read + 6], "big"))
        body, self.read = self.caller.got[self.read + 6:end], end
        return [body[10:]] if (body[1], body[3]) == wanted else []

    def say(self, to: str, fields: bytes, cookie: bytes = b"COOKIE00", channel: int = 1):
        self.request(4, 6, cookie + channel.to_bytes(2, "big") + oscar.text(to) + fields)

    def next(self, *wanted) -> bytes:
        while not (found := self.answers(*wanted)):
            pass
        return found[0]

    def hears(self) -> tuple:
        """(who, fields) of the next message."""
        data = self.next(4, 7)
        name, i = data[11:11 + data[10]], 11 + data[10]
        for _ in range(int.from_bytes(data[i + 2:i + 4], "big")):
            i += 4 + int.from_bytes(data[i + 6:i + 8], "big")
        return name.decode(), data[i + 4:]


ENCRYPTED = chat.announced("This room is encrypted. Only the people in the list can read what is said here.")
READABLE = chat.announced("This room is not encrypted. The owner of the server can read what is said here.")


def im(text: str) -> bytes:
    return oscar.tlv(2, oscar.words(text))


@unittest.skipUnless(READY, "needs setup-tool/build.bat to have run")
class LockedMailTests(unittest.TestCase):
    """Two PCs with relays, UK and US, and the real server."""

    @classmethod
    def setUpClass(cls):
        cls.folder, cls.far = Path(tempfile.mkdtemp()), free_port()
        certificate(cls.folder, "server")
        cls.members = accounts.Accounts(cls.folder / "accounts.json")
        for name in ("Ann", "Bob Bee", "Cat", "Dan"):
            cls.members.set(name, "secret1", new=True)
        cls.relays = [Relay(cls.folder / pc, cls.far) for pc in ("uk", "us")]

    @classmethod
    def tearDownClass(cls):
        for relay in cls.relays:
            relay.stop()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def setUp(self):
        beat = mock.patch.object(sealed, "BEAT", 1)
        beat.start()
        self.addCleanup(beat.stop)
        self.post = mail.Mail()
        context = server.tls_context(self.folder / "server.crt", self.folder / "server.key")
        self.server = server.Server(("127.0.0.1", self.far), self.folder / "captures", context, self.members, post=self.post)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.visitors = []

    def join(self, relay, name, flap):
        aol = Aol(relay.port, name, flap)
        self.addCleanup(aol.s.close)
        for _ in range(100):
            if self.post.get_key(name):
                break
            time.sleep(0.05)
        self.assertEqual(len(self.post.get_key(name)), sealed.PUBLIC_SIZE)
        return aol

    def both(self):
        return self.join(self.relays[0], "Ann", False), self.join(self.relays[1], "Bob Bee", True)

    def stored(self) -> bytes:
        return "\n".join(self.post.db.iterdump()).encode("latin-1", "replace")

    def assertSent(self, answer):
        self.assertTrue((mail.DONE, b"") in answer, str(answer)[-300:])

    def test_only_the_receiver_can_read_it(self):
        ann, bob = self.both()
        for number, body in enumerate((b"<HTML>meet at noon</HTML>", b"", os.urandom(40000).hex().encode(), b"x" * 255, b"y" * 256), 1):
            subject = b"Plan %d" % number
            self.assertSent(ann.send([b"bobbee"], subject, body))
            for who, box in ((bob, b"m7"), (ann, b"m8")):
                self.assertEqual(who.list(box)[0], (number, subject))
                shown = who.open(number)
                self.assertEqual((shown[0], shown[1].rstrip(b" ")), (subject, body))
        kept = self.post.db.execute("select subject, body from message").fetchall()
        self.assertEqual({s for s, _ in kept}, {sealed.SUBJECT})
        self.assertFalse(any(b"noon" in b or b"xxxx" in b for _, b in kept))
        self.assertNotIn(b"Plan", self.stored())
        self.assertNotIn("Plan".encode().hex().upper().encode(), self.stored())
        for log in (self.folder / "captures").iterdir():
            self.assertNotIn("Plan".encode().hex(), log.read_text())

    def test_other_direction_and_reading_after_a_restart(self):
        ann, bob = self.both()
        self.assertSent(bob.send([b"Ann", b"Bob Bee"], b"  two   words ", b"hello"))
        self.assertEqual(ann.list(b"m7"), [(1, b"two words")])
        ann.s.close()
        self.relays[0].stop()
        self.relays[0].start()
        ann = self.join(self.relays[0], "Ann", False)
        self.assertEqual(ann.open(1), (b"two words", b"hello".ljust(256)))
        self.assertEqual(bob.open(1)[1].rstrip(), b"hello")

    def test_refused_without_a_key_or_member(self):
        ann, _ = self.both()
        for to, why in ((b"Cat", b"no mail key yet"), (b"Zed", b"no member here called zed")):
            answer = ann.send([to], b"s", b"secret words")
            self.assertIn(why, dict(answer)[mail.PROBLEM])
        self.assertEqual(ann.list(b"m8"), [])

    def test_mail_that_was_not_encrypted_says_so(self):
        ann, _ = self.both()
        draft = mail.Draft()
        draft.add(fdo.stream(fdo.atom(mail.KIND, b"\0\0"), fdo.atom(mail.ADDRESS, b"Ann"), fdo.atom(mail.SUBJECT, b"open"),
                             fdo.atom(mail.BODY, b"plain " * 100), fdo.atom(mail.END)))
        self.post.send("Dan", draft, server.Link._members(self.server))
        subject, body = ann.open(1)
        self.assertEqual(subject, b"open")
        self.assertRegex(body, rb"^<B>\[Not encrypted: [^<]*</B><BR><BR>(plain ){100}$")

    def test_files_are_locked(self):
        ann, bob = self.both()
        real, requests = server.Link._file_arrives, []
        with mock.patch.object(server.Link, "_file_arrives", lambda link, raw: (requests.append(raw), real(link, raw))[1]):
            for number, (data, piece) in enumerate(((test_files.DATA, 118), (b"noon", 118), (b"noon " * 9000, 251), (bytes(60000), 9)), 1):
                sender, reader, to = ((ann, bob, b"Bob Bee"), (bob, ann, b"Ann"))[number % 2]
                self.assertSent(sender.attach(to, b"C:\\My Documents\\noon%d.txt" % number, data, piece))
                for who in (reader, sender):
                    who.list(b"m7" if who is reader else b"m8")
                    who.say(mail.OPEN, fdo.atom(mail.WHICH, number.to_bytes(4, "big")))
                    found = []
                    while (fdo.WAIT_OFF, b"") not in found:
                        found += who.hear()
                    self.assertEqual(dict(found)[mail.FILE_NAME], b"noon%d.txt\0" % number)
                    self.assertEqual(who.take(number), (b"noon%d.txt" % number, data))
        self.assertTrue(all(len(r) == 4 or r[4:] == b"\2\2" for r in requests))
        kept = self.post.db.execute("select name, data, file_tag.tag from file join file_tag using (message)").fetchall()
        self.assertEqual(len(kept), 8)  # each file has a tag of its own for the sender and for the receiver
        self.assertEqual({(len(name), len(tag)) for name, _, tag in kept}, {(sealed.FILE_NAME_SIZE, sealed.FILE_TAG_SIZE)})
        self.assertFalse(any(b"noon" in name + data for name, data, _ in kept))
        for log in (self.folder / "captures").iterdir():
            self.assertNotIn("noon".encode().hex(), log.read_text())

    def test_changed_file_is_not_delivered(self):
        ann, bob = self.both()
        self.assertSent(ann.attach(b"Bob Bee", b"a.exe", bytes(9000)))
        self.post.db.execute("update file set data = zeroblob(9000)")
        bob.open(1)
        with self.assertRaises((AssertionError, OSError)):
            bob.take(1)

    def test_file_that_was_exchanged_for_an_open_one(self):
        ann, bob = self.both()
        self.assertSent(ann.attach(b"Bob Bee", b"a.exe", bytes(9000)))
        self.post.db.execute("update file set name=?, tag=?", (b"virus.exe", b""))
        self.post.db.execute("delete from file_tag")
        bob.say(mail.OPEN, fdo.atom(mail.WHICH, b"\0\0\0\1"))
        found = []
        while (fdo.WAIT_OFF, b"") not in found:
            found += bob.hear()
        self.assertNotIn(b"virus", dict(found)[mail.FILE_NAME])
        with self.assertRaises((AssertionError, OSError)):
            bob.take(1)

    def test_mail_to_the_internet(self):
        """Readable only if every address has an @, whatever the server says."""
        ann, _ = self.both()
        self.post.internet = mock.Mock()
        self.assertSent(ann.send([b"x@example.org"], b"Hi  there", b"words"))
        self.assertSent(ann.attach(b"x@example.org", b"C:\\a.bin", test_files.DATA))
        (_, to, draft, file), (_, _, second, attached) = [call.args for call in self.post.internet.send.call_args_list]
        self.assertEqual((to, draft.subject, draft.body, file), (["x@example.org"], "Hi there", b"words", None))
        self.assertEqual((second.body, attached.name, attached.data), (b"see the file", b"a.bin", test_files.DATA))
        seen = []
        real = server.Link._send_mail
        with mock.patch.object(server.Link, "_send_mail", lambda link, body: (seen.append((body, link.locked)), real(link, body))[1]):
            answer = ann.send([b"x@example.org", b"Bob Bee"], b"subject", b"words")
        self.assertIn((mail.FAILED, b""), answer)
        self.assertIsInstance(seen[-1][1], str)
        self.assertFalse(any(b"subject" in body or b"words" in body for body, _ in seen))
        self.assertSent(ann.send([b"Bob Bee"], b"s", b"secret"))  # and the next one is locked again
        self.assertNotIn(b"secret", self.post.db.execute("select body from message order by id desc").fetchone()[0])

    def test_file_that_nobody_asked_for_stays_on_the_pc(self):
        ann, _ = self.both()
        seen = []
        with mock.patch.object(server.Link, "_file_arrives", lambda link, raw: seen.append(raw) or b""):
            ann.frame(files.BLOCKS + test_files.requests(b"a secret")[0])
            for _ in range(100):
                if seen:
                    break
                time.sleep(0.05)
        self.assertEqual(seen, [b"\0\0\0\1"])

    def test_changed_mail_is_not_shown(self):
        ann, bob = self.both()
        for i in range(3):
            self.assertSent(ann.send([b"Bob Bee"], b"s%d" % i, b"words %d" % i))
        with self.post.lock, self.post.db:
            text = self.post.db.execute("select body from message where id=1").fetchone()[0]
            self.post.db.execute("update message set body=? where id=1", (bytes([text[0] ^ 1]) + text[1:],))
            head, box = (self.post.db.execute(q).fetchone()[0] for q in
                         ("select head from sealed where message=3", "select box from lock where message=3 and owner='bobbee'"))
            self.post.db.execute("update sealed set head=? where message=2", (head,))  # another message's subject
        self.assertEqual([s for _, s in bob.list(b"m7")], [b"s2", b"(Locked with another key)", b"s0"])
        for number in (1, 2):
            self.assertIn(b"locked with a key that is not on this computer", bob.open(number)[1])
        self.assertEqual(bob.open(3)[1].rstrip(), b"words 2")

    def test_owner_who_swaps_a_key_is_noticed(self):
        ann, bob = self.both()
        self.assertSent(ann.send([b"Bob Bee"], b"first", b"one"))
        bob.open(1)
        real = self.post.get_key("Bob Bee")
        self.post.set_key("Bob Bee", self.post.get_key("Ann"))
        self.assertIn(b"has changed", dict(ann.send([b"Bob Bee"], b"s", b"two"))[mail.PROBLEM])
        self.post.set_key("Bob Bee", real)
        cat = self.join(self.relays[0], "Cat", False)  # somebody else, whom the server calls Ann
        self.assertSent(cat.send([b"Bob Bee"], b"s", b"I am Ann"))
        with self.post.lock, self.post.db:
            self.post.db.execute("update message set sender='Ann' where id=2")
        self.assertRegex(bob.open(2)[1], rb"^<B>\[Warning: .*I am Ann")
        codes = (self.relays[1].folder / "mailkeys" / "codes.txt").read_text()
        self.assertRegex(codes, r"bobbee +(\d{5} ){5}\d{5}   \(you\)")
        self.assertRegex(codes, r"\nann +(\d{5} ){5}\d{5}")

    def test_owner_who_swaps_part_of_a_key_before_the_first_mail(self):
        ann, bob = self.both()
        self.assertSent(ann.send([b"Bob Bee"], b"first", b"hello"))
        real = self.post.sender_key(1)
        codes = self.relays[1].folder / "mailkeys" / "codes.txt"
        before = codes.read_text()
        for at in (100, 1183, 1200):  # twice the ML-KEM part, once the X25519 part
            with self.post.lock, self.post.db:
                self.post.db.execute("update sealed set sender_key=?", (real[:at] + bytes([real[at] ^ 1]) + real[at + 1:],))
            self.assertIn(b"locked with a key that is not on this computer", bob.open(1)[1])
            self.assertEqual(codes.read_text(), before)  # the false key was not remembered
        with self.post.lock, self.post.db:
            self.post.db.execute("update sealed set sender_key=?", (real,))
        self.assertEqual(bob.open(1)[1].rstrip(), b"hello")

    def test_without_the_relay_it_stays_locked(self):
        ann, _ = self.both()
        self.assertSent(ann.send([b"Bob Bee"], b"s", b"words"))
        link = server.Link(members=self.members, post=self.post)
        link.name = "Bob Bee"
        self.assertIn(b"(Encrypted)", link._token(b"m7", b"", b""))
        shown = link._open_mail(fdo.stream(fdo.atom(mail.WHICH, b"\0\0\0\1")))
        self.assertIn(b"Sign on with Start AOL", shown.replace(b"\r", b""))
        self.assertNotIn(b"words", shown)

    # instant messages

    def assertSignedOff(self, aol, before=()):
        """The sign-off is the next frame in order, and then the connection ends."""
        aol.s.settimeout(8)
        while more := aol.s.recv(65536):
            aol.buf += more
        if aol.flap:
            self.assertEqual(bytes(aol.buf[-9:-7] + aol.buf[-5:]), b"\x2a\2\0\3XS\0")
            return
        last = [f for f in iter(lambda: p3.decode(aol.buf), None)][-1]
        self.assertEqual((last.payload, last.kind, last.crc_ok), (b"XS\0", p3.DATA, True))
        self.assertEqual(last.tx, p3.next_seq(aol.last_tx) if not before else last.tx)

    def test_server_that_is_stopped_says_goodbye(self):
        ann, bob = self.both()
        self.server.sign_everyone_off()
        self.assertEqual(self.server.talks, set())
        for aol in (ann, bob):
            while not any(b"being stopped" in data for _, data in aol.hear()):
                pass
            self.assertSignedOff(aol, "a window")

    def test_server_that_crashes(self):
        ann, bob = self.both()
        ann.list(b"m7")
        for talk in list(self.server.talks):
            talk.request.shutdown(socket.SHUT_RDWR)
        self.assertSignedOff(ann)
        self.assertSignedOff(bob)

    def test_server_that_falls_silent(self):
        ann, _ = self.both()
        time.sleep(5)  # longer than the relay waits; the signs of life keep it going
        ann.list(b"m7")
        with mock.patch.object(sealed, "BEAT", 1000):
            start = time.monotonic()
            self.assertSignedOff(ann)
            self.assertGreater(time.monotonic() - start, 2)

    def talkers(self, pieces=(536, 536)):
        ann, bob = self.both()
        return Buddy(ann, pieces[0]), Buddy(bob, pieces[1])

    def spy(self) -> list:
        """What the server itself sees of AOL's messages."""
        seen, handler = [], oscar.Session.on_04_06
        self.addCleanup(setattr, oscar.Session, "on_04_06", handler)

        def on_04_06(session, data, request):
            seen.append(data)
            handler(session, data, request)

        oscar.Session.on_04_06 = on_04_06
        return seen

    def test_instant_messages_are_locked(self):
        for pieces in ((536, 1400), (1, 7), (37, 536)):
            with self.subTest(pieces=pieces):
                seen = self.spy()
                ann, bob = self.talkers(pieces)
                for i, text in enumerate(("meet at noon", "", "noon " * min(1200, 30 * min(pieces)), "x")):
                    cookie = b"%08d" % i
                    ann.say("Bob Bee", im(text), cookie)
                    self.assertEqual(bob.hears(), ("Ann", im(text)))
                    bob.say("a n N", im(text + " noon?"), cookie)
                    self.assertEqual(ann.hears(), ("Bob Bee", im(text + " noon?")))
                self.assertEqual(len(seen), 8)
                self.assertFalse(any(b"noon" in data for data in seen))
                ann.aol.s.close()
                bob.aol.s.close()
                time.sleep(0.3)

    def test_two_at_once_and_receipts(self):
        ann, bob = self.talkers()
        frames = b""
        for i in range(3):
            body = b"\0\4\0\6" + bytes(6) + b"%08d" % i + b"\0\1" + oscar.text("Bob Bee") + im(f"number {i}") + oscar.tlv(3, b"")
            frames += b"\x2a\2\0\0" + len(body).to_bytes(2, "big") + body
        ann.stream(frames)
        self.assertEqual([bob.hears()[1] for _ in range(3)], [im(f"number {i}") for i in range(3)])
        self.assertEqual([ann.next(4, 0x0C)[:8] for _ in range(3)], [b"%08d" % i for i in range(3)])

    def test_invitations_are_locked_too(self):
        seen = self.spy()
        ann, bob = self.talkers()
        ann.say("Bob Bee", oscar.tlv(5, b"join my secret room"), channel=2)
        self.assertEqual(bob.hears()[1], oscar.tlv(5, b"join my secret room"))
        self.assertNotIn(b"secret", seen[0])

    def test_packets_that_come_twice(self):
        seen = self.spy()
        ann, bob = self.talkers()
        start = ann.caller.seq
        ann.say("Bob Bee", im("once only"))
        ann.caller.seq = start
        ann.say("Bob Bee", im("once only"))  # AOL did not hear the answer
        self.assertEqual(bob.hears()[1], im("once only"))
        self.assertEqual(len(seen), 1)
        read, bob.caller.window = bob.read, 0  # Bob's PC loses the first copy
        ann.say("Bob Bee", im("heard again"), b"COOKIE01")
        time.sleep(0.3)
        bob.caller.window = 8192
        packets = []
        while not packets:  # the server tries again after 3 seconds
            bob.caller.send(ACK)
            bob.aol.hear()
            packets = [tunnel.read(p) for p in bob.take()]
            packets = [p for p in packets if p[6]]
        while not (again := [p for p in (tunnel.read(p) for p in bob.take()) if p[6]]):
            bob.aol.hear()
        self.assertEqual((packets[0][2], packets[0][6]), (again[0][2], again[0][6]))
        self.assertIn(im("heard again"), again[0][6])
        self.assertEqual(read, bob.read)

    def test_instant_message_refused_without_a_key(self):
        seen = self.spy()
        ann, _ = self.talkers()
        for to, why in (("Cat", b"cat has no key yet"), ("Zed", b"no member here called zed")):
            ann.windows.clear()
            ann.say(to, im("secret words"))
            self.assertEqual(ann.next(4, 1), b"\0\5")
            while not any(why in data for _, data in ann.windows):
                ann.windows += ann.aol.hear()
        self.assertFalse(any(b"secret" in data for data in seen))

    def invite(self, aol, names, room, *others):
        """Buddy Chat; returns the numbers of the invitations the others got."""
        a = fdo.atom
        fields = [atom for tag, text in ((6, names), (2, "Come to:"), (5, room)) for atom in (
            a(windows.CONTEXT_TAG, bytes([tag])), a(fdo.DE_DATA, text.encode()), a(windows.END_CONTEXT))]
        aol.say(chat.INVITE, a(fdo.START), a(windows.RESPONSE_ID, b"\0\0\0\x08"), *fields, a(fdo.END))
        numbers = []
        for other in others:
            found = b""
            while chat.JOIN not in found:
                found = fdo.stream(*(a(k, d) for k, d in other.hear()))
            numbers.append(found[found.index(chat.JOIN) + 2:][:3])
        return numbers

    def ask_for(self, aol, token, text):
        data = text if isinstance(text, bytes) else text.encode("latin-1")
        aol.say(token, fdo.atom(fdo.START), fdo.atom(fdo.DE_DATA, data), fdo.atom(fdo.END))

    def den(self):
        """Ann and Bob in a private room, with everything the server learns of what is said there."""
        ann, bob = self.both()
        number, = self.invite(ann, "Bob Bee", "Den", bob)
        self.assertEqual(ann.chat(2), [ENCRYPTED, b"CA\1Ann\0"])
        self.ask_for(bob, chat.JOIN, number)
        self.assertEqual(bob.chat(3), [ENCRYPTED, b"CA\1Ann\0", b"CA\2Bob Bee\0"])
        self.assertEqual(ann.chat(), [b"CA\2Bob Bee\0"])
        return ann, bob

    def test_private_rooms_are_locked(self):
        seen, feed = [], server.Link.feed_relay
        with mock.patch.object(server.Link, "feed_relay", lambda link, data: (seen.append(data), feed(link, data))[1]):
            ann, bob = self.den()
            for i, text in enumerate(("meet at noon", "x" * 200, "caf\xe9 & <b>")):
                for who, other, number in ((ann, bob, b"\1"), (bob, ann, b"\2")):
                    self.ask_for(who, chat.SAY, html.escape(text, quote=False))
                    for reader in (other, who):
                        self.assertEqual(reader.chat(), [b"AA" + number + html.escape(text, quote=False).encode("latin-1") + b"\0"], (i, number))
            self.ask_for(ann, chat.SAY, '<HTML><FONT SIZE=4 PTSIZE=14 FACE="Tahoma"><IMG SRC="x">red <U>noon</U></FONT></HTML>')
            self.assertEqual(bob.chat(), [b'AA\1<FONT FACE="Tahoma" SIZE=4>red <U>noon</U><FONT FACE="Arial" SIZE=2> \0'])
            half = fdo.stream(fdo.atom(fdo.DE_DATA, b"at noon, \r\n in "))
            ann.say(chat.SAY, half[:-3])  # AOL cuts long ones
            ann.say(chat.SAY, fdo.atom(fdo.DE_DATA, b"pieces  "), fdo.atom(fdo.END))
            self.assertEqual(bob.chat(), [b"AA\1at noon, in pieces\0"])
            self.ask_for(ann, chat.SAY, "  ")
            self.ask_for(ann, chat.SAY, "//Roll -dice3 -sides 9")
            self.assertRegex(bob.chat()[0], rb"^Ab\x0c\0\0OnlineHost.\0\0Ann rolled 3 9-sided dice: \d \d \d$")
            self.ask_for(ann, chat.SAY, "//roll at noon")
            self.assertEqual(bob.chat(), [b"AA\1//roll at noon\0"])
        for word in (b"noon", b"xxx", b"caf\xe9", b"pieces"):
            self.assertFalse(any(word in data for data in seen), word)
        self.assertEqual({len(line) for line in seen if line[:1] == sealed.LINE},
                         {5 + 8 + sealed.HEAD_SIZE + 1 + 2 * (sealed.NAME_SIZE + sealed.BOX_SIZE) + sealed.LINE_SIZE})  # says nothing of its length
        for log in (self.folder / "captures").iterdir():
            self.assertNotIn("noon".encode().hex(), log.read_text())
        self.ask_for(bob, chat.ENTER, "Lobby")  # from there on the server can read it, and AOL says so
        self.assertEqual(bob.chat(2), [READABLE, b"CA\1Bob Bee\0"])
        self.assertEqual(ann.chat(5)[-1], b"CB\2")
        self.ask_for(bob, chat.SAY, "hello all")
        self.assertEqual(bob.chat(), [b"AA\1hello all\0"])
        self.ask_for(ann, chat.SAY, "alone")
        self.assertEqual(ann.chat(), [b"AA\1alone\0"])

    def test_private_room_with_an_older_relay(self):
        ann, bob = self.both()
        number, = self.invite(ann, "Bob Bee", "Den", bob)
        self.server.rooms.relays["bobbee"].styles = False  # his window is plain, and so is what he types and sees
        self.ask_for(bob, chat.JOIN, number)
        ann.chat(3), bob.chat(3)
        self.ask_for(ann, chat.SAY, "<B>a &lt; b</B>")
        self.assertEqual(bob.chat(), [b"AA\1a < b\0"])
        self.assertEqual(ann.chat(), [b"AA\1<B>a &lt; b</B> \0"])
        self.ask_for(bob, chat.SAY, "<B>a")
        self.assertEqual(ann.chat(), [b"AA\2&lt;B&gt;a\0"])

    def test_private_room_needs_a_relay(self):
        ann, _ = self.both()
        dan = server.Link(members=self.members, rooms=self.server.rooms, post=self.post)
        dan.flap = True
        dan._token(b"Dd", fdo.stream(*(fdo.atom(fdo.DE_DATA, v) for v in (b"Dan", b"secret1"))), b"")
        dan.flush()
        self.invite(ann, "Dan", "Den")
        said = b""
        while b"newer Start AOL" not in said:
            said += b"".join(d for _, d in ann.hear())
        self.assertEqual((self.server.rooms.guests, dan.flush()), ({}, b""))
        with mock.patch.object(self.server.rooms, "accept", lambda *_: "Den"), mock.patch.object(self.server.rooms, "shut_out", lambda *_: {"ann"}):
            self.assertIn(b"This room is encrypted", dan._join(1))
        numbers = self.server.rooms.invite(dan, "Open", ["ann"])  # one that he opens is as readable as ever
        ann.lines.clear()
        self.ask_for(ann, chat.JOIN, numbers["ann"].to_bytes(3, "big"))
        self.assertEqual(ann.chat(3), [READABLE, b"CA\1Dan\0", b"CA\2Ann\0"])
        self.ask_for(ann, chat.SAY, "hi Dan")
        self.assertEqual(ann.chat(), [b"AA\2hi Dan\0"])
        self.assertIn(b"AA\2hi Dan\0", dan.flush())

    def test_private_room_of_a_server_that_cheats(self):
        ann, bob = self.den()
        rooms, sent = self.server.rooms, []
        link = rooms.relays["bobbee"]
        tell = link.tell
        with mock.patch.object(link, "tell", lambda payload: (sent.append(payload), tell(payload))):
            self.ask_for(ann, chat.SAY, "yes")
            self.assertEqual(bob.chat(), [b"AA\1yes\0"])
        record, frame = sent
        lost, damaged = b"[This line could not be decrypted.]\0", record[:-1] + bytes([record[-1] ^ 1])
        for payloads in ((record, frame), (frame,), (damaged, frame), (record[:7] + b"\2" + record[8:], b"AA\2" + frame[3:])):
            for payload in payloads:  # again, without the line, changed, or as if somebody else had said it
                tell(payload)
            self.assertEqual(bob.chat()[0][3:], lost)
        tell(b"AA\1no\0")
        self.assertEqual(bob.chat(), [b"AA\1[A line that was not encrypted was left out.]\0"])
        tell(chat.announced("This room is not Encrypted."))
        self.assertEqual(bob.chat(), [chat.announced("[...]")])
        number, rooms.places[link][0].number = rooms.places[link][0].number, bytes(8)
        self.ask_for(bob, chat.SAY, "elsewhere")
        self.assertEqual(bob.chat(), [chat.announced("Not sent. You left the room.")])
        rooms.places[link][0].number = number
        tell(chat._notice(mock.Mock(locked=False, number=bytes(8))))  # the server cannot open the room in secret
        self.assertEqual(bob.chat(), [READABLE])

    def test_private_room_with_a_false_key(self):
        ann, bob = self.den()
        self.ask_for(ann, chat.SAY, "yes")
        self.assertEqual(bob.chat(), [b"AA\1yes\0"])
        self.ask_for(bob, chat.ENTER, "Lobby")
        while ann.chat() != [b"CB\2"]:
            pass
        self.post.set_key("Bob Bee", self.post.get_key("Ann"))
        self.server.rooms.enter(self.server.rooms.relays["bobbee"], "Den")
        self.assertEqual(ann.chat(), [b"CA\2Bob Bee\0"])
        self.ask_for(ann, chat.SAY, "secret")
        self.assertEqual(ann.chat(), [chat.announced("Not sent. The key of bobbee has changed and you did not accept the new one.")])

    def without_relay(self, name):
        """A member who connects without encryption, straight to the messaging part."""
        got, hub = [], self.server.hub
        session = oscar.Session(hub, name, got.append)
        session.feed(b"\x2a\1\0\0\0\0")
        session.ready = True
        return session, got

    def test_the_bot_can_read_what_is_for_it(self):
        seen, hub = self.spy(), self.server.hub
        seed = self.folder / "bot.key"
        hub.bot = bot.Bot(hub, seed_file=seed, delay=0, key_of=self.post.get_key)
        self.addCleanup(hub.sessions.pop, "cleverkid")
        self.addCleanup(setattr, hub, "bot", None)
        self.assertEqual(hub.bot.key.public, bot.load_key(seed).public)  # the same after a restart
        ann, _ = self.talkers()
        sent, snac = [], hub.sessions["ann"].snac
        hub.sessions["ann"].snac = lambda family, kind, data=b"", request=0: (sent.append(data), snac(family, kind, data, request))
        ann.say("CleverKid", im("<HTML>what is 12 x 12</HTML>"))
        name, said = ann.hears()
        self.assertEqual(name, "CleverKid")
        self.assertIn(b"<HTML>144.", said)
        self.assertNotIn(b"Not encrypted", said)
        self.assertFalse(any(b"12 x 12" in data for data in seen))
        self.assertFalse(any(b"144." in data for data in sent))
        hub.bot.key_of = lambda name: None
        ann.say("CleverKid", im("what is 5 x 5"))
        self.assertIn(b"[Not encrypted]</B> <HTML>25.", ann.hears()[1])

    def test_with_someone_who_has_no_relay(self):
        ann, _ = self.talkers()
        dan, got = self.without_relay("Dan")
        for raw, shown in ((oscar.words("<HTML>hi</HTML>"), "<HTML>hi</HTML>"),
                           (bytes.fromhex("050100020101 0101000a 00020000") + "hé☺".encode("utf-16-be"), "hé&#9786;")):
            dan.on_04_06(b"COOKIE00\0\1" + oscar.text("Ann") + oscar.tlv(2, raw), 0)
            self.assertEqual(ann.hears(), ("Dan", im("<B>[Not encrypted]</B> " + shown)))
        self.members_key("Dan")
        ann.say("Dan", im("private"))
        for _ in range(100):
            if any(b"(Encrypted)" in data for data in got):
                break
            time.sleep(0.05)
        self.assertIn(b"(Encrypted)", b"".join(got))
        self.assertNotIn(b"private", b"".join(got))

    def buddy_lists(self):
        """Forget what the PCs know about Buddy Lists. Ann has Bob on hers, put there by the server."""
        for relay in self.relays:
            for path in (relay.folder / "mailkeys").glob("*.bud"):
                path.unlink()
        self.server.hub.lists["ann"] = {(1, 0): ["Buddies", oscar.GROUP, b""], (1, 1): ["Bob Bee", oscar.BUDDY, b""], (1, 2): ["CleverKid", oscar.BUDDY, b""]}

    def go_away(self, buddy, text, kind=oscar.PLAIN):
        session = self.server.hub.sessions[buddy.key]
        session.profile.clear()
        fields = oscar.tlv(3, kind) + oscar.tlv(4, text)
        buddy.request(2, 4, fields)
        for _ in range(100):
            if session.profile.get(4) is not None:
                break
            time.sleep(0.05)
        self.assertEqual(len(session.profile[4]), len(text))
        return session.profile[4]

    def reads(self, buddy, name) -> bytes:
        """The away message this member sees."""
        buddy.request(2, 5, b"\0\3" + oscar.text(name))
        data = buddy.next(2, 6)
        i = 1 + data[0]
        fields, found = oscar.read_tlvs(data[i + 4:]), {}
        for number, (kind, value) in enumerate(fields):
            if number >= int.from_bytes(data[i + 2:i + 4], "big"):
                found[kind] = value
        return found[4]

    def aways(self, pieces=(536, 536)):
        self.buddy_lists()
        ann, bob = self.talkers(pieces)
        ann.key, bob.key = "ann", "bobbee"
        ann.request(0x13, 4)
        ann.next(0x13, 6)
        for buddy in (ann, bob):
            for _ in range(100):
                if self.server.hub.sessions[buddy.key].ready and self.server.hub.sessions[buddy.key].instant.aways:
                    break
                time.sleep(0.05)
        return ann, bob

    def add(self, buddy, number, name, kind=8):
        row = len(name).to_bytes(2, "big") + name.encode() + b"\0\1" + number.to_bytes(2, "big") + bytes(4)
        buddy.request(0x13, kind, row)
        buddy.next(0x13, 0x0E)

    def test_away_message_is_for_buddies(self):
        for pieces in ((536, 1400), (1, 7), (37, 536)):
            with self.subTest(pieces=pieces):
                ann, bob = self.aways(pieces)
                for text, kind in ((b"<HTML>gone to the <B>secret</B> cabin until noon</HTML>", oscar.PLAIN), (b"secret " * min(580, 30 * min(pieces)), oscar.PLAIN),
                                   ("<HTML>secret \u263a cabin</HTML>".encode("utf-16-be"), b'text/x-aolrtf; charset="unicode-2-0"'), (b"x", oscar.PLAIN)):
                    stored = self.go_away(ann, text, kind)
                    self.assertNotEqual(stored, text)
                    self.assertNotIn(b"secret", stored.replace(b"\0", b""))
                    self.assertEqual(self.reads(bob, "Ann"), text)
                    self.assertEqual(self.reads(ann, "Ann"), text)  # one's own
                self.assertIn(b"I am away from my computer", self.go_away(ann, b"y" * 200))
                self.add(ann, 1, "Bob Bee", 0x0A)
                self.assertNotIn(b"yy", shown := self.reads(bob, "Ann"))
                self.assertIn(b"Only people on this member's Buddy List", shown)
                self.add(ann, 7, "bobBEE")
                self.assertEqual(self.reads(bob, "Ann"), b"y" * 200)
                self.assertEqual(self.go_away(ann, b""), b"")
                ann.aol.s.close()
                bob.aol.s.close()
                time.sleep(0.3)

    def test_away_message_of_somebody_who_has_not_added_the_reader(self):
        ann, bob = self.aways()
        bob.request(0x13, 4)
        bob.next(0x13, 6)
        self.go_away(bob, b"a secret for nobody")
        self.assertIn(b"Only people on this member's Buddy List", self.reads(ann, "Bob Bee"))

    def test_server_that_writes_into_the_buddy_list(self):
        ann, bob = self.aways()
        rows = self.server.hub.lists["ann"]
        rows[1, 1][0] = "Cat"
        ann.aol.s.close()
        time.sleep(0.3)
        ann = Buddy(self.join(self.relays[0], "Ann", False))  # AOL gets the changed list
        ann.key = "ann"
        rows = self.server.hub.lists["ann"]
        rows[1, 1], rows[1, 5] = ["Bob Bee", oscar.BUDDY, b""], ["Dan", oscar.BUDDY, b""]
        ann.request(0x13, 4)
        self.assertIn(b"Dan", ann.next(0x13, 6))
        self.go_away(ann, b"a secret for Bob")
        instant, answers = self.server.hub.sessions["ann"].instant, []
        for name in ("dan", "cat", "cleverkid", "bobbee"):
            instant.ask_away(b"\0\0\0\1" + bytes(4), name, self.post.get_key("Bob Bee"), answers.append)
        for _ in range(100):
            if len(answers) == 4:
                break
            time.sleep(0.05)
        self.assertEqual([bool(answer) for answer in answers], [False, False, False, True])
        self.assertEqual(self.reads(bob, "Ann"), b"a secret for Bob")

        wrong = bytes([self.post.get_key("Bob Bee")[0] ^ 1]) + self.post.get_key("Bob Bee")[1:]
        instant.ask_away(b"\0\0\0\2" + bytes(4), "bobbee", wrong, answers.append)  # a key that is not Bob's
        for _ in range(100):
            if len(answers) == 5:
                break
            time.sleep(0.05)
        self.assertIsNone(answers[4])

    def test_away_message_that_was_exchanged(self):
        ann, bob = self.aways()
        self.go_away(ann, b"the real words, which are long enough for the whole notice")
        target, give = self.server.hub.sessions["bobbee"], None
        give = target.instant.give
        records = []
        target.instant.give = lambda record: (records.append(record), give(record[:-1] + bytes([record[-1] ^ 1])))
        shown = self.reads(bob, "Ann")
        self.assertIn(b"could not be unlocked", shown)
        self.assertNotIn(b"real", shown)
        target.instant.give = lambda record: give(records[0])  # the answer to an earlier request
        bob.request(1, 0x0E)
        target.instant.give = give
        handler = target.away_of
        for made_up, seen in ((b"Ann says hello", False), (b"<B>[Not encrypted}</B> hello", False), (b"<B>[Not encrypted]</B> hello", True)):
            target.away_of = lambda other, request: target.snac(2, 6, other.info() + oscar.tlv(3, oscar.PLAIN) + oscar.tlv(4, made_up), request)
            self.assertEqual(b"hello" in self.reads(bob, "Ann"), seen)
        target.away_of = handler
        self.assertEqual(self.reads(bob, "Ann"), b"the real words, which are long enough for the whole notice")

    def test_automatic_answer_is_for_buddies_too(self):
        ann, bob = self.aways()
        answer = im("<HTML>at the secret cabin until noon today</HTML>") + oscar.tlv(4, b"")
        ann.say("Bob Bee", answer)
        self.assertEqual(bob.hears()[1], answer)
        bob.say("Ann", answer)  # Bob has not added Ann
        shown = ann.hears()[1]
        self.assertEqual(len(shown), len(answer))
        self.assertNotIn(b"secret", shown)
        self.assertIn(b"I am away from my computer", shown)
        bob.say("Ann", im("not automatic, no secret"))
        self.assertEqual(ann.hears()[1], im("not automatic, no secret"))

    def test_away_messages_with_other_programs(self):
        ann, bob = self.aways()
        hub = self.server.hub
        self.go_away(ann, b"a secret, a secret, a secret")
        dan, got = self.without_relay("Dan")
        dan.on_02_05(b"\0\3" + oscar.text("Ann"), 5)
        self.assertIn(b"Only people on this member's Buddy List", got[-1])
        dan.profile = {3: oscar.PLAIN, 4: b"readable"}
        self.assertEqual(self.reads(bob, "Dan"), b"<B>[Not encrypted]</B> readable")
        dan.profile = {3: b"charset=unicode-2-0", 4: "h\u263a".encode("utf-16-be")}
        self.assertEqual(self.reads(bob, "Dan"), b"<B>[Not encrypted]</B> h&#9786;")
        hub.sessions["bobbee"].instant.aways = False  # an older setup program
        sent, snac = [], hub.sessions["bobbee"].snac
        hub.sessions["bobbee"].snac = lambda family, kind, data=b"", request=0: (sent.append(data), snac(family, kind, data, request))
        self.assertNotIn(b"secret", self.reads(bob, "Ann"))
        self.assertIn(b"Only people on this member's Buddy List", sent[-1])

    def test_nobody_waits_for_somebody_who_left(self):
        ann, bob = self.aways()
        self.go_away(ann, b"a secret")
        session = self.server.hub.sessions["ann"]
        session.instant.give = lambda record: None  # the PC does not answer
        bob.request(2, 5, b"\0\3" + oscar.text("Ann"))
        for _ in range(100):
            if session.instant.asked:
                break
            time.sleep(0.05)
        session.leave()
        self.assertEqual(bob.next(2, 1), b"\0\4")

    def members_key(self, name):
        self.post.set_key(name, self.post.get_key("Ann"))

    def test_server_that_cheats(self):
        ann, bob = self.talkers()
        target = self.server.hub.sessions["bobbee"]

        def push(cookie, fields, channel=1):  # words the server made up, or passed on in another way
            target.snac(4, 7, cookie + channel.to_bytes(2, "big") + self.server.hub.sessions["ann"].info() + fields)
            return bob.hears()[1]

        self.assertNotIn(b"I am Ann", push(b"FAKE0000", im("I am Ann")))
        self.assertNotIn(b"I am Ann", push(b"FAKE0001", im("<B>[Not encrypted}</B> I am Ann")))
        self.assertNotIn(b"I am Ann", push(b"FAKE0002", oscar.tlv(5, b"I am Ann"), 2))
        self.assertEqual(push(b"FAKE0003", im("<B>[Not encrypted]</B> I am Ann")), im("<B>[Not encrypted]</B> I am Ann"))
        records, give = [], target.instant.give
        target.instant.give = records.append
        ann.say("Bob Bee", im("the real words, long enough to be replaced by a notice"))
        blank = bob.hears()[1]
        self.assertNotIn(b"real", blank)
        size = len(im("the real words, long enough to be replaced by a notice"))
        for change in (lambda r: r[:-1] + bytes([r[-1] ^ 1]),          # the text
                       lambda r: r[:100] + bytes([r[100] ^ 1]) + r[101:],  # the sender's key
                       lambda r: r[:5] + b"COOKIE99" + r[13:]):        # another message's place
            changed = change(records[0])
            give(changed)
            shown = push(changed[5:13], bytes(size))
            self.assertEqual(len(shown), size)
            self.assertNotIn(b"real", shown)
            self.assertIn(b"could not be unlocked", shown)
        give(records[0])
        self.assertIn(b"the real words", push(b"COOKIE00", bytes(size)))


if __name__ == "__main__":
    unittest.main()
