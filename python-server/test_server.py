import asyncio
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

import fdo
import p3
import pages
import relay
import windows
from server import Link, Server, tls_context


def client(tx, kind, payload=b""):
    return p3.encode(p3.Frame(tx, 0x7F, kind | 0x80, payload))


def sign_on(name, password):
    fields = [fdo.atom(fdo.DE_DATA, v.encode()) for v in (name, password)]
    return client(16, p3.DATA, b"Dd\0\0" + fdo.stream(*fields))


class OneMember:
    def check(self, name, password):
        return "Tester" if (name, password) == ("Tester", "right1") else None


def signed_on():
    link = Link(members=OneMember())
    link.feed(sign_on("Tester", "right1"))
    assert link.name == "Tester"
    return link


def form(tx, name, password):
    fields = [fdo.atom(fdo.DE_DATA, v.encode()) for v in (name, password)]
    return client(tx, p3.DATA, windows.SIGN_ON + b"\0\0" + fdo.stream(*fields))


def frames(raw):
    buf, found = bytearray(raw), []
    while (item := p3.decode(buf)) is not None:
        found.append(item)
    return found


class P3Tests(unittest.TestCase):
    def test_crc_check_value(self):
        self.assertEqual(p3.crc16(b"123456789"), 0xBB3D)  # CRC-16/ARC

    def test_sequence_wraps(self):
        self.assertEqual(p3.next_seq(0x7F), 0x10)
        self.assertEqual(p3.next_seq(0x10), 0x11)

    def test_junk_then_frame(self):
        junk, frame = frames(b"xx" + client(16, p3.DATA, b"Dd"))
        self.assertEqual((junk, frame.payload, frame.crc_ok), (b"xx", b"Dd", True))

    def test_false_marker_is_skipped(self):
        found = frames(b"\x5a\x00\x00\xff\xff" + client(16, p3.DATA, b"Dd"))
        self.assertEqual(found[-1].payload, b"Dd")

    def test_no_crc_marker(self):
        raw = bytearray(client(16, p3.DATA, b"Wh"))
        raw[1:3] = p3.NO_CRC
        self.assertTrue(frames(raw)[0].crc_ok)


class LinkTests(unittest.TestCase):
    def test_init_is_acked(self):
        (ack,) = frames(Link().feed(client(0x7F, p3.INIT, bytes(4))))
        self.assertEqual((ack.type, ack.crc_ok), (p3.ACK, True))

    def test_two_frames_in_one_segment(self):
        acks = frames(Link().feed(client(16, p3.DATA, b"a") + client(17, p3.DATA, b"b")))
        self.assertEqual([(a.type, a.rx) for a in acks], [(p3.ACK, 16), (p3.ACK, 17)])

    def test_frame_split_byte_by_byte(self):
        link = Link()
        out = b"".join(link.feed(bytes([b])) for b in client(16, p3.DATA, b"A" * 120))
        self.assertEqual([(a.type, a.rx) for a in frames(out)], [(p3.ACK, 16)])

    def test_bad_crc_and_bad_sequence_are_nakked(self):
        raw = bytearray(client(16, p3.DATA, b"Dd"))
        raw[1] ^= 0xFF
        self.assertEqual(frames(Link().feed(bytes(raw)))[0].payload, b"\x01")
        self.assertEqual(frames(Link().feed(client(40, p3.DATA)))[0].payload, b"\x02")


    def test_flap_hello_from_aol7_is_answered_even_when_split(self):
        hello = bytes.fromhex("2a01241c000400000001")  # captured from AOL 7.0
        link = Link()
        self.assertEqual(link.feed(hello[:3]), b"")
        self.assertEqual(link.feed(hello[3:]).hex(), "2a010000000400000001")


    def test_aol7_security_hello_is_acked(self):
        # the shape of AOL 7.0's first two DATA frames ('**' instead of a CRC), with made-up contents
        first, wh = (p3.encode(p3.Frame(tx, 0x7F, p3.DATA | 0x80, token + bytes(size), no_crc=True))
                     for tx, token, size in ((16, b"01", 53), (17, b"Wh", 62)))
        acks = frames(Link().feed(first + wh))
        self.assertEqual([(a.type, a.rx, a.no_crc) for a in acks], [(p3.ACK, 16, True), (p3.ACK, 17, True)])

    def test_real_aol7_existing_member_gets_the_form(self):
        body = bytes.fromhex(
            "4464002b000100010a0400000001010b040000000203010a4e657720557365722020011d00011d00010a"
            "040000000203010120011d00010a0400000010010b0400000001011d00011d00000200")
        link = Link(members=OneMember())
        ack, reply, *_, last = frames(link.feed(client(16, p3.DATA, body)))
        self.assertIsNone(link.name)
        self.assertIn(b"Password:", last.payload)
        self.assertEqual((ack.type, reply.type, reply.tx, reply.payload[:2]), (p3.ACK, p3.DATA, 16, b"aT"))
        self.assertIn((fdo.ASYNC_ONLINE, b""), fdo.decode(reply.payload[2:]))

    def test_us_build_signs_on_inside_flap_frames(self):
        def request(payload):
            return b"\x2a\x02\0\0" + len(payload).to_bytes(2, "big") + payload

        def replies(raw):
            found = []
            while raw:
                self.assertEqual((raw[:2], int.from_bytes(raw[2:4], "big")), (b"\x2a\x02", len(found) + first))
                end = 6 + int.from_bytes(raw[4:6], "big")
                found.append(raw[6:end])
                raw = raw[end:]
            return found

        log, first = [], 1
        link = Link(log.append, OneMember())
        link.feed(bytes.fromhex("2a010000000400000001"))
        opening = fdo.stream(fdo.atom(fdo.DE_DATA, b"New User  "), fdo.atom(fdo.DE_DATA, b" "))
        raw = request(b"01\0\1" + bytes(20)) + request(b"Dd\0\1" + opening)
        out = replies(b"".join(link.feed(bytes([b])) for b in raw))
        self.assertIn(b"Password:", out[-1])
        first += len(out)
        fields = fdo.stream(fdo.atom(fdo.DE_DATA, b"Tester"), fdo.atom(fdo.DE_DATA, b"right1"))
        self.assertIn(b"Welcome, Tester", replies(link.feed(request(windows.SIGN_ON + b"\0\1" + fields)))[-1])
        self.assertNotIn(b"right1".hex(), str(log))

    def test_password_is_not_recorded(self):
        log = []
        link = Link(log.append, OneMember())
        link.feed(sign_on("Tester", "hunter22"))
        link.feed(form(17, "Tester", "hunter22"))
        self.assertIn("Tester", str(log))
        self.assertNotIn("hunter22", str(log))
        self.assertNotIn(b"hunter22".hex(), str(log))

    def test_sent_keyword_opens_its_page(self):
        link = signed_on()
        body = bytes.fromhex("4b6b004000010001070400000005010a04000000010301046e657773011d00000200")  # real
        ack, _, window = frames(link.feed(client(17, p3.DATA, body)))
        atoms = fdo.decode(window.payload[2:])
        self.assertIn((windows.START_OBJECT, b"\x01Server News"), atoms)
        self.assertIn((windows.RESPONSE_ID, b"\0\0\0\5"), atoms)

    def test_unknown_keyword_still_gets_a_window(self):
        body = b"Kk\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, b"../server"))
        window = frames(signed_on().feed(client(17, p3.DATA, body)))[-1]
        self.assertIn(b"Keyword Not Found", window.payload)

    def test_every_button_opens_the_page_it_names(self):
        for key in pages.keywords():
            atoms = fdo.decode(pages.open_page(key, "T")[1])
            labels = [d[1:].decode() for k, d in atoms if d[:1] == bytes([windows.BUTTON]) and k in (windows.START_OBJECT, windows.START_SIBLING)]
            sent = [fdo.decode(d)[1][1][2:] for k, d in atoms if k == windows.SELECT_ACTION]
            self.assertEqual(len(labels), len(sent))
            for label, value in zip(labels, sent):
                body = b"zA\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, value.rjust(4, b"\0")))
                window = frames(signed_on().feed(client(17, p3.DATA, body)))[-1]
                self.assertIn(pages.load(label, "Tester")[1].encode(), window.payload)

    def test_closing_aol_and_unsupported_requests_are_answered(self):
        for payload, expected in ((b"Uz\0\0", b"XS\0"), (b"Tr\0\0", None), (b"mm\0\0", b"aT" + fdo.stream(fdo.atom(fdo.WAIT_OFF)))):
            replies = [f.payload for f in frames(signed_on().feed(client(17, p3.DATA, payload)))[1:]]
            self.assertEqual(replies, [expected] if expected else [])

    def test_form_signs_on_only_with_the_right_password(self):
        link = Link(members=OneMember())
        link.feed(sign_on("New User", ""))
        self.assertIn(b"do not match", frames(link.feed(form(17, "Tester", "wrong1")))[-1].payload)
        self.assertIsNone(link.name)
        self.assertIn(b"Welcome, Tester", frames(link.feed(form(18, "Tester", "right1")))[-1].payload)

    def test_no_pages_without_an_account(self):
        link = Link(members=OneMember())
        link.feed(sign_on("New User", ""))
        for tx, token in ((17, b"Kk"), (18, b"zA"), (19, b"mm")):
            body = token + b"\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, b"news"))
            self.assertEqual(frames(link.feed(client(tx, p3.DATA, body)))[-1].payload,
                             b"aT" + fdo.stream(fdo.atom(fdo.WAIT_OFF)))

    def test_three_wrong_passwords_end_the_connection(self):
        link = Link(members=OneMember())
        link.feed(sign_on("Tester", "wrong1"))
        link.feed(form(17, "Tester", "wrong2"))
        for tx, password in ((18, "wrong3"), (19, "right1")):
            self.assertEqual(frames(link.feed(form(tx, "Tester", password)))[-1].payload, b"XS\0")
            self.assertIsNone(link.name)

    def test_requests_before_sign_on_get_nothing(self):
        self.assertEqual(len(frames(Link().feed(client(16, p3.DATA, b"Kk\0\0")))), 1)

    def test_long_page_is_split_and_complete(self):
        link, text = signed_on(), "\n".join(f"Line {i}" for i in range(500))
        sent = frames(link._stream(windows.page("x", "Long", text)))
        self.assertGreater(len(sent), 3)
        self.assertEqual({f.payload[:6] for f in sent}, {b"at\0\0\0\1"})
        atoms = [a for f in sent for a in fdo.decode(f.payload[6:])]
        self.assertEqual(b"".join(d for k, d in atoms if k == windows.APPEND), windows.text_bytes(text))

    def test_unreadable_sign_on_gets_the_form(self):
        for body in (b"Dd\0\0\xff", b"Dd\0\0\x03\x01\x09ab", b"Dd"):
            link = Link(members=OneMember())
            self.assertIn(b"Password:", frames(link.feed(client(16, p3.DATA, body)))[-1].payload)
            self.assertIsNone(link.name)


class FdoTests(unittest.TestCase):
    def test_round_trip_short_and_long(self):
        for size in (0, 127, 128, 300):
            raw = fdo.stream(fdo.atom(fdo.DE_DATA, b"x" * size))
            self.assertEqual(fdo.decode(raw)[1], (fdo.DE_DATA, b"x" * size))


class SocketTest(unittest.TestCase):
    def test_over_tcp_and_capture_written(self):
        with tempfile.TemporaryDirectory() as folder:
            with Server(("127.0.0.1", 0), Path(folder)) as server:
                threading.Thread(target=server.serve_forever, daemon=True).start()
                with socket.create_connection(server.server_address, timeout=5) as sock:
                    sock.sendall(client(0x7F, p3.INIT))
                    reply = sock.recv(64)
                    sock.shutdown(socket.SHUT_WR)
                    self.assertEqual(sock.recv(64), b"")
                server.shutdown()
            self.assertEqual(frames(reply)[0].type, p3.ACK)
            (capture,) = Path(folder).glob("*.jsonl")
            self.assertIn('"type": "INIT"', capture.read_text(encoding="utf-8"))


@unittest.skipUnless(shutil.which("openssl"), "needs openssl to make certificates")
class EncryptionTest(unittest.TestCase):
    def test_relay_encrypts_and_rejects_other_servers(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            for who in ("real", "fake"):
                subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                                "-nodes", "-days", "2", "-subj", "/CN=aol7", "-keyout", folder / f"{who}.key",
                                "-out", folder / f"{who}.crt"], check=True, capture_output=True)
            tls = tls_context(folder / "real.crt", folder / "real.key")
            with Server(("127.0.0.1", 0), folder / "captures", tls) as server:
                threading.Thread(target=server.serve_forever, daemon=True).start()
                port = server.server_address[1]
                hello = client(0x7F, p3.INIT)

                async def through_relay(cert):
                    proxy = await relay.start("127.0.0.1", port, relay.tls_context(folder / cert), "127.0.0.1", 0)
                    async with proxy:
                        reader, writer = await asyncio.open_connection(*proxy.sockets[0].getsockname())
                        writer.write(hello)
                        reply = await asyncio.wait_for(reader.read(64), 10)
                        writer.close()
                        return reply

                self.assertEqual(frames(asyncio.run(through_relay("real.crt")))[0].type, p3.ACK)
                self.assertEqual(asyncio.run(through_relay("fake.crt")), b"")
                with socket.create_connection(server.server_address, timeout=5) as plain:
                    plain.sendall(hello)
                    try:
                        answer = plain.recv(64)
                    except ConnectionError:
                        answer = b""
                    self.assertNotEqual(answer[:1], bytes([p3.MAGIC]))
                server.shutdown()


if __name__ == "__main__":
    unittest.main()
