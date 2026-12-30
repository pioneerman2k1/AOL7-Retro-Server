import json
import struct
import tempfile
import unittest
from pathlib import Path

import oscar
from oscar import tlv


class Member:
    """A signed-on messaging client that remembers what it was sent."""

    def __init__(self, hub, name, buddies=()):
        self.raw, self.closed = b"", False
        self.session = oscar.Session(hub, name, self.receive, self.close)
        self.session.start()
        self.ask(3, 4, b"".join(oscar.text(b) for b in buddies))
        self.ask(1, 2)
        self.take()

    def receive(self, data):
        self.raw += data

    def close(self):
        self.closed = True

    def ask(self, family, kind, data=b"", request=7):
        body = struct.pack(">HHHI", family, kind, 0, request) + data
        self.session.feed(struct.pack(">BBHH", 0x2A, 2, 0, len(body)) + body)

    def take(self):
        """[((family, kind), data)] received since last time."""
        found = []
        while self.raw:
            _, channel, _, size = struct.unpack_from(">BBHH", self.raw)
            body, self.raw = self.raw[6:6 + size], self.raw[6 + size:]
            if channel == 2:
                found.append((struct.unpack_from(">HH", body), body[10:]))
        return found

    def kinds(self):
        return [kind for kind, _ in self.take()]

    def message(self, to, words=b"hi", extra=b""):
        self.ask(4, 6, b"COOKIE00" + b"\0\1" + oscar.text(to) + tlv(2, words) + extra)


def item(name, group, number, kind, data=b""):
    return struct.pack(">H", len(name)) + name.encode() + struct.pack(">HHHH", group, number, kind, len(data)) + data


class Messages(unittest.TestCase):
    def setUp(self):
        self.hub = oscar.Hub()
        self.ann, self.bob = Member(self.hub, "Ann Example"), Member(self.hub, "Bob Example")

    def test_delivered_with_the_senders_name(self):
        self.ann.message("bobexample", b"hello", tlv(3, b""))
        [(kind, data)] = self.bob.take()
        self.assertEqual(kind, (4, 7))
        self.assertTrue(data.startswith(b"COOKIE00\0\1\x0bAnn Example"))
        self.assertTrue(data.endswith(tlv(2, b"hello")))
        self.assertEqual(self.ann.kinds(), [(4, 0x0C)])  # the receipt it asked for

    def test_offline_member(self):
        self.ann.message("Nobody")
        self.assertEqual(self.ann.take(), [((4, 1), b"\0\4")])

    def test_typing_is_passed_on(self):
        self.ann.ask(4, 0x14, bytes(8) + b"\0\1" + oscar.text("Bob Example") + b"\0\2")
        self.assertEqual(self.bob.take(), [((4, 0x14), bytes(8) + b"\0\1" + oscar.text("Ann Example") + b"\0\2")])

    def test_profile_and_away_message(self):
        self.bob.ask(2, 4, tlv(1, b"text") + tlv(2, b"my profile") + tlv(4, b"out"))
        self.ann.ask(2, 5, b"\0\3" + oscar.text("Bob Example"))
        self.assertTrue(self.ann.take()[0][1].endswith(tlv(4, b"out")))

    def test_damaged_and_unknown_requests(self):
        self.ann.ask(4, 6, b"\0")
        self.ann.ask(0x13, 8, b"\0\5a")
        self.assertEqual(self.ann.take(), [])
        self.ann.ask(0x77, 1)
        self.assertEqual(self.ann.take(), [((0x77, 1), b"\0\x08")])

    def test_not_a_frame_ends_the_connection(self):
        self.ann.session.feed(b"GET / HTTP/1.0\r\n")
        self.assertTrue(self.ann.closed)
        self.assertNotIn("annexample", self.hub.sessions)


class Buddies(unittest.TestCase):
    def setUp(self):
        self.hub = oscar.Hub()
        self.ann = Member(self.hub, "Ann Example", ["Bob Example"])

    def test_arriving_going_away_and_leaving(self):
        bob = Member(self.hub, "Bob Example")
        self.assertEqual(self.ann.kinds(), [(3, 0x0B)])
        bob.ask(2, 4, tlv(4, b"out"))
        [(kind, data)] = self.ann.take()
        self.assertEqual((kind, data[16:22]), ((3, 0x0B), tlv(1, b"\0\x24")))
        bob.session.leave()
        self.assertEqual(self.ann.kinds(), [(3, 0x0C)])

    def test_already_online(self):
        ann = self.ann.session
        cat = Member(self.hub, "Cat Example")
        cat.ask(3, 4, oscar.text("Ann Example"))
        self.assertTrue(cat.take()[0][1].startswith(oscar.text(ann.name)))

    def test_stored_list(self):
        bob = Member(self.hub, "Bob Example")
        bob.ask(0x13, 8, item("Friends", 1, 0, 1) + item("Ann Example", 1, 5, oscar.BUDDY))
        self.assertEqual(bob.take()[0], ((0x13, 0x0E), bytes(4)))
        bob.ask(0x13, 8, item("Ann Example", 1, 5, oscar.BUDDY))
        self.assertEqual(bob.take()[0][1], b"\0\3")  # already there
        bob.ask(0x13, 0x0A, item("Friends", 1, 0, 1))
        bob.ask(0x13, 4)
        self.assertIn(item("Ann Example", 1, 5, 0), bob.take()[-1][1])

    def test_adding_a_buddy_shows_them_at_once(self):
        bob = Member(self.hub, "Bob Example")
        bob.ask(0x13, 8, item("Ann Example", 1, 5, oscar.BUDDY))
        self.assertEqual(bob.kinds(), [(0x13, 0x0E), (3, 0x0B)])

    def test_blocking_works_both_ways(self):
        bob = Member(self.hub, "Bob Example")
        self.ann.take()
        bob.ask(0x13, 8, item("Ann Example", 0, 9, oscar.DENY))
        self.assertEqual(self.ann.kinds(), [(3, 0x0C)])  # Bob seems to leave
        self.ann.message("Bob Example")
        bob.message("Ann Example")
        self.assertEqual(self.ann.take(), [((4, 1), b"\0\4")])
        self.assertEqual(bob.kinds(), [(0x13, 0x0E), (4, 1)])
        bob.ask(0x13, 0x0A, item("Ann Example", 0, 9, oscar.DENY))
        self.assertEqual(self.ann.kinds(), [(3, 0x0B)])

    def test_privacy_settings(self):
        for mode, blocked in ((oscar.ALLOW_ALL, False), (oscar.BLOCK_ALL, True), (oscar.ONLY_PERMITTED, True),
                              (oscar.NOT_DENIED, False), (oscar.ONLY_BUDDIES, True)):
            self.hub.items("Bob Example")[0, 1] = ["", oscar.MODE, tlv(0xCA, bytes([mode]))]
            self.assertEqual(self.hub.blocks("Bob Example", "Ann Example"), blocked, mode)
        self.hub.items("Bob Example")[0, 2] = ["Ann Example", oscar.DENY, b""]
        for mode, hidden in ((oscar.NOT_DENIED, {"annexample"}), (oscar.ONLY_BUDDIES, {"annexample"}), (oscar.ALLOW_ALL, set())):  # the name stays in the list
            self.hub.items("Bob Example")[0, 1] = ["", oscar.MODE, tlv(0xCA, bytes([mode]))]
            self.assertEqual(self.hub.denied("Bob Example"), hidden, mode)

    def test_reports_are_kept_for_the_owner(self):
        with tempfile.TemporaryDirectory() as folder:
            bob = Member(oscar.Hub(Path(folder)), "Bob Example")
            comment = b"rude\r\n2026 fake line"
            for _ in range(11):
                bob.ask(4, 0x12, oscar.text("Ann Example") + struct.pack(">H", len(comment)) + comment)
            self.assertEqual(bob.kinds(), [(4, 0x13)] * 10 + [(4, 1)])
            lines = (Path(folder) / "reports.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 10)
            self.assertIn("Bob Example reports Ann Example: rude  2026 fake line", lines[0])

    def test_kept_on_disk(self):
        with tempfile.TemporaryDirectory() as folder:
            Member(oscar.Hub(Path(folder)), "Bob Example").ask(0x13, 8, item("Ann Example", 1, 5, 0, b"\1"))
            self.assertEqual(oscar.Hub(Path(folder)).items("bob example"), {(1, 5): ["Ann Example", 0, b"\1"]})
            self.assertEqual(len(json.loads((Path(folder) / "bobexample.json").read_text())), 1)


class Connecting(unittest.TestCase):
    def test_signing_on_elsewhere_ends_the_first(self):
        hub = oscar.Hub()
        first, second = Member(hub, "Ann Example"), Member(hub, "Ann Example")
        self.assertTrue(first.closed)
        first.session.leave()
        self.assertIs(hub.sessions["annexample"], second.session)


if __name__ == "__main__":
    unittest.main()
