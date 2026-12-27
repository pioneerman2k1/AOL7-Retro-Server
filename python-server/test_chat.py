import unittest

import chat
import fdo
import pages
import windows
from server import Link


class AnyMember:
    def check(self, name, password):
        return name


class ChatTests(unittest.TestCase):
    def setUp(self):
        self.rooms = chat.Rooms()

    def join(self, name, room=None):
        link = Link(members=AnyMember(), rooms=self.rooms)
        link.flap = True
        fields = [fdo.atom(fdo.DE_DATA, v.encode()) for v in (name, "secret")]
        link._token(b"Dd", fdo.stream(*fields), b"")
        if room is not None:
            self.send(link, chat.ENTER, room)
        return link

    def send(self, link, token, text=""):
        """Send a request; returns every request that comes back."""
        data = text if isinstance(text, bytes) else text.encode("latin-1")
        body = fdo.stream(fdo.atom(fdo.DE_DATA, data))
        return self.split(link._token(token, body, b"\0\0" + body) + link.flush())

    def split(self, raw):
        found = []
        while raw:
            size = int.from_bytes(raw[4:6], "big")
            found.append(raw[6:6 + size])
            raw = raw[6 + size:]
        return found

    def heard(self, link):
        return self.split(link.flush())

    def test_two_people_talk(self):
        ann = self.join("Ann", "Lobby")
        bob = self.join("Bob")
        self.assertEqual(self.send(bob, chat.ENTER, " LOBBY ")[-2:], [b"CA\1Ann\0", b"CA\2Bob\0"])
        self.assertEqual(self.heard(ann), [b"CA\2Bob\0"])
        self.assertEqual(self.send(bob, chat.SAY, "hi <b> &\r\n there"), [b"AA\2hi <b> & there\0"])
        self.assertEqual(self.heard(ann), [b"AA\2hi <b> & there\0"])
        self.assertEqual(self.send(bob, chat.SAY, " \0\r\n "), [])
        self.assertEqual(self.rooms.list(), [("Lobby", 2)])

    def test_the_window_comes_before_the_people(self):
        out = self.send(self.join("Ann"), chat.ENTER, "Den")
        window = next(i for i, sent in enumerate(out) if fdo.atom(chat.USE_WINDOW) in sent)
        self.assertEqual(out[window + 1:], [b"CA\1Ann\0"])
        self.assertIn(fdo.atom(windows.TAG, b"\1\0"), out[window])
        self.assertIn(fdo.atom(windows.TAG, b"\1\1"), out[window])

    def test_typing_field_cannot_be_mistaken_for_a_person(self):
        self.assertGreater(int.from_bytes(chat.TYPED_TAG, "big"), 0x101)

    def test_leaving(self):
        ann, bob, cat = (self.join(name, "Den") for name in ("Ann", "Bob", "Cat"))
        self.heard(ann)
        self.assertEqual(self.send(bob, chat.LEAVE, b"\0\1")[0], b"aT" + fdo.stream(fdo.atom(fdo.WAIT_OFF)))  # no hourglass
        self.assertEqual(self.heard(ann), [b"CB\2"])
        cat.end()  # the connection broke
        self.assertEqual(self.heard(ann), [b"CB\3"])
        self.assertEqual(self.send(self.join("Dan"), chat.ENTER, "den")[-1], b"CA\2Dan\0")  # a free number again
        ann._token(b"Uz", b"", b"")
        self.assertEqual(self.rooms.list(), [("Lobby", 0), ("Den", 1)])

    def test_another_room(self):
        ann, bob = self.join("Ann", "Den"), self.join("Bob", "Den")
        self.send(bob, chat.ENTER, "Attic")
        self.send(bob, chat.LEAVE, b"\0\1")  # AOL reports the first window's end late
        self.assertEqual(self.rooms.list(), [("Lobby", 0), ("Attic", 1), ("Den", 1)])
        self.heard(ann)
        self.send(bob, chat.SAY, "alone")
        self.assertEqual(self.heard(ann), [])
        self.send(bob, chat.LEAVE, b"\0\2")
        self.assertEqual(self.rooms.list(), [("Lobby", 0), ("Den", 1)])

    def test_full_room(self):
        for n in range(chat.MOST):
            self.join(f"Member {n}", "Den")
        late = self.join("Late")
        self.assertIn(b"Den is full.", b"".join(self.send(late, chat.ENTER, "Den")))
        self.assertEqual(dict(self.rooms.list())["Den"], chat.MOST)

    def test_names_and_lines_are_cleaned_and_cut(self):
        ann = self.join("Ann", "x" * 90)
        self.assertEqual(self.rooms.list()[1], ("x" * chat.MAX_NAME, 1))
        self.assertEqual(self.send(ann, chat.SAY, "y" * 900), [b"AA\1" + b"y" * chat.MAX_LINE + b"\0"])
        self.send(ann, chat.ENTER, "")
        self.assertEqual(self.rooms.list(), [("Lobby", 1)])

    def test_keyword_and_buttons_open_the_list(self):
        ann = self.join("Ann", "Den")
        for token, data in ((b"Kk", b"Chat"), (b"f1", bytes.fromhex("002c931c")), (b"f1", bytes.fromhex("002ce3ab"))):
            body = fdo.stream(fdo.atom(windows.RESPONSE_ID, b"\0\0\0\6"), fdo.atom(fdo.DE_DATA, data))
            window = self.split(ann._token(token, body, body))[-1]
            self.assertIn(b"Den (1 person)", window)
            self.assertIn(fdo.atom(windows.RESPONSE_ID, b"\0\0\0\6"), window)

    def test_help_lists_chat(self):
        self.assertIn("\n  chat\n", pages.load("help", "Ann")[2])

    def test_nothing_before_sign_on(self):
        link = Link(members=AnyMember(), rooms=self.rooms)
        self.send(link, chat.ENTER, "Den")
        self.assertEqual(self.rooms.list(), [("Lobby", 0)])

    def test_what_is_said_is_not_recorded(self):
        log = []
        link = self.join("Ann", "Den")
        link.record = log.append
        said = b"zT\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, b"a secret"))
        link.feed(b"\x2a\2\0\0" + len(said).to_bytes(2, "big") + said)
        self.assertEqual(len(log), 2)
        self.assertNotIn(b"a secret".hex(), str(log))


if __name__ == "__main__":
    unittest.main()
