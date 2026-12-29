import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import boards
import fdo
import myaol
import oscar
import sites
import web
import windows
from server import Link
from test_chat import AnyMember
from test_web import get

GAMES = windows.number("games")
GIF = (Path(boards.__file__).parent / "pictures" / "h_chat.gif").read_bytes()


def segment(kind: int, data: bytes) -> bytes:
    return bytes([0xFF, kind]) + (len(data) + 2).to_bytes(2, "big") + data


JFIF, SIZE, SCAN = segment(0xE0, b"JFIF\0"), segment(0xC0, b"\x08\0\x10\0\x20\3"), segment(0xDA, b"\3") + b"pixels\xff\0"
JPEG = b"\xff\xd8" + JFIF + SIZE + SCAN + b"\xff\xd9"


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.boards = boards.Boards()

    def topics(self, reader, **more):
        return [(t.title, t.messages, t.new, t.name) for t in self.boards.topics(reader, **more)]

    def test_the_list_of_boards(self):
        found = self.boards.all()
        self.assertEqual([b.title for b in found][:2], ["General", "Entertainment"])
        self.assertEqual(len({windows.number(b.key) for b in found}), len(found))
        for wanted in (GAMES, "gamesboard", "gamesboards"):
            self.assertEqual(self.boards.find(wanted).title, "Games")
        for wanted in (0, "", "games", "board"):
            self.assertIsNone(self.boards.find(wanted))

    def test_new_messages(self):
        one = self.boards.post("Ann", "games", 0, "  Chess \n club ", "Who plays?")
        topic = self.boards.message(one).topic
        self.boards.post("Bob Bee", "music", 0, "Jazz", "Yes")
        two = self.boards.post("Bob Bee", "games", topic, "", "I do")
        self.assertEqual(self.topics("ann", board="games"), [("Chess club", 2, 1, "Bob Bee")])
        self.assertEqual(self.boards.counts("Ann"), {"games": (1, 1), "music": (1, 1)})
        self.assertEqual(self.boards.start("Ann", topic), two)
        self.boards.mark("Ann", topic, two)
        self.boards.mark("Ann", topic, one)  # going back changes nothing
        self.assertEqual(self.topics("Ann", new=True), [("Jazz", 1, 1, "Bob Bee")])
        self.assertEqual(self.boards.start("Ann", topic), one)  # nothing new: from the beginning
        self.assertEqual(self.topics("Cat"), [("Chess club", 2, 2, "Bob Bee"), ("Jazz", 1, 1, "Bob Bee")])
        self.boards.mark_all("Cat", "games")
        self.assertEqual(self.boards.counts("Cat"), {"games": (1, 0), "music": (1, 1)})
        self.boards.mark_all("Cat")
        self.assertEqual(self.topics("Cat", new=True), [])

    def test_hidden_people(self):
        topic = self.boards.message(self.boards.post("Ann", "games", 0, "Chess", "a")).topic
        self.boards.post("Bob", "games", topic, "", "b")
        self.boards.post("Bob", "games", 0, "Ludo", "c")
        self.assertEqual(self.topics("Cat", hidden=["bob"]), [("Chess", 1, 1, "Ann")])
        self.assertEqual(len(self.boards.numbers(topic, ["bob"])), 1)

    def test_what_cannot_be_posted(self):
        for title, text, why in (("", "x", "subject"), (" \n", "x", "subject"), ("x", " \r\n ", "message"), ("x", "y" * (boards.MAX_TEXT + 1), "at most")):
            with self.assertRaisesRegex(boards.Refused, why):
                self.boards.post("Ann", "games", 0, title, text)
        with self.assertRaisesRegex(boards.Refused, "deleted"):
            self.boards.post("Ann", "games", 99, "", "x")
        for _ in range(boards.MOST_AT_ONCE):
            number = self.boards.post("Ann", "games", 0, "x" * 99, "a\r\n\r\n\r\n\r\nb\x7fc\x01\r")
        with self.assertRaisesRegex(boards.Refused, "wait"):
            self.boards.post("Ann", "games", 0, "x", "x")
        self.assertEqual(self.boards.message(number)[2:8:5], ("x" * boards.MAX_TITLE, "a\n\nb\nc"))
        self.boards.post("Bob", "games", 0, "x", "x")
        with mock.patch("boards.time.time", return_value=boards.time.time() + boards.WINDOW + 1):
            self.boards.post("Ann", "games", 0, "x", "x")
            with mock.patch("boards.MOST_IN_TOPIC", 1), self.assertRaisesRegex(boards.Refused, "full"):
                self.boards.post("Ann", "games", self.boards.message(number).topic, "", "x")
            with mock.patch("boards.MOST_PER_MEMBER", 11), self.assertRaisesRegex(boards.Refused, "Delete some"):
                self.boards.post("Ann", "games", 0, "x", "x")

    def test_deleting(self):
        one = self.boards.post("Ann", "games", 0, "Chess", "a")
        topic = self.boards.message(one).topic
        two = self.boards.post("Bob", "games", topic, "", "b")
        self.boards.mark("Cat", topic, two)
        self.assertFalse(self.boards.remove(one, "Bob"))
        self.assertTrue(self.boards.remove(one, "ann"))
        self.assertFalse(self.boards.remove(one))
        self.assertEqual(self.topics("Cat"), [("Chess", 1, 0, "Bob")])
        self.boards.forget("Bob")
        self.assertEqual(self.topics("Cat"), [])
        self.assertFalse(self.boards.keeps("Cat"))  # the topic is gone, and what was known of its readers

    def test_votes(self):
        one = self.boards.post("Ann", "games", 0, "Best game?", "", " Chess \r\nGo\r\n\r\nChess\r\nLudo")
        self.assertEqual(self.boards.message(one).poll, "Chess\nGo\nLudo")
        for name, choice in (("Ann", 1), ("Bob", 1), ("bob", 0), ("Cat", 1), ("Cat", 3), ("Dan", -1)):
            self.boards.vote(name, one, choice)
        self.assertEqual(self.boards.votes("Bob", one), ({0: 1, 1: 2}, 0))
        self.assertEqual(self.boards.votes("Dan", one)[1], None)
        two = self.boards.post("Bob", "games", self.boards.message(one).topic, "", "nice")
        self.boards.vote("Ann", two, 0)  # not a poll
        self.assertEqual(self.boards.votes("Ann", two), ({}, None))
        self.assertTrue(self.boards.keeps("Cat"))
        self.boards.forget("Cat")
        self.assertFalse(self.boards.keeps("Cat"))
        self.boards.remove(one)
        self.assertEqual(self.boards.votes("Ann", one), ({}, None))
        for poll in ("", "one", "x\nx", "\n".join("abcdefghi"), "ok\n" + "x" * 41):
            with self.assertRaises(boards.Refused):
                self.boards.post("Ann", "games", 0, "Best?", "", poll)

    def test_pictures(self):
        one = self.boards.post("Ann", "games", 0, "Chess", "Look")
        self.assertFalse(self.boards.message(one).picture)
        self.boards.add_picture("ann", one, GIF)
        self.assertEqual((self.boards.picture(one), self.boards.message(one).picture), (("gif", GIF), True))
        self.boards.add_picture("Ann", one, JPEG)
        self.assertEqual(self.boards.picture(one), ("jpeg", JPEG))
        with self.assertRaises(boards.Refused):
            self.boards.add_picture("Bob", one, GIF)
        self.assertFalse(self.boards.remove_picture(one, "Bob"))
        self.assertTrue(self.boards.remove_picture(one, "Ann"))
        self.boards.add_picture("Ann", one, GIF)
        with mock.patch.object(boards, "MOST_PICTURES", 1):
            self.boards.add_picture("Ann", one, JPEG)  # in place of the old one
            two = self.boards.post("Ann", "games", 1, "", "More")
            with self.assertRaises(boards.Refused):
                self.boards.add_picture("Ann", two, GIF)
        self.boards.remove(one)
        self.assertIsNone(self.boards.picture(one))

    def test_what_is_taken_out_of_pictures(self):
        secret = segment(0xE1, b"Exif where it was taken") + segment(0xFE, b"a comment")
        self.assertEqual(boards.checked(b"\xff\xd8" + JFIF + secret + SIZE + SCAN + b"\xff\xd9<script>"), ("jpeg", JPEG))
        comment = b"\x21\xfe\x09a comment\0"
        at = 13 + 3 * 2 ** ((GIF[10] & 7) + 1)
        self.assertEqual(boards.checked(GIF[:at] + comment + GIF[at:] + b"<script>"), ("gif", GIF))
        for bad in (b"", b"BM bitmap", b"<html>", GIF[:200], GIF[:6], GIF[:at] + b";", JPEG[:-2], JPEG[:9], b"\xff\xd8\xff\xe0\0\0" * 9, b"\xff\xd8" + SCAN + b"\xff\xd9",
                    GIF[:6] + b"\xff\x7f" + GIF[8:], GIF + bytes(boards.MAX_PICTURE)):
            with self.assertRaises(boards.Refused, msg=bad[:20]):
                boards.checked(bad)
        for size in range(len(GIF)):  # wherever it is cut, there is an answer
            with self.assertRaises(boards.Refused):
                boards.checked(GIF[:size])

    def test_boards_from_before_polls(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder, "b.db")
            db = sqlite3.connect(file)
            db.executescript("create table topic (id integer primary key autoincrement, board text, title text);"
                             "create table message (id integer primary key autoincrement, topic integer, owner text, name text, written integer, text text);"
                             "insert into topic values (1, 'games', 'Chess'); insert into message values (1, 1, 'ann', 'Ann', 5, 'old')")
            db.close()
            for _ in range(2):
                kept = boards.Boards(file)
                self.assertEqual(kept.message(1)[7:], ("old", "", False))
                kept.db.close()

    def test_the_owners_tool(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder, "b.db")
            run = lambda *words: subprocess.run([sys.executable, boards.__file__, *words, "--file", str(file)], capture_output=True, text=True, timeout=30)
            self.assertIn("no messages", run("list").stderr)
            kept = boards.Boards(file)
            one = kept.post("Ann", "games", 0, "Chess", "Who plays?")
            kept.post("Bob", "games", 1, "", "I do")
            self.assertIn("1: [games] Chess (2 messages, last by Bob", run("list").stdout)
            self.assertIn("Who plays?", run("show", "1").stdout)
            kept.add_picture("Ann", one, GIF)
            poll = kept.post("Ann", "games", 0, "Best?", "", "Chess\nGo")
            kept.vote("Bob", poll, 1)
            self.assertIn("[0] Chess\n[1] Go", run("show", "2").stdout)
            self.assertEqual(run("remove-topic", "2").stdout.strip(), "done")
            self.assertIn(f"boards.py picture {one}", run("show", "1").stdout)
            saved = subprocess.run([sys.executable, boards.__file__, "picture", str(one), "--file", str(file)], cwd=folder, capture_output=True, text=True, timeout=30)
            self.assertEqual((saved.stdout.strip(), Path(folder, f"picture-{one}.gif").read_bytes()), (f"saved as picture-{one}.gif", GIF))
            self.assertEqual(run("remove-picture", str(one)).stdout.strip(), "done")
            self.assertIn("no picture", run("picture", str(one)).stderr)
            self.assertEqual(run("remove", str(one)).stdout.strip(), "done")
            self.assertEqual(self.topics_of(kept), 1)
            self.assertEqual(run("remove-topic", "1").stdout.strip(), "done")
            self.assertIn("nothing with this number", run("remove", "1").stderr)
            self.assertEqual(self.topics_of(kept), 0)
            kept.db.close()

    @staticmethod
    def topics_of(kept):
        return sum(t.messages for t in kept.topics(""))


class WindowTests(unittest.TestCase):
    def setUp(self):
        self.forum, self.hub, self.limits = boards.Boards(), oscar.Hub(), {}

    def join(self, name):
        members = AnyMember()
        members.load = lambda: {k: {"name": k, "limit": limit} for k, limit in self.limits.items()}
        link = Link(members=members, hub=self.hub, forum=self.forum)
        link.flap = True
        link._token(b"Dd", fdo.stream(*(fdo.atom(fdo.DE_DATA, v.encode()) for v in (name, "secret"))), b"")
        return link

    def ask(self, link, *what):
        """Click something, as the client sends it."""
        body = fdo.stream(fdo.atom(fdo.DE_DATA, boards.ask(*what)[2:]))
        return self.in_order(link._token(boards.BOARD, body, b"\0\0" + body))

    def in_order(self, sent):
        """AOL waits forever if the packets do not come in the order of their numbers."""
        rest, numbers = sent, []
        while rest:
            numbers.append(int.from_bytes(rest[2:4], "big"))
            rest = rest[6 + int.from_bytes(rest[4:6], "big"):]
        self.assertEqual(numbers, list(range(numbers[0], numbers[0] + len(numbers))) if numbers else [])
        return sent

    def write(self, link, text, title=None, choices=None):
        fields = [(boards.TITLE_TAG, title)] * (title is not None) + [(boards.TEXT_TAG, text)] + [(boards.CHOICES_TAG, choices)] * (choices is not None)
        body = fdo.stream(*(a for tag, value in fields for a in (
            fdo.atom(windows.CONTEXT_TAG, b"\0\0" + tag), fdo.atom(fdo.DE_DATA, value.encode("latin-1")), fdo.atom(windows.END_CONTEXT, b"\0\0" + tag))))
        out = b""
        for piece in (body[:-20], body[-20:]):  # AOL cuts long ones
            out += link._token(boards.POST, piece, b"\0\0" + piece)
        return self.in_order(out)

    def test_from_the_keyword_to_an_answer(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        self.assertIn(b"Games\t0", ann._open("message boards"))
        self.assertIn(b"no posts on this board yet", ann._open("Games Board"))
        self.assertIn(b"can read it until", self.ask(ann, boards.WRITE, GAMES))
        got = self.write(ann, "Who plays?\r\nI do.", "Chess")
        self.assertIn(b"Message 1 of 1\r\n\r\nWho plays?\r\nI do.", got)
        self.assertIn(windows.close("write"), got)
        self.assertEqual(len(self.forum.topics("")), 1)
        self.write(ann, "Who plays?", "Chess")  # a second click on Post
        self.assertEqual(len(self.forum.topics("")), 1)
        self.assertIn(b"Games (1 new)\t1", bob._open("boards"))
        self.assertIn(b"Games: Chess (1 new)\t1", self.ask(bob, boards.FIND_NEW))
        topic = self.forum.topics("")[0].number
        got = self.ask(bob, boards.READ, topic)
        self.assertIn(b"From: Ann", got)
        self.assertNotIn(b"  Delete  ", got)
        self.assertNotIn(b"Enter Subject:", self.ask(bob, boards.REPLY, topic))
        self.assertIn(b"Message 2 of 2", self.write(bob, "Me too"))
        self.assertIn(b"no new posts", self.ask(bob, boards.FIND_NEW))
        self.assertIn(b"Me too", self.ask(ann, boards.READ, topic))

    def test_a_poll(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        self.assertIn(b"\x06Create Poll", ann._open("games board"))
        self.assertIn(b"Choices, 2 to 8", self.ask(ann, boards.POLL, GAMES))
        self.assertIn(b"Enter 2 to 8", self.write(ann, "", "Best game?"))
        got = self.write(ann, "", "Best game?", "Chess\r\nGo")
        self.assertIn(b"0 votes so far", got)
        number = self.forum.topics("")[0].last
        self.assertIn(fdo.atom(windows.SEND_TOKEN_ARG, boards.ask(boards.VOTE + 1, number)), got)
        self.assertIn(b"Go: 1 (your vote)", self.ask(bob, boards.VOTE + 1, number))
        self.assertIn(b"1 vote so far", self.ask(ann, boards.MESSAGE, number))
        got = self.ask(bob, boards.VOTE, number)
        self.assertIn(b"Chess: 1 (your vote)", got)
        self.assertIn(b"Go: 0", got)
        self.assertIn(b"has been deleted", self.ask(bob, boards.VOTE, 99))
        self.ask(ann, boards.WRITE, GAMES)
        self.write(ann, "plain", "No poll", "Chess\r\nGo")  # fields that this window does not have
        self.assertEqual(self.forum.message(self.forum.topics("")[0].last).poll, "")
        self.limits["bobbee"] = "kids"
        self.ask(self.join("Bob Bee"), boards.VOTE + 1, number)
        self.assertEqual(self.forum.votes("Bob Bee", number), ({0: 1}, 0))

    def test_a_picture(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        self.ask(ann, boards.WRITE, GAMES)
        self.assertIn(b"Add Picture", self.write(ann, "Look", "Chess <club>"))
        number = self.forum.topics("")[0].last
        self.assertNotIn(b"Picture", self.ask(bob, boards.MESSAGE, number))
        address = f"{web.START}boardpicture?message={number}"
        self.assertIn(address.encode(), self.ask(ann, boards.PICTURE, number))
        page = web.Web()

        def send(link, data, referer=address):
            body = b'--XYZ\r\nContent-Disposition: form-data; name="picture"; filename="C:\\a.gif"\r\nContent-Type: image/gif\r\n\r\n' + data + b"\r\n--XYZ--\r\n"
            head = f"POST {address} HTTP/1.0\r\nReferer: {referer}\r\nContent-Type: multipart/form-data; boundary=XYZ\r\nContent-Length: {len(body)}\r\n\r\n"
            self.assertTrue(web.whole(head.encode() + body))
            return page.answer(head.encode() + body, link.me)

        self.assertIn(b"There is no picture", page.answer(get(address), ann.me))
        self.assertIn(b"There is no picture", send(ann, GIF, "http://elsewhere.test/"))
        self.assertIn(b"There is no picture", send(bob, GIF))
        self.assertIn(b"Only GIF and JPEG", send(ann, b"BM"))
        self.assertIn(b"Choose a picture", send(ann, b""))
        got = send(ann, GIF)
        self.assertIn(b"The picture was added", got)
        self.assertIn(b"Chess &lt;club&gt;", got)
        self.assertIn(b"See Picture", self.ask(bob, boards.MESSAGE, number))
        image = get(address.replace("boardpicture", "boardimage"))
        self.assertEqual(page.answer(image, bob.me).partition(b"\r\n\r\n")[2], GIF)
        self.assertNotIn(b"<form", page.answer(get(address), bob.me))
        self.assertIn(b"boardimage", page.answer(get(address + "&do=remove", f"Referer: {address}"), bob.me))
        bob.me.kids = True
        self.assertNotIn(GIF, page.answer(image, bob.me))
        bob.me.kids = False
        with mock.patch.object(self.hub, "denied", lambda name: {"ann"}):
            self.assertNotIn(GIF, page.answer(image, bob.me))
            self.assertIn(b"deleted", page.answer(get(address), bob.me))
        self.assertIn(b"was removed", page.answer(get(address + "&do=remove", f"Referer: {address}"), ann.me))
        for wrong in ("x", "", "99", "9" * 30):
            self.assertIn(b"deleted", page.answer(get(f"{web.START}boardpicture?message={wrong}"), ann.me))

    def test_long_message_in_pieces(self):
        ann, a, text = self.join("Ann"), fdo.atom, "I play chess. " * 100
        self.ask(ann, boards.WRITE, GAMES)
        body = fdo.stream(a(windows.CONTEXT_TAG, b"\0\0" + boards.TITLE_TAG), a(fdo.DE_DATA, b"Chess"), a(windows.CONTEXT_TAG, b"\0\0" + boards.TEXT_TAG),
                          a(fdo.LARGE, b"\3\1"), *(a(fdo.LARGE_PART, text[i:i + 112].encode()) for i in range(0, 1344, 112)), a(fdo.LARGE_END, text[1344:].encode()))
        for i in range(0, len(body), 115):
            ann._token(boards.POST, body[i:i + 115], b"\0\0" + body[i:i + 115])
        self.assertEqual(self.forum.message(1).text, text.strip())

    def test_an_answer_does_not_mark_others_as_read(self):
        ann, bob = self.join("Ann"), self.join("Bob")
        topic = self.forum.message(self.forum.post("Ann", "games", 0, "Chess", "a")).topic
        self.ask(bob, boards.REPLY, topic)
        self.write(bob, "b")
        self.assertIn(b"1 new", self.ask(bob, boards.TOPICS, GAMES))
        self.assertIn(b"no new", self.ask(bob, boards.MARK_READ))
        self.assertIn(b"1 new", self.ask(ann, boards.TOPICS, GAMES))

    def test_deleting(self):
        ann, bob = self.join("Ann"), self.join("Bob")
        number = self.forum.post("Ann", "games", 0, "Chess", "a")
        self.assertIn(b"cannot be deleted", self.ask(bob, boards.DELETE_NOW, number))
        self.assertIn(b"  Delete  ", self.ask(ann, boards.READ, self.forum.message(number).topic))
        self.assertIn(b"cannot be undone", self.ask(ann, boards.DELETE, number))
        self.assertTrue(self.forum.message(number))
        self.assertIn(b"was deleted", self.ask(ann, boards.DELETE_NOW, number))
        for what in range(12):  # nothing left with these numbers, and no errors
            self.ask(ann, what, number)
        self.assertIn(b"has been deleted", self.ask(bob, boards.READ, 1))
        body = fdo.stream()
        self.assertIn(b"Message Boards", ann._token(boards.BOARD, body, body))

    def test_refused_text_stays_in_its_window(self):
        ann = self.join("Ann")
        self.ask(ann, boards.WRITE, GAMES)
        got = self.write(ann, "Hi", "")
        self.assertIn(b"Not posted. Enter a subject.", got)
        self.assertNotIn(windows.close("write"), got)
        self.assertIn(b"Message 1 of 1", self.write(ann, "Hi", "Hello"))
        self.ask(ann, boards.WRITE, GAMES)
        damaged = b"\1\1\x7f" + fdo.atom(fdo.END)
        self.assertIn(b"could not be read", ann._token(boards.POST, damaged, damaged))

    def test_limits_and_blocked_people(self):
        self.limits.update(kid="kids", teen="teen")
        self.forum.post("Ann", "games", 0, "Chess", "a")
        kid, teen, cat = self.join("Kid"), self.join("Teen"), self.join("Cat")
        for got in (kid._open("boards"), kid._open("games board"), self.ask(kid, boards.READ, 1), self.ask(kid, boards.WRITE, GAMES)):
            self.assertIn(b"turned off", got)
        kid.writing = "games", 0
        self.write(kid, "x", "x")
        self.assertEqual(len(self.forum.topics("")), 1)
        self.assertIn(b"Chess", teen._open("games board"))
        self.hub.items("Cat")[(0, 1)] = ["Ann", oscar.DENY, b""]
        self.assertNotIn(b"Chess", cat._open("games board"))
        self.assertIn(b"has been deleted", self.ask(cat, boards.READ, 1))

    def test_pages_of_topics(self):
        with mock.patch("boards.MOST_AT_ONCE", 99):
            for n in range(boards.PER_PAGE + 3):
                self.forum.post("Ann", "games", 0, f"Topic {n:02}", "x")
        cat = self.join("Cat")
        first, second = self.ask(cat, boards.TOPICS, GAMES), self.ask(cat, boards.TOPICS, GAMES, 1)
        self.assertIn(b"Topic 27", first)
        self.assertIn(b"\6More", first)
        self.assertNotIn(b"Topic 02", first)
        self.assertIn(b"Topic 02", second)
        self.assertIn(b"\6Newer", second)
        self.assertNotIn(b"\6More", second)

    def test_buttons_open_the_chosen_line(self):
        for n in range(2):
            self.forum.post("Ann", "games", 0, "Same title", f"text {n}")
        bob = self.join("Bob Bee")
        press = lambda words: self.in_order(bob._token(boards.OPEN, body := fdo.stream(fdo.atom(fdo.DE_DATA, words)), b"\0\0" + body))
        bob._open("boards")
        self.assertIn(b"Same title (1 new) (2)\t1", press(b"Games (2 new)\t2"))
        self.assertIn(b"text 1", press(b"Same title (1 new)\t1"))
        self.assertIn(b"text 0", press(b"Same title (1 new) (2)\t1"))
        self.assertNotIn(b"text", press(b"something else"))

    def test_requests_are_short_enough(self):
        for what in range(10):
            for given in ((0xFFFF, 255) if what in boards.PAGED else (0xFFFFFF, 0), (0, 0)):
                sent = boards.ask(what, *given)
                self.assertEqual((len(sent), sent[:2]), (6, boards.BOARD))
                self.assertEqual(boards.read_ask(sent[2:]), (what, *given))
        self.assertEqual(boards.read_ask(b"")[0], boards.BOARDS)

    def test_nothing_of_a_message_is_recorded(self):
        ann, log = self.join("Ann"), []
        ann.record = log.append
        self.ask(ann, boards.WRITE, GAMES)
        self.write(ann, "a secret", "hidden words")
        self.assertNotIn(b"a secret".hex(), str(log))
        self.assertNotIn("hidden words", Link._loggable(boards.POST + b"hidden words"))

    def test_links_on_channel_pages(self):
        page = web.Web()
        for channel, there in (("games", True), ("radio", True), ("weather", False)):
            for kids in (False, True):
                me = myaol.Me("Ann", kids, None, self.hub, myaol.Favorites(), self.forum)
                self.assertEqual(b"Talk about it" in page.answer(get(web.START + channel), me), there and not kids, channel)
        self.assertEqual({sites.key(b.title) for b in self.forum.all()} & {"general", "help"}, {"general", "help"})


if __name__ == "__main__":
    unittest.main()
