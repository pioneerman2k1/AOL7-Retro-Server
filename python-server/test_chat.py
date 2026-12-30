import tempfile
import threading
import unittest
from pathlib import Path

import art
import chat
import fdo
import mail
import oscar
import pages
import windows
from server import Link


class AnyMember:
    def check(self, name, password):
        return name

    def load(self):
        return {}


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

    def split(self, raw, counts=False):
        """Without the number of people in the window, unless ``counts`` is set."""
        found = []
        while raw:
            size = int.from_bytes(raw[4:6], "big")
            found.append(raw[6:6 + size])
            raw = raw[6 + size:]
        return [one for one in found if (b"People Here - " in one and one[:2] == b"aT" and len(one) < 100) == counts]

    def heard(self, link):
        return self.split(link.flush())

    def test_two_people_talk(self):
        ann = self.join("Ann", "Lobby")
        bob = self.join("Bob")
        self.assertEqual(self.send(bob, chat.ENTER, " LOBBY ")[-2:], [b"CA\1Ann\0", b"CA\2Bob\0"])
        self.assertEqual(self.heard(ann), [b"CA\2Bob\0"])
        typed = '<HTML><FONT  SIZE=2 PTSIZE=10 FAMILY="SANSSERIF" FACE="Arial" LANG="0">hi <A HREF="x"><B>&amp;\r\n there</B></A></FONT></HTML>'
        line = b"AA\2hi <B>&amp; there</B> \0"
        self.assertEqual(self.send(bob, chat.SAY, typed), [line])
        self.assertEqual(self.heard(ann), [line])
        self.assertEqual(self.send(bob, chat.SAY, " \0\r\n "), [])
        self.assertEqual(self.rooms.list(), [("Lobby", 2)])

    def test_window_of_an_older_setup_program(self):
        ann, bob = self.join("Ann", "Lobby"), self.join("Bob")
        bob.relay = True  # one that did not say that it knows styles
        self.assertNotIn(fdo.atom(windows.MAKE_HTML), b"".join(sent for sent in self.send(bob, chat.ENTER, "Lobby") if b"Send" in sent).split(b"Notify")[0])
        self.heard(ann)
        self.send(ann, chat.SAY, "<B>a &lt; b</B>")
        self.assertTrue(self.heard(bob)[-1].endswith(b"AA\1a < b\0"))
        self.send(bob, chat.SAY, "<B>a")
        self.assertEqual(self.heard(ann)[-1], b"AA\2&lt;B&gt;a\0")

    def test_room_names_hold_no_html(self):
        ann = self.join("Ann")
        self.assertNotIn(b"<B>", b"".join(self.send(ann, chat.ENTER, "<B>Den&lt;")))
        self.assertEqual([name for name, _ in self.rooms.list()], ["Lobby", "B Den lt;"])

    def test_number_of_people(self):
        ann, seen = self.join("Ann", "Lobby"), []
        bob = self.join("Bob", "Lobby")
        for act in (lambda: None, lambda: self.rooms.leave(bob), lambda: self.rooms.say(ann, "hi")):
            act()
            seen.append([one[2:] for one in self.split(ann.flush(), counts=True)])
        self.assertEqual([len(one) for one in seen], [1, 1, 0])
        self.assertIn(b"People Here - 2", seen[0][0])
        self.assertIn(b"People Here - 1", seen[1][0])

    def test_somebody_who_is_just_entering_counts(self):
        ann, seen = self.join("Ann", "Lobby"), []
        real, asked = ann.tell, []

        def tell(payload):  # Ann's thread writes the number at once, while Bob is still entering
            real(payload)
            asked.append(threading.Thread(target=lambda: seen.append(b"".join(self.split(ann.flush(), counts=True)))))
            asked[-1].start()
            asked[-1].join(0.2)

        ann.tell = tell
        self.join("Bob", "Lobby")
        for one in asked:
            one.join(5)
        self.assertIn(b"People Here - 2", b"".join(seen))
        self.assertNotIn(b"People Here - 1", b"".join(seen))

    def test_window_follows_the_talk(self):
        for in_html in (True, False):
            shown = chat.room_window("Den", 1, in_html=in_html)
            self.assertIn(fdo.atom(chat.FOLLOW, b"\1") + fdo.atom(chat.MOST_TEXT, b"\x60\0"), shown)

    def test_dice(self):
        ann, bob = self.join("Ann", "Den"), self.join("Bob", "Den")
        self.heard(ann)
        for said, dice, sides in (("//roll", 2, 6), (" //ROLL ", 2, 6), ("//roll-dice1-sides20", 1, 20), ("//roll -dice15 -sides999", 15, 999),
                                  ("//roll -sides4", 2, 4), ("//roll-sides1-dice3", 3, 1)):
            [heard] = self.send(bob, chat.SAY, said)
            self.assertEqual(self.heard(ann), [heard])
            self.assertEqual(heard[:18], b"Ab\x0c\0\0OnlineHost" + bytes([len(heard) - 16]) + b"\0\0")
            words, _, numbers = heard[18:].decode().partition(": ")
            self.assertEqual(words, f"Bob rolled {dice} {sides}-sided {'die' if dice == 1 else 'dice'}")
            self.assertEqual(len(numbers.split()), dice)
            self.assertTrue(all(1 <= int(n) <= sides for n in numbers.split()), numbers)
        self.assertEqual({chat.roll("Ann", "//roll-dice1-sides2")[-1] for _ in range(200)}, {"1", "2"})
        for said in ("//rolls", "//roll 3", "//roll-dice0", "//roll-dice16", "//roll-sides0", "//roll-dice9999", "I //roll", "/roll"):
            self.assertEqual(self.send(bob, chat.SAY, said), [b"AA\2" + said.encode() + b"\0"])

    def test_long_line_in_pieces(self):
        ann, bob = self.join("Ann", "Den"), self.join("Bob", "Den")
        self.heard(ann)
        a, text = fdo.atom, "0123456789" * 15
        body = fdo.stream(a(fdo.LARGE, b"\3\1"), a(fdo.LARGE_PART, text[:90].encode()), a(fdo.LARGE_END, text[90:].encode()))
        for piece in (body[:101], body[101:]):  # as AOL sends it
            bob._token(chat.SAY, piece, b"\0\0" + piece)
        self.assertEqual(self.heard(ann), [b"AA\2" + text.encode() + b"\0"])

    def test_the_window_comes_before_the_people(self):
        out = self.send(self.join("Ann"), chat.ENTER, "Den")
        window = next(i for i, sent in enumerate(out) if fdo.atom(chat.USE_WINDOW) in sent)
        self.assertEqual(out[window + 1:], [b"CA\1Ann\0"])
        self.assertIn(fdo.atom(windows.TAG, b"\1\0"), b"".join(out[:window + 1]))
        self.assertIn(fdo.atom(windows.TAG, b"\1\1"), b"".join(out[:window + 1]))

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

    def test_full_lobby_has_copies(self):
        for n in range(chat.MOST):
            self.join(f"Member {n}", "Lobby")
        ann = self.join("Ann")
        got = self.send(ann, chat.ENTER, "lobby")
        self.assertEqual(got[-1], b"CA\1Ann\0")
        self.assertIn(b"Lobby 2", b"".join(got))
        self.assertEqual(self.send(self.join("Bob"), chat.ENTER, "LOBBY2")[-1], b"CA\2Bob\0")
        self.join("Cat", "Lobby 02")
        self.join("Dan", "lobby 10")
        self.join("Eve", "Attic")
        self.assertEqual(self.rooms.list(), [("Lobby", 23), ("Lobby 2", 3), ("Lobby 10", 1), ("Attic", 1)])
        self.assertEqual({self.rooms.somewhere(ann) for _ in range(200)}, {"Lobby 10", "Attic"})  # not full, not her own
        self.assertEqual(chat.proper("slingo 1"), "Slingo")
        self.assertEqual(chat.proper("Lobby 1999"), "Lobby 1999")

    def test_chat_now(self):
        ann, bob = self.join("Ann"), self.join("Bob", "Den")
        self.assertEqual(self.send(ann, chat.NOW)[-1], b"CA\2Ann\0")
        bob.end()
        ann.end()
        self.assertEqual(self.send(ann, chat.NOW)[-1], b"CA\1Ann\0")
        self.assertEqual(self.rooms.list(), [("Lobby", 1)])
        self.assertIn(b"Nobody is in another room", b"".join(self.send(ann, chat.NOW)))

    def test_ignore(self):
        ann, bob, cat = (self.join(name, "Den") for name in ("Ann", "Bob Bee", "Cat"))
        self.heard(ann)
        self.assertIn(b"no longer see what Bob Bee says", self.send(ann, chat.IGNORE, "bobbee")[0])
        self.heard(cat)
        self.heard(bob)
        for said in ("hi", "//roll"):
            self.assertEqual(len(self.send(bob, chat.SAY, said)), 1)
            self.assertEqual((len(self.heard(ann)), len(self.heard(cat))), (0, 1))
        self.send(bob, chat.ENTER, "Attic")
        self.send(ann, chat.ENTER, "Attic")
        self.send(bob, chat.SAY, "hi")
        self.assertNotIn(b"hi", b"".join(self.heard(ann)))  # in other rooms as well
        self.assertIn(b"Stop Ignoring", b"".join(self.send(ann, chat.PICKED, "Bob Bee")))
        got = self.send(ann, chat.IGNORE, chat.PICKED_ONE)
        self.assertIn(b"says again", b"".join(got))
        self.send(bob, chat.SAY, "hi")
        self.assertEqual(self.heard(ann), [b"AA\1hi\0"])
        self.assertIn(b"cannot ignore yourself", self.send(ann, chat.IGNORE, "Ann")[0])
        for name in ("", "Cat", "Nobody"):  # nobody chosen, or not here
            self.assertIn(b"Click a name", self.send(ann, chat.IGNORE, name)[0])
        self.assertEqual(ann.ignored, set())

    def test_full_room(self):
        for n in range(chat.MOST):
            self.join(f"Member {n}", "Den")
        late = self.join("Late")
        self.assertIn(b"Den is full", b"".join(self.send(late, chat.ENTER, "Den")))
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
            window = b"".join(self.split(ann._token(token, body, body)))
            self.assertIn(b"1\tDen", window)  # nobody is in the rooms of the server
            self.assertNotIn(b"\tLobby", window)
            self.assertIn(fdo.atom(windows.RESPONSE_ID, b"\0\0\0\6"), window)

    def test_tabs_and_buttons_of_the_list(self):
        ann, bob = self.join("Ann", "Den"), self.join("Bob", "Lobby")
        list_of = lambda link, what: b"".join(self.send(link, chat.SHOW, bytes([what])))
        got = list_of(ann, chat.SERVERS)
        self.assertIn(b"1\tLobby", got)
        self.assertNotIn(b"\tDen", got)
        self.assertEqual(b"".join(self.send(ann, chat.WHO, "1 Lobby")).count(b"Bob"), 1)
        self.assertIn(b"1\tDen", list_of(bob, chat.MEMBERS))
        self.assertIn(b"Ann", b"".join(self.send(bob, chat.WHO, "1\tDen")))
        for words in ("1 Lobby", "", "2 Den"):  # not listed
            self.assertEqual(len(self.send(bob, chat.GO, words)), 1)
        self.assertEqual(self.rooms.places[bob][0].name, "Lobby")
        self.assertEqual(self.send(bob, chat.GO, "1\tDen")[-1], b"CA\2Bob\0")
        self.assertIn(b"Start Your Own Chat", list_of(bob, chat.START))
        self.assertIn(b"Buddy Chat", list_of(bob, chat.PRIVATE))
        ann.end()
        self.send(bob, chat.ENTER, "Lobby")
        self.assertIn(b"no rooms open", list_of(bob, chat.MEMBERS))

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
        rolled = b"zT\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, b"//roll"))
        link.feed(b"\x2a\2\0\1" + len(rolled).to_bytes(2, "big") + rolled)
        self.assertNotIn(b"rolled".hex(), str(log))


class BuddyChatTests(ChatTests):
    """Invitations to private rooms, as AOL's own Buddy Chat window sends them."""

    def setUp(self):
        super().setUp()
        self.post, self.hub, self.limits = mail.Mail(), oscar.Hub(), {}
        self.names = {"ann": "Ann", "bobbee": "Bob Bee", "cat": "Cat"}

    def join(self, name, room=None):
        members = AnyMember()
        members.load = lambda: {k: {"name": n, "limit": self.limits.get(k)} for k, n in self.names.items()}
        link = Link(members=members, rooms=self.rooms, post=self.post, hub=self.hub)
        link.flap = True
        link._token(b"Dd", fdo.stream(*(fdo.atom(fdo.DE_DATA, v.encode()) for v in (name, "secret"))), b"")
        if room is not None:
            self.send(link, chat.ENTER, room)
        return link

    def invite(self, link, names, room, message="You are invited to:"):
        a = fdo.atom
        body = fdo.stream(a(windows.RESPONSE_ID, b"\0\0\0\x08"), a((3, 11), b"\0\0\0\x0e"), *(
            atom for tag, text in ((6, names), (2, message), (5, room), (7, ""), (11, "\1")) for atom in (
                a(windows.CONTEXT_TAG, tag.to_bytes(4, "big")), a(fdo.DE_DATA, text.encode("latin-1")), a(windows.END_CONTEXT))))
        out = b""
        for piece in (body[:-10], body[-10:]):  # AOL cuts long ones
            out += link._token(chat.INVITE, piece, b"\0\0" + piece)
        return self.split(out + link.flush())

    def number(self, link):
        """The number of the invitation this member just got."""
        got = b"".join(self.heard(link))
        self.assertIn(chat.JOIN, got)
        at = got.index(chat.JOIN) + 2
        return got[at:at + 3]

    def test_invited(self):
        ann, bob, cat = map(self.join, ("Ann", "Bob Bee", "Cat"))
        got = self.invite(ann, "bob BEE, Nobody", "Tree House")
        self.assertIn(fdo.atom(windows.CONTEXT_RESPONSE, b"\0\0\0\x08") + fdo.atom(windows.CLOSE), got[0])
        self.assertEqual(got[-1], b"CA\1Ann\0")
        self.assertIn(b"Nobody", b"".join(got))
        self.assertEqual(self.rooms.list(), [("Lobby", 0)])  # not shown to others
        self.assertEqual(self.heard(cat), [])
        number = self.number(bob)
        self.assertIn(b"left this room", b"".join(self.send(cat, chat.JOIN, number)))  # it is not Cat's invitation
        self.assertIn(b"or private", b"".join(self.send(cat, chat.ENTER, "treehouse")))
        self.assertEqual(self.send(bob, chat.JOIN, number)[-2:], [b"CA\1Ann\0", b"CA\2Bob Bee\0"])
        self.assertEqual(self.heard(ann), [b"CA\2Bob Bee\0"])
        self.assertEqual(self.send(bob, chat.SAY, "hi"), [b"AA\2hi\0"])
        self.assertEqual(self.heard(ann), [b"AA\2hi\0"])
        self.assertEqual(len(self.invite(bob, "Cat", "Tree House")), 1)  # he stays where he is
        self.assertEqual(self.send(cat, chat.JOIN, self.number(cat))[-1], b"CA\3Cat\0")

    def test_room_that_has_ended(self):
        ann, bob = map(self.join, ("Ann", "Bob Bee"))
        self.invite(ann, "Bob Bee", "Den")
        number = self.number(bob)
        ann.end()
        self.assertIn(b"left this room", b"".join(self.send(bob, chat.JOIN, number)))
        self.join("Cat", "Den")  # the name is free again, for a room open to all
        self.assertEqual(self.rooms.list(), [("Lobby", 0), ("Den", 1)])
        self.assertIn(b"left this room", b"".join(self.send(bob, chat.JOIN, number)))

    def test_refused(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee", "Den")
        for names, room in (("", "x"), ("Bob Bee", " "), ("Ann", "x"), ("Cat", "x"), ("Bob Bee", "Lobby"), ("Bob Bee", "lobby 3"), ("Bob Bee", "SLINGO"), ("Bob Bee", "den"), ("a," * 60, "x")):
            self.invite(ann, names, room)
            self.assertNotIn(ann, self.rooms.places, (names, room))
        self.assertEqual(self.heard(bob), [])
        self.limits["bobbee"] = "kids"
        self.invite(ann, "Bob Bee", "x")
        self.limits.clear()
        self.hub.items("Bob Bee")[(0, 1)] = ["Ann", oscar.DENY, b""]
        self.invite(ann, "Bob Bee", "x")
        self.assertEqual((self.heard(bob), self.rooms.guests), ([], {}))
        self.limits["ann"] = "kids"
        self.assertIn(b"turned off", b"".join(self.invite(self.join("Ann"), "Bob Bee", "x")))
        damaged = b"\1\1\x7f" + fdo.atom(fdo.END)
        self.assertIn(b"could not be read", ann._token(chat.INVITE, damaged, damaged))

    def test_eject(self):
        ann, bob, cat = map(self.join, ("Ann", "Bob Bee", "Cat"))
        got = b"".join(self.invite(ann, "Bob Bee, Cat", "Den"))
        self.assertIn(art.picture("chatroom_eject"), got)
        numbers = {who: self.number(who) for who in (bob, cat)}
        for who in (bob, cat):
            self.assertNotIn(art.picture("chatroom_eject"), b"".join(self.send(who, chat.JOIN, numbers[who])))
        self.assertIn(b"Only the person who opened", b"".join(self.send(bob, chat.EJECT, "Cat")))
        self.assertIn(b"cannot eject yourself", b"".join(self.send(ann, chat.EJECT, "Ann")))
        self.assertIn(b"Click a name", b"".join(self.send(ann, chat.EJECT)))
        self.assertIn(b" Eject ", b"".join(self.send(ann, chat.PICKED, "Bob Bee")))
        self.heard(bob)
        self.assertIn(b"CB\2", self.send(ann, chat.EJECT, chat.PICKED_ONE))
        got = self.heard(bob)
        self.assertIn(windows.close("chatroom"), got[0])
        self.assertIn(b"removed you from the room Den", got[1])
        self.assertNotIn(bob, self.rooms.places)
        self.assertIn(b"or private", b"".join(self.send(bob, chat.JOIN, numbers[bob])))
        self.assertIn(b"cannot be invited: Bob Bee", b"".join(self.invite(cat, "Bob Bee", "Den")))  # only Ann can
        self.invite(ann, "Bob Bee", "Den")
        self.assertEqual(self.send(bob, chat.JOIN, self.number(bob))[-1], b"CA\2Bob Bee\0")

    def test_notify_aol(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ann = self.join("Ann", "Den")
        ann.hub.folder = folder
        self.assertIn(b"aol://1722:notifyaol", chat.room_window("Den", 1))
        self.assertIn(b"<B>Den</B>", b"".join(self.send(ann, b"Kk", "notify aol")))
        self.send(ann, chat.NOTIFY, "  ")
        self.assertEqual(list(folder.iterdir()), [])
        self.assertIn(b"Thank you", b"".join(self.send(ann, chat.NOTIFY, "Bob is\r\nrude")))
        self.assertRegex((folder / oscar.REPORTS).read_text(), r"^\d{4}-\d\d-\d\d \d\d:\d\d Ann reports the chat room Den: Bob is rude\n$")
        for _ in range(9):
            self.send(ann, chat.NOTIFY, "again")
        self.assertIn(b"Not sent", b"".join(self.send(ann, chat.NOTIFY, "again")))

    def test_teen(self):
        self.limits["ann"] = "teen"
        ann, bob = self.join("Ann"), self.join("Bob Bee", "Den")
        self.assertIn(b"rooms of the server", b"".join(self.send(ann, chat.ENTER, "Den")))
        self.assertNotIn(ann, self.rooms.places)
        shown = b"".join(self.send(ann, b"Kk", "chat"))
        self.assertIn(b" \tLobby", shown)
        self.assertNotIn(b"Den", shown)
        self.assertNotIn(chat.SHOW + bytes([chat.START]), shown)
        self.assertIn(b"turned off", b"".join(self.send(ann, chat.SHOW, bytes([chat.MEMBERS]))))
        for what in (chat.START, chat.PRIVATE, chat.MEMBERS):
            self.assertNotIn(b"Den", b"".join(self.send(ann, chat.SHOW, bytes([what]))))
        self.assertIn(b"set to Teen", b"".join(self.send(ann, b"Kk", "set parental controls")))
        self.assertEqual(self.send(ann, chat.NOW)[-1], b"CA\1Ann\0")
        self.assertEqual(self.rooms.list(), [("Lobby", 1), ("Den", 1)])
        self.send(ann, chat.ENTER, "slingo2")
        self.assertEqual(self.rooms.places[ann][0].name, "Slingo 2")
        self.assertIn(b"turned off", b"".join(self.invite(ann, "Bob Bee", "x")))
        self.assertIn(b"Nobody was invited", b"".join(self.invite(bob, "Ann", "x")))

    def test_member_directory(self):
        self.names.update(dan="Dan", eve="Eve")
        self.limits.update(dan="teen", eve="kids")
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        for name, text in (("Ann", "I like tea"), ("Bob Bee", "Trains,\nTEA and caf\xe9s"), ("Dan", "tea"), ("Eve", "tea")):
            self.hub.write(name, text)
        search = lambda words, link=ann: b"".join(self.send(link, chat.SEARCH, words))
        got = search("tea")
        self.assertIn(b"2 members found", got)  # not those with a limit
        self.assertIn(b"\6Bob Bee: Trains, TEA and caf\xe9s", got)
        self.assertEqual(ann.found, ["Ann", "Bob Bee"])
        for words, count in (("bobbee", 1), ("BEE tea", 1), ("bee coffee", 0), ("ea", 0), ("trai", 1), ("CAF\xc9S", 1), ("cat", 0), (".*", 0), ("", 0)):
            search(words)
            self.assertEqual(len(ann.found) if words else 0, count, words)  # Cat wrote no profile
        self.assertIn(b"Type words to look for", search(""))
        self.assertIn(b'Nobody was found for "coffee"', search("coffee"))
        search("trains")
        got = b"".join(self.send(ann, chat.FOUND, b"\0\0"))
        self.assertIn(windows.text_bytes("Trains,\nTEA"), got)
        self.assertIn(b"Send Message", got)
        for number in (b"\0\1", b"\xff\xff", b""):
            self.send(ann, chat.FOUND, number)  # no such line, no error
        for name in ("Ann", "Bob Bee"):
            session = oscar.Session(self.hub, name, lambda data: None)
            session.start()
            session.ready = True
        self.assertIn(b"Bob Bee (online): Trains", search("trains"))
        self.hub.items("Bob Bee")[(0, 1)] = ["Ann", oscar.DENY, b""]
        self.assertIn(b"Nobody was found", search("trains"))
        self.assertNotIn(b"Bob Bee", b"".join(self.send(self.join("Eve"), chat.SEARCH, "trains")))
        self.assertIn(b"turned off", search("tea", self.join("Eve")))

    def test_member_directory_lists_only_so_many(self):
        self.names.update({f"m{n}": f"M {n}" for n in range(chat.MOST_LISTED + 5)})
        for name in list(self.names.values()):
            self.hub.write(name, "x" * 490 + " tea")
        ann = self.join("Ann")
        got = b"".join(self.send(ann, chat.SEARCH, "tea"))
        self.assertIn(b"58 members found", got)
        self.assertEqual(len(ann.found), chat.MOST_LISTED)

    def test_finding_a_room(self):
        self.limits["cat"] = "teen"
        ann, bob, cat = self.join("Ann", "Cat Lovers"), self.join("Bob Bee"), self.join("Cat")
        self.invite(self.join("Dan"), "Bob Bee", "Cat Secrets")
        self.heard(bob)  # his invitation
        find = lambda words, link=bob: b"".join(self.send(link, chat.FIND, words))
        got = find("cat")
        self.assertIn(b"1\tCat Lovers", got)
        self.assertNotIn(b"Secrets", got)
        self.assertEqual(bob.listed, ["Cat Lovers"])
        self.assertEqual(self.send(bob, chat.GO_IN, b"\0\0")[-1], b"CA\2Bob Bee\0")
        self.send(bob, chat.GO_IN, b"\0\x09")  # no such line
        self.assertIn(b'no room with "dogs"', find("dogs"))
        find("")
        self.assertEqual(bob.listed, ["Cat Lovers"])  # where the people are
        find("cat", cat)
        self.assertEqual(cat.listed, [])  # a teen does not see rooms of members
        self.limits["cat"] = "kids"
        self.assertIn(b"turned off", find("lobby", self.join("Cat")))

    def test_choosing_a_person(self):
        ann, bob = self.join("Ann", "Lobby"), self.join("Bob Bee", "Lobby")
        self.join("Cat", "Den")
        self.heard(ann)
        self.assertEqual(self.send(ann, chat.WRITE), [])  # nobody was chosen
        session = oscar.Session(self.hub, "Bob Bee", lambda data: None)
        session.start()
        session.profile = {1: b'text/aolrtf; charset="us-ascii"', 2: b"<HTML><BODY>I like<BR><B>cats</B> &amp; tea</BODY></HTML>"}
        got = b"".join(self.send(ann, chat.PICKED, "bobbee"))
        self.assertIn(windows.text_bytes("I like\ncats & tea"), got)
        self.assertIn(windows.text_bytes("Send Message"), got)
        self.assertIn(b"Bob Bee", b"".join(self.send(ann, chat.WRITE)))
        self.hub.items("Bob Bee")[(0, 1)] = ["Ann", oscar.DENY, b""]
        got = b"".join(self.send(ann, chat.PICKED, "Bob Bee"))
        self.assertNotIn(b"cats", got)
        self.assertIn(b"has not written", got)
        got = b"".join(self.send(ann, chat.PICKED, "Ann"))
        self.assertIn(b"You have not", got)
        self.assertNotIn(b"Send Message", got)
        for name in ("Cat", "Nobody", ""):  # not in this room
            self.assertIn(b"has left the room", b"".join(self.send(ann, chat.PICKED, name)))

    def test_not_recorded(self):
        self.assertNotIn("secret", Link._loggable(chat.INVITE + b"secret"))


for name in [n for n in vars(ChatTests) if n.startswith("test_") and n not in vars(BuddyChatTests)]:  # only its helpers are wanted
    setattr(BuddyChatTests, name, None)


if __name__ == "__main__":
    unittest.main()
