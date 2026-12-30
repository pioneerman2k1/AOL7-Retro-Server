import asyncio
import contextlib
import io
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

import accounts
import chat
import fdo
import names
import mail
import oscar
import p3
import pages
import relay
import tunnel
import web
import windows
from server import OWN_WINDOWS, Link, Server, tls_context
from test_tunnel import Caller
from tunnel import ACK, SYN, packet


def client(tx, kind, payload=b""):
    return p3.encode(p3.Frame(tx, 0x7F, kind | 0x80, payload))


def sign_on(name, password):
    fields = [fdo.atom(fdo.DE_DATA, v.encode()) for v in (name, password)]
    return client(16, p3.DATA, b"Dd\0\0" + fdo.stream(*fields))


def said(payloads) -> bytes:
    """The words of windows, which AOL gets in pieces."""
    long, out = {}, b""
    for payload in payloads:
        if payload[:2] == b"at":
            long[payload[2:6]] = long.get(payload[2:6], b"") + payload[6:]
        elif payload[:2] == b"aT":
            long[len(long)] = payload[2:]
    for atoms in long.values():
        out += b"".join(d if k == windows.APPEND else d[1:] if k in (windows.START_OBJECT, windows.START_SIBLING) else b"" for k, d in fdo.whole(fdo.decode(atoms)))
    return out


class OneMember:
    def check(self, name, password):
        return "Tester" if (name, password) == ("Tester", "right1") else None

    def load(self):
        return {}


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
        self.assertIn(b"Welcome, Tester", b"".join(replies(link.feed(request(windows.SIGN_ON + b"\0\1" + fields)))))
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
        ack, _, *window = frames(link.feed(client(17, p3.DATA, body)))
        self.assertIn(b"AOL 7.0 Is Here", said(f.payload for f in window))
        atoms = fdo.whole(fdo.decode(b"".join(f.payload[6 if f.payload[:2] == b"at" else 2:] for f in window)))
        self.assertIn((windows.START_OBJECT, b"\x01AOL News"), atoms)
        self.assertIn((windows.RESPONSE_ID, b"\0\0\0\5"), atoms)

    def test_unknown_keyword_still_gets_a_window(self):
        body = b"Kk\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, b"../server"))
        window = b"".join(f.payload for f in frames(signed_on().feed(client(17, p3.DATA, body))))
        self.assertIn(b"Keyword Not Found", window)

    def test_every_button_opens_the_page_it_names(self):
        titles = {pages.label(key): pages.load(key, "Tester") for key in pages.keywords()}
        for key in pages.keywords():
            atoms = fdo.decode(pages.open_page(key, "T")[1])
            labels = [d[1:].decode().strip() for k, d in atoms if d[:1] == bytes([windows.BUTTON]) and k in (windows.START_OBJECT, windows.START_SIBLING)]
            sent = [fdo.decode(d)[1][1][2:] for k, d in atoms if k == windows.SELECT_ACTION]
            self.assertEqual(len(labels), len(sent))
            for label, value in zip(labels, sent):
                body = b"zA\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, value.rjust(4, b"\0")))
                got = [f.payload for f in frames(signed_on().feed(client(17, p3.DATA, body)))]
                opened = b"".join(got) + said(got)
                found = titles.get(label)  # not for web sites, whose title is the label
                others = {"Mail": fdo.atom(mail.OPEN_MAILBOX, b"\x1d"), "Chat Now": b"Lobby", "Chat Rooms": b"AOL Chat Room Listings", "Parental Controls": b"AOL Parental Controls", **{title: web.open_browser(web.START + page) for title, page in (
                    ("Calendar", "calendar"), ("Mail Controls", "mailcontrols"), ("My Profile", "profile"), ("My AOL", "myaol"))}}
                if label in others:
                    self.assertIn(others[label], opened)
                    continue
                self.assertIn(windows.text_bytes(found[1] if found else label), opened)

    def test_closing_aol_and_unsupported_requests_are_answered(self):
        for payload, expected in ((b"Uz\0\0", b"XS\0"), (b"Tr\0\0", None), (b"mm\0\0", b"aT" + fdo.stream(fdo.atom(fdo.WAIT_OFF)))):
            replies = [f.payload for f in frames(signed_on().feed(client(17, p3.DATA, payload)))[1:]]
            self.assertEqual(replies, [expected] if expected else [])

    def offered(self, *entries):
        """Sign on, let AOL answer with these entries of its list, and return the list it is told to save."""
        link, asked = Link(members=OneMember()), []
        out = link.feed(sign_on("Tester", "right1"))
        for tx in range(17, 40):
            last = frames(out)[-1].payload[2:]
            atoms = dict(fdo.decode(last))
            if names.APPEND in atoms:
                parts = [data for kind, data in fdo.decode(last) if kind == names.APPEND]
                self.assertEqual(parts[0][0], len(parts) - 1)
                self.assertEqual({len(part) for part in parts[1:]}, {names.SIZE})
                return [part.split(b"\0")[0].decode().strip() for part in parts[1:]]
            if atoms.get(names.BUFFER_TOKEN) != names.ANSWER:
                return None
            place = divmod(int.from_bytes(atoms[names.OFFSET], "big") - 1, names.SIZE)
            self.assertEqual(place, (len(asked), 0))
            asked.append(place)
            text = fdo.stream(fdo.atom(fdo.DE_DATA, entries[place[0]].encode()))
            out = link.feed(client(tx, p3.DATA, names.ANSWER + b"\0\0" + text))

    def test_name_is_added_to_the_list_in_aol(self):
        always = ["New User", "Guest", "New Local#"]
        self.assertEqual(self.offered("New User  "), ["Tester", *always])
        self.assertEqual(self.offered("Someone", "SixteenLetters16", "New User  "),
                         ["Someone", "SixteenLetters16", "Tester", *always])
        self.assertIsNone(self.offered("Someone", "tes ter   ", "New User  "))  # already there
        self.assertIsNone(self.offered(*(f"Name{n}" for n in range(names.MOST))))  # full
        german = ["Neues Mitglied", "Bereits Mitglied", "Gast"]
        self.assertEqual(self.offered("Neues Mitglied"), ["Tester", *german])
        self.assertEqual(self.offered("Someone", "Neues Mitglied"), ["Someone", "Tester", *german])
        self.assertIsNone(self.offered("Tester", "Neues Mitglied"))
        self.assertIsNone(self.offered(""))  # not understood: leave the list alone

    def test_saved_list_matches_what_aol_writes_itself(self):
        parts = [data for kind, data in fdo.decode(names.save([])) if kind == names.APPEND]
        self.assertEqual(parts, [b"\3", b"New User  \x005555555555\0", b"Guest     \x007777777777\0",
                                 b"New Local#\x005555555550\0"])
        parts = [data for kind, data in fdo.decode(names.save([], "Neues Mitglied")) if kind == names.APPEND]
        self.assertEqual(b"".join(parts), b"\3Neues Mitglied\x00555555\0Bereits Mitglied\x007777\0Gast      \x005555555550\0")

    def test_name_answers_nobody_asked_for_change_nothing(self):
        answer = names.ANSWER + b"\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, b"New User"))
        link = signed_on()
        self.assertEqual(len(frames(link.feed(client(17, p3.DATA, answer)))), 2)
        self.assertEqual(len(frames(link.feed(client(18, p3.DATA, answer)))), 1)  # only the ACK

    def click(self, form, response_id=b"\0\0\0\6"):
        atoms = [fdo.atom(windows.RESPONSE_ID, response_id)] if response_id else []
        request = fdo.stream(*atoms, fdo.atom(fdo.DE_DATA, b"\0" + bytes.fromhex(form)))
        return [f.payload for f in frames(signed_on().feed(client(17, p3.DATA, b"f1\0\0" + request)))[1:]]

    def test_toolbar_buttons(self):
        help_page = pages.load("help", "Tester")[1].encode()
        self.assertIn(help_page, b"".join(self.click("2c9310")))
        other = b"".join(self.click("2c9340"))
        self.assertIn(b'"Quick Checkout" is not available yet on this server.', other)
        self.assertIn(fdo.atom(windows.RESPONSE_ID, b"\0\0\0\6"), other)
        for form, page in (("2c932a", "shopping"), ("28b8b7", "money"), ("2ce2b9", "myaol"), ("2da7ba", "money"), ("2da4dd", "anywhere")):
            self.assertIn(web.open_browser(web.START + page), self.click(form)[-1])
        self.assertIn(b"has no limits", b"".join(self.click("2da82e")))
        self.assertIn(b"Radio@AOL is off the air", b"".join(self.click("2da4da")))
        for form, center in (("2c9318", b"AOL Mail Center"), ("2cc25b", b"AOL Mail Centre")):  # US, Canada
            self.assertIn(b"\x01" + center, b"".join(self.click(form)))
        self.assertIn(b"This part of AOL is not available", self.click("123456")[-1])
        idle = [b"aT" + fdo.stream(fdo.atom(fdo.WAIT_OFF))]
        self.assertEqual(self.click("2cedb4"), idle)  # the German AOL has opened its mailbox already
        self.assertEqual(self.click("201f63", b""), idle)  # no click, no window

    def ask(self, token, atoms):
        return [f.payload for f in frames(signed_on().feed(client(17, p3.DATA, token + b"\0\0" + atoms)))[1:]]

    def test_every_menu_entry_leads_somewhere(self):
        link = signed_on()
        for title, keyword in (*pages.FORMS.values(), *pages.PLACES.values(), *(("", k) for k in pages.ALIASES.values())):
            if keyword:
                self.assertTrue(link._known(keyword), keyword)
            self.assertTrue(title or keyword)
        without = {title for title, keyword in (*pages.FORMS.values(), *pages.PLACES.values()) if not keyword}
        self.assertEqual(without, {"Insider Savings", "Quick Checkout", "Status", "Fax & Voice", "Member Perks", "Deleted Mail"})
        for name in pages.keywords():  # no button was left out because its page is missing
            line = pages.re.search(r"\{buttons:([^}]*)\}", (pages.FOLDER / f"{name}.txt").read_text(encoding="utf-8"))
            self.assertEqual(len(pages.chosen(line[0])) if line else 0, len(line[1].split(",")) if line else 0, name)

    def test_hot_keys_and_favorite_places(self):
        a, news = fdo.atom, b"AOL 7.0 Is Here"
        hot_key = fdo.stream(a(windows.RESPONSE_ID, b"\0\0\0\7"), a(fdo.ADDRESS, b"What's New"))
        self.assertIn(news, said(self.ask(b"Kk", hot_key)))
        self.assertIn(news, said(self.ask(b"ur", fdo.stream(a(fdo.ADDRESS, b"aol://1722:new")))))
        for address, title in ((b"aol://1722:lottery", b"National Lottery"), (b"aol://1391:44-53349", b"Visa"), (b"aol://1391:45-51525", b"Royal Bank"), (b"aol://1391:44-53350", b"Insider Savings"), (b"aol://1722:member rewards", b"start.test/rewards"), (b"aol://1722:perks", b"Member Perks"), (b"aol://1722:reminder", b"start.test/calendar"), (b"aol://1391:44-53354", fdo.atom(fdo.INVOKE_LOCAL, b"\x29\x17\xfb")), (b"aol://1722:preferences", fdo.atom(fdo.INVOKE_LOCAL, b"\x2c\x84\x0e")), (b"aol://9:1", b"This part of AOL"), (b"", b"This part")):
            self.assertIn(title, self.ask(b"ur", fdo.stream(a(fdo.ADDRESS, address)))[-1])

    def test_menu_entries_of_the_canadian_build(self):
        clock = fdo.stream(fdo.atom(windows.RESPONSE_ID, b"\0\0\0\7"), fdo.atom(fdo.ADDRESS, b"-Mn"))
        self.assertIn(b"You have been online for 0 minutes", self.ask(b"f1", clock)[-1])
        self.assertIn(fdo.atom((73, 0), b"\7"), self.click("2cfa2b")[-1])
        self.assertIn(b"does not send you a bill", self.click("2cfa2a")[-1])

    def test_menu_entries_of_the_german_build(self):
        for form, text in (("2d098f", b"You have been online for 0 minutes"), ("2d0990", b'"Status" is not available yet'), ("2ccad7", b"Parental Controls"), ("2da853", b"Message Boards"), ("2ccb12", b"Type words to look for")):
            self.assertIn(text, b"".join(self.click(form)))
        for form, page in (("2ccadd", "calendar"), ("2d1b58", "money"), ("2dabb4", "shopping"), ("2ccae8", "money")):
            self.assertIn(web.open_browser(web.START + page), self.click(form)[-1])
        for form, window in (("2d13f1", "buddylist"), ("2dc193", "im"), ("2d12c1", "oldmail"), ("2d12c2", "sentmail")):
            self.assertIn(OWN_WINDOWS[window], self.click(form)[-1])
        for address, text in ((b"Wetter", b"start.test/weather"), (b"boerse", b"start.test/money"), ("Börse".encode("cp1252"), b"start.test/money"), (b"Foren", b"Message Boards"), (b"skat", b'"Skat" is not available yet')):
            self.assertIn(text, b"".join(self.ask(b"ur", fdo.stream(fdo.atom(fdo.ADDRESS, b"aol://1722:" + address)))))

    def test_menu_entries_that_send_only_a_number(self):
        link = signed_on()
        self.assertIn(web.open_browser(web.START + "calendar"), link._token(b"f2", b"", b"\0\x2c\xf5\xbe"))
        self.assertIn(fdo.atom((73, 0), b"\7"), link._token(b"f2", b"", b"\0\x2c\xf1\xd8"))

    def test_looking_up_a_profile(self):
        self.assertIn(b"Type a screen name", self.click("29cb31")[-1])
        for form in ("2c9326", "2cbec2", "2c9c6b"):  # US, UK, Canada
            self.assertIn(b"Type words to look for", self.click(form)[-1])
        link = signed_on()
        link._members = lambda: {"tester": "Tester"}
        link.hub.write("Tester", "I like modems")
        self.assertIn(b"I like modems", link._look_up("tes ter"))
        self.assertIn(b"no member called Nobody", link._look_up("Nobody"))

    def test_locating_a_member(self):
        link, hub, other = signed_on(), oscar.Hub(), signed_on()
        link.hub = hub
        self.assertIn(b"Ann is not signed on", link._locate("Ann"))
        for name in ("Tester", "Ann"):
            session = oscar.Session(hub, name, lambda data: None)
            session.start()
            session.ready = True
        self.assertIn(b"Ann is online.", link._locate("Ann"))
        other.name, other.rooms = "Ann", link.rooms
        link.rooms.enter(other, "Lobby")
        self.assertIn(b"in the chat room Lobby", link._locate("ann"))
        with unittest.mock.patch.object(hub, "blocks", lambda owner, who: owner == "Ann"):
            self.assertIn(b"not signed on", link._locate("Ann"))

    def test_us_buddy_buttons_use_what_aol_has(self):
        # writing a message must not depend on the Buddy List being open, as its own action (73,0) 16 does
        for form, atom in (("2c9322", fdo.atom((73, 0), b"\7")), ("2ceeae", fdo.atom(fdo.INVOKE_LOCAL, chat.NEW_MESSAGE))):
            self.assertEqual(self.click(form), [b"aT" + fdo.stream(atom, fdo.atom(fdo.WAIT_OFF))])

    def test_form_signs_on_only_with_the_right_password(self):
        link = Link(members=OneMember())
        link.feed(sign_on("New User", ""))
        self.assertIn(b"do not match", frames(link.feed(form(17, "Tester", "wrong1")))[-1].payload)
        self.assertIsNone(link.name)
        self.assertIn(b"Welcome, Tester", b"".join(f.payload for f in frames(link.feed(form(18, "Tester", "right1")))))

    def test_new_member_creates_a_name(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        members = accounts.Accounts(folder / "accounts.json")
        tx = iter(range(17, 100))
        fill = lambda link, *fields: b"".join(f.payload for f in frames(link.feed(client(
            next(tx), p3.DATA, windows.SIGN_ON + b"\0\0" + fdo.stream(*(fdo.atom(fdo.DE_DATA, x.encode()) for x in fields))))))
        link = Link(members=members)  # not turned on
        self.assertNotIn(b"Create a Screen", b"".join(f.payload for f in frames(link.feed(sign_on("New User", "")))))
        self.assertNotIn(b"again:", fill(link, "\1"))
        tx = iter(range(17, 100))
        link = Link(members=members, sign_up=accounts.SignUp("Modem"), address="1")
        self.assertIn(b"Create a Screen", b"".join(f.payload for f in frames(link.feed(sign_on("New User", "")))))
        self.assertIn(b"Invitation code:", fill(link, "\1"))
        self.assertIn(b"  Sign On  ", fill(link, "\2"))
        fill(link, "\1")
        self.assertIn(b"every field", fill(link, "Ann", "secret1", "secret1"))
        self.assertIn(b"do not match", fill(link, "Ann", "secret1", "secret2", "modem"))
        self.assertIsNone(link.name)
        self.assertIn(b"Welcome, Ann", fill(link, "Ann", "secret1", "secret1", "modem"))
        self.assertEqual((link.name, link.post.unread("Ann")), ("Ann", True))

    def test_no_pages_without_an_account(self):
        link = Link(members=OneMember())
        link.feed(sign_on("New User", ""))
        for tx, token in ((17, b"Kk"), (18, b"zA"), (19, b"mm")):
            body = token + b"\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, b"news"))
            self.assertEqual(frames(link.feed(client(tx, p3.DATA, body)))[-1].payload,
                             b"aT" + fdo.stream(fdo.atom(fdo.WAIT_OFF)))

    def test_a_window_is_told_that_there_are_no_pictures(self):
        asked = b"".join(fdo.atom((0, 60), bytes([0, 0, 0, n])) + fdo.atom((27, 2), b"\1\6\x1e" + bytes([n])) for n in (1, 2))
        reply = frames(signed_on().feed(client(17, p3.DATA, b"fh\0\0" + fdo.atom((27, 0)) + asked + fdo.atom((27, 4)))))
        self.assertEqual([f.payload for f in reply if f.payload[:2] == b"aT"][:4],
                         [b"aT" + fdo.stream(fdo.atom((0, 60), bytes([0, 0, 0, n])), fdo.atom((27, what))) for n in (1, 2) for what in (11, 8)])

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
        self.assertEqual({f.payload[:6] for f in sent}, {b"at" + link.stream_id.to_bytes(4, "big")})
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
def token(name, body=b""):
    data = name + body
    return b"\x2a\x02\0\0" + len(data).to_bytes(2, "big") + data


def wrapped(packet):
    return token(b"yc", tunnel.field(0, packet))


class AnyMember:
    def check(self, name, password):
        return name

    def load(self):
        return {}


class Phone:
    """A signed-on US client with its messaging connection, over a real socket."""

    def __init__(self, address, name):
        self.sock = socket.create_connection(address, 5)
        self.sock.settimeout(5)
        self.stream = self.sock.makefile("rb")
        self.caller = Caller(self)
        fields = [fdo.atom(fdo.DE_DATA, v.encode()) for v in (name, "secret")]
        self.sock.sendall(token(b"Dd", b"\0\0" + fdo.stream(*fields)))
        self.sock.sendall(token(names.ANSWER, b"\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, b"New User"))))  # AOL's list is empty
        self.caller.send(SYN)
        self.wait(10)  # the server speaks first
        self.caller.send(ACK, b"\x2a\x01\0\0\0\x05\0\0\0\x01x")
        self.wait(20)
        self.request(b"\0\1\0\2" + bytes(6))
        self.request(b"\0\1\0\x0e" + bytes(6))
        self.wait(60)

    def receive(self, packet):  # what Caller sends
        self.sock.sendall(wrapped(packet))

    def take(self):
        found, self.packets = self.packets, []
        return found

    def wait(self, size):
        while len(self.caller.got) < size:
            head = self.stream.read(6)
            data = self.stream.read(int.from_bytes(head[4:6], "big"))
            self.packets = [packet for _, packet in tunnel.fields(data[2:])] if data[:2] == b"yc" else []
            self.caller.hear()

    def request(self, snac):
        self.caller.send(ACK, b"\x2a\x02\0\0" + len(snac).to_bytes(2, "big") + snac)

    def close(self):
        self.stream.close()
        self.sock.close()


class MessagingTests(unittest.TestCase):
    def ask(self, text):
        link = Link(members=OneMember())
        link.feed(sign_on("Tester", "right1"))
        return [f.payload for f in frames(link.feed(client(17, p3.DATA, bytes.fromhex(text)))) if f.kind == p3.DATA]

    def test_network_over_udp_is_refused_and_inside_the_connection_accepted(self):
        self.assertEqual(self.ask("7965070100120101 0f04c000020a 10021446 05020578"), [bytes.fromhex("79650800")])
        self.assertEqual(self.ask("79610701000c01010d0101170101180101050205dc"), [bytes.fromhex("79610304c0000202")])
        self.assertEqual(self.ask("7965080101"), [])
        self.assertEqual(self.ask("7961080101"), [])

    def test_client_learns_its_name_and_the_messaging_server(self):
        self.assertIn(fdo.atom(fdo.SCREEN_NAME, b"Tester"), Link(members=OneMember()).feed(sign_on("Tester", "right1")))
        self.assertIn((fdo.BUDDY_CONNECT, b"1:192.0.2.1:5190:0"), fdo.decode(self.ask("42520003")[0][2:]))

    def test_damaged_frames_are_not_saved_once_signed_on(self):
        log = []
        link = Link(log.append, OneMember())
        link.feed(sign_on("Tester", "right1"))
        link.feed(b"junk a secret\r" * 3)
        self.assertIn("rx-junk", [entry["dir"] for entry in log])
        self.assertNotIn(b"a secret".hex(), str(log))

    def test_no_messaging_before_sign_on(self):
        link = Link(members=OneMember())
        caller = Caller(link.tunnel)
        link.feed(wrapped(packet(caller.me, (tunnel.SERVER, tunnel.PORT), 1, 0, SYN)))
        self.assertIsNone(link.tunnel.messaging.peer)

    def talk(self, address, hub, folder):
        ann, bob = Phone(address, "Ann Example"), Phone(address, "Bob Example")
        self.addCleanup(ann.close)
        self.addCleanup(bob.close)
        before = len(bob.caller.got)
        ann.request(b"\0\4\0\6" + bytes(6) + b"COOKIE00\0\1" + oscar.text("Bob Example") + oscar.tlv(2, b"a secret"))
        bob.wait(before + 60)
        self.assertTrue(bob.caller.got.endswith(oscar.tlv(2, b"a secret")))
        logs = b"".join(f.read_bytes() for f in folder.glob("*.jsonl"))
        self.assertIn(b"SNAC 04/07", logs)
        self.assertNotIn(b"a secret".hex().encode(), logs)
        self.assertEqual(set(hub.sessions), {"annexample", "bobexample"})
        bob.close()
        for _ in range(100):
            if "bobexample" not in hub.sessions:
                return
            time.sleep(0.05)
        self.fail("still online after the connection ended")

    def serve(self, folder, tls=None):
        hub = oscar.Hub()
        server = Server(("127.0.0.1", 0), folder / "captures", tls, AnyMember(), hub)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address, hub

    def test_two_members_talk(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:  # logs may still be open
            address, hub = self.serve(Path(name))
            self.talk(address, hub, Path(name) / "captures")

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl to make a certificate")
    def test_two_members_talk_through_the_encrypting_relay(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
            folder = Path(name)
            cert, key = folder / "a.crt", folder / "a.key"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-nodes", "-days", "2", "-subj", "/CN=aol7", "-keyout", key, "-out", cert],
                           check=True, capture_output=True)
            (host, port), hub = self.serve(folder, tls_context(cert, key))
            loop = asyncio.new_event_loop()
            threading.Thread(target=loop.run_forever, daemon=True).start()
            front = asyncio.run_coroutine_threadsafe(
                relay.start([(host, port, relay.tls_context(cert))], "127.0.0.1", 0), loop).result(5)
            self.talk(front.sockets[0].getsockname(), hub, folder / "captures")
            loop.call_soon_threadsafe(front.close)


class CrowdTests(unittest.TestCase):
    def test_no_more_connections_than_places(self):
        with Server(("127.0.0.1", 0), members=AnyMember()) as server:
            server.places = threading.Semaphore(2)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            first, second = Phone(server.server_address, "Ann Example"), Phone(server.server_address, "Bob Example")
            with socket.create_connection(server.server_address, 5) as third:
                self.assertEqual(third.recv(1), b"")
            first.close()
            for _ in range(100):
                if server.places._value:
                    break
                time.sleep(0.05)
            Phone(server.server_address, "Cy Example").close()
            second.close()
            server.shutdown()

    def test_a_page_reads_the_folder_a_few_times_only(self):
        with unittest.mock.patch.object(pages, "keywords", side_effect=pages.keywords) as read:
            pages.open_page("news", "Tester")
        self.assertLess(read.call_count, 100)


class StopTests(unittest.TestCase):
    def test_relay_signs_off_after_the_last_frame(self):
        for flap in (False, True):
            link, watch = signed_on(), relay.Watch()
            link.flap = flap
            said = link._data(b"aT1") + link._data(b"aT2")
            watch.feed(said[:7])
            self.assertEqual(watch.goodbye(), b"" if not flap else watch.goodbye())
            watch.feed(said[7:])
            self.assertEqual(watch.goodbye(), link._data(b"XS\0"))
            watch.feed(link._data(b"XS\0"))
            self.assertEqual(watch.goodbye(), b"")

    def test_server_signs_everyone_off_when_it_stops(self):
        with Server(("127.0.0.1", 0), members=AnyMember()) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            phone = Phone(server.server_address, "Ann Example")
            server.sign_everyone_off()
            rest = phone.stream.read()
            self.assertIn(b"being stopped", rest)
            self.assertTrue(rest.endswith(b"XS\0"))
            phone.close()
            server.shutdown()


class LogTests(unittest.TestCase):
    def visit(self, folder, log):
        """What the server prints and writes while a member signs on, sends a broken frame and an error happens."""
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            with Server(("127.0.0.1", 0), log, members=AnyMember()) as server:
                threading.Thread(target=server.serve_forever, daemon=True).start()
                phone = Phone(server.server_address, "Ann Example")
                phone.close()
                with unittest.mock.patch.object(Link, "feed", side_effect=KeyError("Bob Example")):
                    with socket.create_connection(server.server_address, 5) as s:
                        s.sendall(b"x")
                        s.settimeout(5)
                        self.assertEqual(s.recv(1), b"")
                time.sleep(0.2)
                server.shutdown()
        return printed.getvalue(), [f for f in folder.rglob("*") if f.is_file()]

    def test_nothing_is_written_down_unless_asked(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
            printed, files = self.visit(Path(name), None)
            self.assertRegex(printed, r"^(KeyError at \S+:\d+\. Details: run with --log\n)+$")
            self.assertEqual(files, [])
            printed, files = self.visit(Path(name), Path(name) / "log")
            self.assertIn("Ann Example", printed)
            self.assertEqual(len(files), 2)
            if os.name != "nt":
                self.assertEqual({f.stat().st_mode & 0o777 for f in files} | {files[0].parent.stat().st_mode & 0o777}, {0o600, 0o700})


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
                with socket.socket() as unused:
                    unused.bind(("127.0.0.1", 0))
                    closed = unused.getsockname()[1]

                async def through_relay(*certs):
                    servers = [("127.0.0.1", port, relay.tls_context(folder / cert)) for cert in certs]
                    if len(servers) > 1:  # the first one is down
                        servers.insert(0, ("127.0.0.1", closed, servers[0][2]))
                    proxy = await relay.start(servers, "127.0.0.1", 0)
                    async with proxy:
                        reader, writer = await asyncio.open_connection(*proxy.sockets[0].getsockname())
                        writer.write(hello)
                        reply = await asyncio.wait_for(reader.read(64), 10)
                        writer.close()
                        return reply

                self.assertEqual(frames(asyncio.run(through_relay("real.crt")))[0].type, p3.ACK)
                self.assertEqual(asyncio.run(through_relay("fake.crt")), b"")
                # down, then a wrong certificate, then a good one
                self.assertEqual(frames(asyncio.run(through_relay("fake.crt", "real.crt")))[0].type, p3.ACK)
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
