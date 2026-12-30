"""AOL 7.0 server: brings the P3 link up, answers sign-on and what follows.

Screen names and passwords are managed with accounts.py. The client must first have its security handshake turned off (patch_client.py).

AOL itself sends everything unencrypted. For use beyond one trusted network, give
--cert and --key: the port then speaks TLS only, and each client connects through
relay.py.

Nothing about members' activity is written down unless --log is given, for finding problems.
Passwords and messages are left out of that log too.
"""
import argparse
import datetime
import functools
import json
import os
import select
import signal
import socket
import socketserver
import ssl
import sys
import threading
import time
import traceback
from collections import deque
from pathlib import Path
from urllib.parse import urlsplit

import accounts
import art
import boards
import bot
import chat
import fdo
import files
import internet
import landing
import language
import mail
import myaol
import names
import oscar
import p3
import pages
import services
import sealed
import styled
import sites
import tunnel
import web
import welcome
import windows
from language import several, told, tr

FLAP = 0x2A  # AOL 7.0 opens with an OSCAR-style FLAP frame: 2A, channel, seq, length
HELLO, FLAP_DATA = 1, 2  # channels. After the hello, UK builds switch to P3 and US builds stay with FLAP
LIST_DELAY = 5  # seconds to wait for the names AOL has in its list
MAIL_DELAY = 4  # seconds; AOL says "Welcome" first, and drops a sound that comes during another
MAX_CONNECTIONS = 300  # each needs three open files, and Linux allows a program 1024
MAX_TRIES = 3  # wrong passwords per connection
MAX_FORMS = 10  # tries to create a screen name per connection
MAX_CODE = 30  # characters in an invitation code
MAX_STREAM = 900  # longer atom streams are sent in numbered pieces
FLAP_VERSION = bytes.fromhex("00000001")
PACKET = b"yc"  # token around the packets of tunnel.py
WHOLE_PACKET, GIVEN_ADDRESS, PROBLEM = 0, 3, 8  # fields of the y requests
IN_PIECES = (boards.POST, chat.INVITE, chat.SAY, chat.NOTIFY)  # requests with fields so long that AOL sends them in several
MAX_REQUEST = 8000  # bytes of one of those
SEND_WAIT = 10  # seconds before giving up on a client that stopped reading


GET_PROFILE, LOCATE = b"ji", b"Ln"  # AOL's own windows for a screen name, Ctrl+G and Ctrl+L
OWN_PAGES = {"internet": "", "web": "", "keywords": "keywords", "keyword": "keywords", "myaol": "myaol",
             "profile": "profile", "myprofile": "profile", "calendar": "calendar", "mailcontrols": "mailcontrols", "radiosites": "radio", **landing.KEYWORDS}  # keyword -> its page in web.py
CHAT_LIST = ("chat", "chatrooms", "chatroomlistings", "peopleconnection")  # keywords for the list of rooms
NOT_FOR_KIDS = (*CHAT_LIST, "chatnow", "boards", "memberdirectory", "slingo", "chatoptions", "internet", "web", *landing.KEYWORDS)  # not offered to them
OWN_WINDOWS = {  # keyword -> the atom that opens a window of AOL's own, the same in both builds
    **dict.fromkeys(("mail", "email", "readmail", "mailbox"), fdo.atom(mail.OPEN_MAILBOX, b"\x1d")),
    "oldmail": fdo.atom(mail.OPEN_MAILBOX, b"\x1e"), "sentmail": fdo.atom(mail.OPEN_MAILBOX, b"\x1f"),
    **dict.fromkeys(("buddy", "buddylist", "buddyview"), fdo.atom(fdo.BUDDY_ACTION, b"\7")),
    **dict.fromkeys(("im", "instantmessage"), fdo.atom(fdo.INVOKE_LOCAL, chat.NEW_MESSAGE)),
    **dict.fromkeys(("writemail", "write"), fdo.atom(mail.WRITE_MAIL, b"\0")),
    "preferences": fdo.atom(fdo.INVOKE_LOCAL, bytes.fromhex("2c840e")),
    "addressbook": fdo.atom(fdo.INVOKE_LOCAL, bytes.fromhex("2917fb")),
}


def _in_its_language(answer):
    """What a Link sends is in the language of its AOL."""
    @functools.wraps(answer)
    def made(self, *given):
        with language.speaking(self.speaks or language.ENGLISH):
            return answer(self, *given)
    return made


class Link:
    """Protocol state for one connection. No I/O, so it can be tested directly."""

    def __init__(self, record=lambda entry: None, members: accounts.Accounts = None, hub: oscar.Hub = None,
                 wake=lambda: None, rooms: chat.Rooms = None, post: mail.Mail = None, pages_from: web.Web = None,
                 favorites: myaol.Favorites = None, forum: boards.Boards = None, sign_up: accounts.SignUp = None, address: str = ""):
        self.sign_up, self.address = sign_up, address  # None if members cannot create accounts; where the connection comes from
        self.members = members or accounts.Accounts()
        self.hub = hub or oscar.Hub()
        self.rooms = rooms or chat.Rooms()
        self.post = post or mail.Mail()
        self.web = pages_from or web.Web()
        self.favorites = favorites or myaol.Favorites()
        self.forum = forum or boards.Boards()
        self.lines = {}          # the lines of the boards window opened last, and what they ask for
        self.writing = None      # (board, topic or 0) of the message being written for the boards, and whether it is a poll
        self.listed_as = []      # (name, people) of the chat rooms listed last
        self.me = None           # what web pages know about this member
        self.draft = None        # the message being sent
        self.relay = False       # True if a relay on the member's PC locks and opens messages: sealed.py
        self.records = bytearray()
        self.instant = sealed.Instant(self._to_relay, self._not_sent, lambda: self.post.get_key(self.name))
        self.locked = None       # what the relay gave for the message being sent: Sealed, or why it cannot be sent
        self.line = None         # the same for what was typed in a private room: (number of the room, Sealed), or the reason
        self.locked_name = b""   # the same for the name of its file
        self.sending = None      # (message, lock) that waits for its file
        self.upload = self.download = None
        self.known = set()       # locked messages the relay can already open
        self.styles = False      # whether the relay knows chat lines with fonts and colors
        self.visits = 0          # rooms entered so far
        self.limit = ""          # the limit of this account, see accounts.py
        self.started = time.monotonic()  # for the Online Clock
        self.reports = 0         # sent with Notify AOL
        self.ignored = set()     # keys of the people whose lines this member does not want to see in chat rooms
        self.listed = []         # the rooms in the list of rooms, as this member sees it
        self.found = []          # the members found in the Member Directory
        self.picked = ""         # the person last chosen in the list of a chat room
        self.pieces = {}         # token -> what came so far of a request in several pieces
        self.heard = deque()     # requests from the chat room and mailbox, from any thread
        self.wake = wake  # called from any thread when flush() has something to send
        self.tunnel = tunnel.Network(self._messaging, self._browser)
        self.messages = deque()  # (connection, session, bytes for its client, or None to close), from any thread;
        # without a connection, a record for the relay
        self.speaks = language.ENGLISH  # the language of this AOL; None until it is known, see _which_language
        self.held = None         # the first sign-on, while asking for that
        self.late = False        # whether AOL took too long to answer
        self.tries = 0
        self.joining, self.joined = False, 0  # whether the form for a new member is open, and how often it was sent
        self.online = False  # what the client shows; members have a name as well
        self.buf = bytearray()
        self.tx = self.rx = p3.SEQ_MAX  # last DATA seq we sent / accepted
        self.record = record
        self.flap_seq = 0
        self.flap = False  # True once the client sends its requests in FLAP frames
        self.no_crc = False
        self.stream_id = 0
        self.name = None  # screen name, once signed on
        self.saved = None  # names read so far from AOL's own list, while asking for them

    @_in_its_language
    def feed_relay(self, data: bytes) -> bytes:
        """For a relay that locks mail, in place of feed()."""
        self.records += data
        out = b""
        for kind, body in sealed.records(self.records):
            if kind == sealed.AOL:
                out += self.feed(body)
            elif self.name is None:
                raise ValueError("not signed on")
            elif kind == sealed.KEY and len(body) == sealed.PUBLIC_SIZE:
                self.post.set_key(self.name, body)
            elif kind == sealed.ASK:
                out += sealed.record(sealed.KEYS, self._keys(body))
            elif kind == sealed.MESSAGE:
                self.locked = sealed.Sealed(body)
            elif kind == sealed.OUTSIDE:
                self.locked = sealed.Outside(body)
            elif kind == sealed.REFUSE:
                self.locked = body.decode("latin-1")[:300]
            elif kind == sealed.FILE_NAME and len(body) == sealed.FILE_NAME_SIZE:
                self.locked_name = body
            elif kind == sealed.FILE and self.upload:
                try:
                    self.upload.add(body)
                except files.Unreadable:
                    out += self._no_file("The attached file could not be read.")
            elif kind == sealed.FILE_TAG and self.upload:
                self.upload.tag, self.upload.tags = sealed.file_tags(body)
            elif kind == sealed.INSTANT:
                self.instant.locked(body, accounts.key(self.name), self.post.get_key(self.name))
            elif kind == sealed.NOT_INSTANT:
                self.instant.add(body[:8], body[8:].decode("latin-1")[:300])
            elif kind == sealed.ROOMS:
                self.rooms.able(self, True)
                self.styles, self.instant.aways = body[:1] == b"\1", body[1:2] == b"\1"
            elif kind == sealed.AWAY:
                with self.hub.lock:
                    self.instant.away(body, accounts.key(self.name), self.post.get_key(self.name))
            elif kind == sealed.LINE:
                self.line = body[:sealed.ROOM_SIZE], sealed.Sealed(body[sealed.ROOM_SIZE:])
                if len(self.line[1].text) != sealed.LINE_SIZE:
                    raise ValueError("incomplete line")
            elif kind == sealed.NO_LINE:
                self.line = body.decode("latin-1")[:200]
        return out + self.flush()

    def _keys(self, names: bytes) -> bytes:
        members, out, helper = self._members(), b"", self.hub.bot
        for name in names.decode("latin-1").split("\0")[:sealed.MAX_PEOPLE]:
            if name:
                public = self.post.get_key(name) if name in members else helper.key.public if helper and helper.is_called(name) else None
                out += b"\2" + public if public else b"\1" if name in members else b"\0"
        return out

    def _locks(self, numbers: list) -> tuple:
        """What the relay needs for these messages, and which of them are locked for it to open."""
        locks = self.post.locks(self.name) if self.relay else {}
        new = [n for n in numbers if n in locks and n not in self.known]
        self.known.update(new)
        out = b""
        for number in new:
            out += sealed.record(sealed.HEAD, number.to_bytes(4, "big") + locks[number])
            file = self.post.file(self.name, number)
            if file and file.tag:
                out += sealed.record(sealed.FILE_NAME, number.to_bytes(4, "big") + file.name)
        return out, locks

    @_in_its_language
    def feed(self, data: bytes) -> bytes:
        self.buf += data
        out = b""
        while len(self.buf) >= 6 and self.buf[0] == FLAP:
            end = 6 + int.from_bytes(self.buf[4:6], "big")
            if len(self.buf) < end:
                return out + self.flush()
            out += self._flap(self.buf[1], bytes(self.buf[6:end]))
            del self.buf[:end]
        if self.buf[:1] == bytes([FLAP]):
            return out + self.flush()  # wait for the rest of the header
        while (item := p3.decode(self.buf)) is not None:
            if isinstance(item, bytes):
                self.record({"dir": "rx-junk", "payload": f"{len(item)} bytes, not saved"} if self.name  # may be a message
                            else {"dir": "rx-junk", "hex": item.hex()})
                continue
            self.record({"dir": "rx", "type": item.name, "tx": item.tx, "rx": item.rx, "crc_ok": item.crc_ok,
                         "payload": self._loggable(item.payload)})
            out += self._reply(item)
        return out + self.flush()

    @_in_its_language
    def flush(self) -> bytes:
        """What other members caused to be sent by now. Call only from the thread that calls feed()."""
        out = b""
        if self.late and self.held is not None:
            out += self._speak(language.ENGLISH)
        while self.messages:
            connection, session, data = self.messages.popleft()
            if connection is None:
                out += data  # goes ahead of the packets that the relay needs it for
                continue
            if connection.session is not session:
                continue  # left over from an earlier connection
            if data is None:
                connection.close()
            else:
                connection.write(data)
        self.tunnel.tick()
        return out + self._chat() + b"".join(self._data(PACKET + tunnel.field(WHOLE_PACKET, p)) for p in self.tunnel.take())

    @_in_its_language
    def stop(self) -> bytes:
        """The server is about to stop. AOL does not notice that by itself, so sign it off."""
        out = self.flush()
        if self.name:
            out += self._stream(windows.page("stopped", tr("Signed Off"), tr("This server is being stopped or restarted. Please try again in a few minutes.")))
        return out + self._sign_off() if self.online else out

    def end(self):
        if self.name:
            self.post.leave(self.name, self.tell)
        self.tunnel.drop()
        self.rooms.leave(self)
        if self.name:
            self.rooms.able(self, False)

    def tell(self, payload: bytes):
        """Something happened in this member's chat room or mailbox. Called from any thread."""
        self.heard.append(payload)
        self.wake()

    def _to_relay(self, record: bytes):
        """Called from any thread."""
        self.messages.append((None, None, record))
        self.wake()

    def _not_sent(self, reason: str):
        with language.speaking(self.speaks or language.ENGLISH):
            self.tell(b"aT" + windows.page("instant", tr("Instant Message"), f"{tr('Your message was not sent.')} {told(reason)}"))

    def _chat(self) -> bytes:
        out, moved = b"", False
        while self.heard:
            payload = self.heard.popleft()
            moved = moved or payload[:2] in (chat.ARRIVED, chat.LEFT)
            if payload[:2] == chat.RELAY:
                out += payload[2:]
            else:
                out += self._stream(payload[2:], secret=True) if payload[:2] == b"aT" else self._data(payload)
        people = self.rooms.count(self) if moved else 0
        return out + (self._stream(chat.count(people)) if people else b"")

    def _messaging(self) -> oscar.Session:
        """AOL has opened its messaging connection."""
        queue = self._queue(self.tunnel.messaging)
        self.record({"dir": "note", "type": "messaging", "payload": self.name})
        return oscar.Session(self.hub, self.name, queue, lambda: queue(None), self.record,
                             self.instant if self.relay else None)

    def _browser(self, connection: tunnel.Tunnel) -> web.Visit:
        """AOL's browser asks for a page."""
        return web.Visit(self.web, self._queue(connection), self.me)

    def _queue(self, connection: tunnel.Tunnel):
        """What sends data over a connection that has just opened, from any thread."""
        connection.session = session = object()

        def queue(data):
            self.messages.append((connection, session, data))
            self.wake()

        return queue

    @staticmethod
    def _loggable(payload: bytes) -> str:
        if payload[:2] in (b"Dd", windows.SIGN_ON):  # these hold a password
            return payload[:2].decode() + " (not saved)"
        if payload[:2] == PACKET:  # these hold messages
            return f"yc ({len(payload)} bytes, not saved)"
        if payload[:2] in (boards.POST, chat.INVITE, chat.SAY, chat.LINE, chat.ANNOUNCED, mail.SEND, files.BLOCKS, files.INFO, files.START, files.BLOCK, files.GROUP_END, files.LAST):
            return f"{payload[:2].decode()} ({len(payload)} bytes, not saved)"
        return payload.hex()

    def _record_sent(self, kind: str, payload: bytes, raw: bytes):
        self.record({"dir": "tx", "type": kind, "payload": self._loggable(payload)} if payload[:2] in (PACKET, chat.LINE, chat.ANNOUNCED, files.START, files.BLOCK, files.GROUP_END, files.LAST)
                    else {"dir": "tx", "type": kind, "hex": raw.hex()})

    def _flap(self, channel: int, data: bytes) -> bytes:
        self.record({"dir": "rx", "type": f"FLAP{channel}", "payload": self._loggable(data)})
        if channel == HELLO and data == FLAP_VERSION:
            return self._send_flap(HELLO, data)
        if channel == FLAP_DATA:  # holds the same request a P3 DATA frame would
            self.flap = True
            return self._token(data[:2], data[4:], data[2:])
        return b""

    def _send_flap(self, channel: int, data: bytes) -> bytes:
        raw = bytes([FLAP, channel]) + self.flap_seq.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data
        self.flap_seq = (self.flap_seq + 1) & 0xFFFF
        self._record_sent(f"FLAP{channel}", data, raw)
        return sealed.record(sealed.AOL, raw) if self.relay else raw

    def _reply(self, frame: p3.Frame) -> bytes:
        self.no_crc = self.no_crc or frame.no_crc
        if not frame.crc_ok:
            return self._send(p3.NAK, b"\x01")
        if frame.kind in (p3.INIT, p3.HBEAT):
            return self._send(p3.ACK)
        if frame.kind == p3.DATA:
            if frame.tx != p3.next_seq(self.rx):
                return self._send(p3.NAK, b"\x02")
            self.rx = frame.tx
            return self._send(p3.ACK) + self._token(frame.payload[:2], frame.payload[4:], frame.payload[2:])
        return b""  # ACK, NAK and unknown types need no answer

    def _token(self, token: bytes, body: bytes, raw: bytes) -> bytes:
        """Answer one request. ``raw`` includes the stream id, which the y requests do not have."""
        if token == b"Uz":  # closing AOL: it waits for the server to sign it off
            return self._sign_off()
        if self.name is None:
            if self.speaks is None and token in (b"Dd", names.ANSWER):
                return self._which_language(token, body, raw)
            if token in (b"Dd", windows.SIGN_ON):
                return self._sign_on(body)
            if not self.online or token == b"Tr":
                return b""
            return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))  # nothing works before sign-on
        if token in IN_PIECES:
            body = self.pieces.pop(token, b"") + body
            if not body.endswith(fdo.atom(fdo.END)) and len(body) <= MAX_REQUEST:
                self.pieces[token] = body
                return b""  # more will come
        if token == b"Kk":
            return self._keyword(body)
        if token == windows.OPEN_PAGE:
            return self._button(body)
        if token == b"f1":
            return self._form(body)
        if token == b"f2" and (form := raw[-3:].hex()) in (*pages.FORMS, *pages.OWN_FORMS):
            return self._show_form(form, b"", clicked=True)  # a menu entry without a window to wait for
        if token == b"ur":
            return self._favorite(body)
        if token == LOCATE:
            return self._locate((self._fields(body)["text"] or [""])[0])
        if token in (chat.LOOK_UP, GET_PROFILE):
            return self._look_up((self._fields(body)["text"] or [""])[0])
        if token == boards.BOARD:
            return self._board(*boards.read_ask(self._fields(body).get(fdo.DE_DATA, b"")))
        if token == boards.OPEN:
            chosen = " ".join((self._fields(body)["text"] or [""])[0].split())
            return self._board(*boards.read_ask(self.lines[chosen][2:])) if chosen in self.lines else self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
        if token == boards.POST:
            return self._post(body)
        if token == chat.SEARCH:
            return self._search((self._fields(body)["text"] or [""])[0])
        if token == chat.FIND:
            return self._open("chat") if self.me.kids else self._room_list(words=chat.clean((self._fields(body)["text"] or [""])[0], chat.MAX_NAME))
        if token in (chat.GO, chat.WHO):
            chosen = " ".join((self._fields(body)["text"] or [""])[0].split())
            name = next((name for name, people in self.listed_as if " ".join(chat.room_line(name, people).split()) == chosen), "")
            if not name or self.me.kids:
                return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
            return self._enter(name) if token == chat.GO else self._who(name)
        if token == chat.SHOW:
            return self._show(int.from_bytes(self._fields(body).get(fdo.DE_DATA, b""), "big"))
        if token in (chat.FOUND, chat.GO_IN):
            number = int.from_bytes(self._fields(body).get(fdo.DE_DATA, b""), "big")
            shown = self.found if token == chat.FOUND else self.listed
            if number >= len(shown):
                return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
            return self._look_up(shown[number]) if token == chat.FOUND else self._enter(shown[number])
        if token == chat.ENTER:
            return self._enter((self._fields(body)["text"] or [""])[0])
        if token == chat.INVITE:
            return self._invite(body)
        if token == chat.JOIN:
            return self._join(int.from_bytes(self._fields(body).get(fdo.DE_DATA, b""), "big"))
        if token == chat.SAY:
            return self._say((self._fields(body)["text"] or [""])[0])
        if token == chat.PICKED:
            return self._person((self._fields(body)["text"] or [""])[0])
        if token == chat.WRITE:
            return (self._stream(windows.close("person")) + self._stream(chat.message_window(self.picked), secret=True)
                    if self.picked else b"")
        if token == chat.NOW:
            return self._chat_now()
        if token == chat.IGNORE:
            return self._ignore((self._fields(body)["text"] or [""])[0])
        if token == chat.EJECT:
            return self._eject((self._fields(body)["text"] or [""])[0])
        if token == chat.NOTIFY:
            return self._notify((self._fields(body)["text"] or [""])[0])
        if token == chat.LEAVE:
            if int.from_bytes(self._fields(body).get(fdo.DE_DATA, b""), "big") == self.visits:
                self.rooms.leave(self)  # otherwise it is an earlier room's window that closed
            return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
        if token in mail.LISTS:
            rows = self.post.rows(self.name, mail.LISTS[token])
            heads, locks = self._locks([row[0] for row in rows])
            return heads + self._stream(mail.mailbox(rows, locks), secret=True)
        if token == mail.SEND:
            return self._send_mail(body)
        if token == mail.CHANGE:
            fields = self._fields(body)
            number, what = (int.from_bytes(fields.get(k, b""), "big") for k in (mail.WHICH, mail.WHAT))
            if not self.post.change(self.name, number, what):
                self.record({"dir": "note", "type": "not supported", "payload": f"mail change {what}"})
            self.post.lower_flag(self.name)
            return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
        if token == mail.OPEN:
            return self._open_mail(body)
        if token == files.INFO:
            return self._file_announced(raw)
        if token == files.BLOCKS:
            return self._file_arrives(raw)
        if token == files.TAKE:
            return self._file_wanted(int.from_bytes(self._fields(body).get(mail.ABOUT, b""), "big"))
        if token == files.GO:
            return b"".join(self._data(block) for block in self.download.next()) if self.download else b""
        if token in (files.STOPPED, files.FAILED):
            if self.upload:
                self.sending = self.upload = None
                return self._data(files.over(tr("The mail was not sent."))) + self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
            self.download = None
            return b""
        if token in (mail.STATUS, mail.UNSEND):
            number = int.from_bytes(self._fields(body).get(mail.ABOUT, b""), "big")
            if token == mail.STATUS:
                title, text = tr("Status of Mail"), self.post.status(self.name, number, self._members())
            else:
                title, text = tr("Unsend"), self.post.unsend(self.name, number)
            return self._stream(windows.close("mail")) + self._stream(windows.page("mail", title, text))
        if token == names.ANSWER:
            return self._saved_name(raw)
        if token == b"Tr":  # sent every minute or so; expects nothing
            return b""
        if token == PACKET:
            for kind, data in tunnel.fields(raw):
                if kind == WHOLE_PACKET:
                    self.tunnel.receive(data)
            return b""
        if token == windows.MISSING_ART:
            return self._missing_art(body)
        if token in (b"ye", b"ya"):
            return self._adapter(token, raw)
        if token == b"BR":  # asks for the messaging server; 0 is a ticket, not needed here
            where = "1:%s:%d:0" % (".".join(map(str, tunnel.SERVER)), tunnel.PORT)
            return self._stream(fdo.stream(fdo.atom(fdo.BUDDY_CONNECT, where.encode())))
        self.record({"dir": "note", "type": "not supported", "payload": token.decode("latin-1")})
        return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))

    def _missing_art(self, body: bytes) -> bytes:
        try:
            answers = windows.art_answers(fdo.decode(body), art.answer)
        except ValueError as error:
            self.record({"dir": "note", "type": "unreadable", "payload": str(error)})
            return b""
        return b"".join(self._stream(answer) for answer in [*answers, fdo.stream(fdo.atom(fdo.WAIT_OFF))])

    def _adapter(self, token: bytes, raw: bytes) -> bytes:
        """AOL wants an address for its own network adapter, first for packets over UDP (ye).
        Refused, it asks again for packets inside this connection (ya), encrypted along with it."""
        if raw[:1] == bytes([PROBLEM]):
            if token == b"ya":
                self.record({"dir": "note", "type": "no messaging", "payload": "AOL's network adapter did not start"})
            return b""
        if token == b"ye":
            return self._data(token + tunnel.field(PROBLEM, b""))
        return self._data(token + tunnel.field(GIVEN_ADDRESS, tunnel.AOL))

    def _fields(self, body: bytes) -> dict:
        """The last value of each atom kind, plus every form field under "text"."""
        try:
            atoms = fdo.whole(fdo.decode(body))
        except ValueError as error:
            self.record({"dir": "note", "type": "unreadable", "payload": str(error)})
            return {"text": []}
        return {**dict(atoms), "text": [d.decode("latin-1").strip(" \0") for k, d in atoms if k == fdo.DE_DATA]}

    def _which_language(self, token: bytes, body: bytes, raw: bytes) -> bytes:
        """The first sign-on waits here while AOL sends its list of screen names, because only the entries it ends with tell a
        German AOL from the others. Without an answer, it is taken for an English one."""
        if token == b"Dd":
            if self.held is not None:
                return b""
            self.held, self.saved, self.online = body, [], True
            timer = threading.Timer(LIST_DELAY, self._too_late)
            timer.daemon = True
            timer.start()
            return self._stream(fdo.stream(fdo.atom(fdo.ASYNC_ONLINE), fdo.atom(fdo.WAIT_OFF))) + self._stream(names.ask(0))
        if self.held is None:
            return b""
        name = (self._fields(raw[2:])["text"] or [""])[0]
        if name and name not in names.AFTER and len(self.saved) < names.MOST:
            self.saved.append(name)
            return self._stream(names.ask(len(self.saved)))
        return self._speak(language.GERMAN if name in names.GERMAN else language.ENGLISH)

    def _too_late(self):
        self.late = True
        self.wake()

    def _speak(self, speaks: str) -> bytes:
        """The language is known: go on with the sign-on that waited."""
        self.speaks, self.saved = speaks, None
        self.record({"dir": "note", "type": "language", "payload": speaks or "en"})
        language.use(speaks)
        body, self.held = self.held, None
        return self._sign_on(body)

    def _sign_on(self, body: bytes) -> bytes:
        """AOL sends a name and password, or "New User" and a blank one for "Existing
        Member". Without a correct pair the client gets a form to fill in."""
        if self.tries >= MAX_TRIES:
            return self._sign_off()
        fields = self._fields(body)["text"]
        if self.sign_up and not self.name and (self.joining or fields == [windows.SIGN_UP.decode()]):
            if fields != [windows.BACK.decode()]:
                return self._create(fields)
            self.joining, fields = False, []
        name, password = (fields + ["", ""])[:2]
        out = b"" if self.online else self._stream(fdo.stream(fdo.atom(fdo.ASYNC_ONLINE), fdo.atom(fdo.WAIT_OFF)))
        self.online = True
        message = tr("Enter your screen name and password.") + f"\n{tr('New here? Click Create a Screen Name.')}" * bool(self.sign_up)
        if name and password:
            self.name = self.members.check(name, password)
            self.record({"dir": "note", "type": "sign-on" if self.name else "refused", "payload": name[:16]})
            if self.name:
                self.joining = False
                out += self._stream(web.settings())
                out += self._stream(fdo.stream(fdo.atom(fdo.SCREEN_NAME, self.name.encode("latin-1", "replace")),
                                               fdo.atom(fdo.ASYNC_ONLINE, b"\1")))  # 1: with internet, for messaging
                self.saved = []
                self.limit = self.members.load().get(accounts.key(self.name), {}).get("limit") or ""
                self.me = myaol.Me(self.name, self.limit == "kids", self.post, self.hub, self.favorites, self.forum)
                self.me.language = self.speaks
                self.post.join(self.name, self.tell, self.speaks)
                if self.relay:
                    self.known.clear()
                    out += sealed.record(sealed.NAME, self.name.encode("latin-1", "replace"))
                timer = threading.Timer(MAIL_DELAY, self._waiting_mail, [self.name])
                timer.daemon = True
                timer.start()
                return out + self._stream(windows.close("signon")) + self._stream(windows.close("signup")) + self._open("welcome") + self._reminder() + self._stream(names.ask(0))
            self.tries += 1
            if self.tries >= MAX_TRIES:
                return out + self._sign_off()
            message = tr("That screen name and password do not match an account. Please try again.")
        form = windows.sign_on_form(message, 16, accounts.MAX_PASSWORD, bool(self.sign_up))
        return out + self._stream(windows.close("signon")) + self._stream(windows.close("signup")) + self._stream(form)

    def _create(self, fields: list) -> bytes:
        """The form for a new member was asked for, or filled in."""
        needed, message, typed = 4 if self.sign_up.code else 3, "", ""
        if self.joining:
            self.joined += 1
            typed = chat.clean(fields[0] if fields else "", 16)
            if self.joined > MAX_FORMS:
                return self._sign_off()
            try:
                if len(fields) < needed or not all(fields[:needed]):
                    raise ValueError("please fill in every field")
                if self.hub.bot and accounts.key(fields[0]) == accounts.key(self.hub.bot.name):
                    raise ValueError(f"{fields[0]} already exists")
                name = self.sign_up.create(self.members, [self.post, self.hub, self.favorites, self.forum], self.address, *fields[:needed])
            except ValueError as error:
                message = told(str(error)[:1].upper() + str(error)[1:] + ".")
            else:
                self.record({"dir": "note", "type": "new member", "payload": name})
                accounts.welcome(name, self.post)
                self.joining = False
                return self._sign_on(fdo.stream(*(fdo.atom(fdo.DE_DATA, text.encode("latin-1")) for text in (name, fields[1]))))
        self.joining = True
        text = (f"{message}\n\n" if message else "") + (
            tr("Choose a screen name of 3 to 16 letters, numbers or spaces, starting with a letter. Everybody here can see it.") + "\n\n"
            + tr("The password has {least} to {most} characters. Use one that you use nowhere else.", least=accounts.MIN_PASSWORD, most=accounts.MAX_PASSWORD))
        return (self._stream(windows.close("signon")) + self._stream(windows.close("signup"))
                + self._stream(windows.sign_up_form(text, 16, accounts.MAX_PASSWORD, MAX_CODE if self.sign_up.code else 0, typed)))

    def _reminder(self) -> bytes:
        """What the member's calendar has for today and tomorrow."""
        soon = self.me.soon(1)
        if not soon:
            return b""
        text = "\n".join(f"{when}: {what}" for when, what in soon)
        return self._stream(windows.page("reminder", tr("Reminder"), text, [(tr("Calendar"), "calendar")], height=6), secret=True)

    def _waiting_mail(self, name: str):
        if self.name == name and self.post.unread(name):
            self.tell(b"aT" + mail.notice(True))

    def _sign_off(self) -> bytes:
        if self.name:
            self.post.leave(self.name, self.tell)
        self.tunnel.drop()
        self.rooms.leave(self)
        self.heard.clear()
        self.draft = self.sending = self.upload = self.download = None
        self.listed, self.found, self.writing, self.pieces = [], [], None, {}
        self.name = None
        return self._data(b"XS\0")

    def _keyword(self, body: bytes) -> bytes:
        fields = self._fields(body)
        keyword = (fields["text"] or [""])[0] or self._typed(fields)
        if url := web.address(keyword):
            return self._stream(web.open_browser(url), secret=True)
        return self._open(keyword, fields.get(windows.RESPONSE_ID, b""))

    @staticmethod
    def _typed(fields: dict) -> str:
        """What a hot key or a favorite place holds."""
        return fields.get(fdo.ADDRESS, b"").decode("latin-1").strip(" \0")

    def _favorite(self, body: bytes) -> bytes:
        """A favorite place that is not a web page: aol://1722:KEYWORD, or a number that only AOL's servers knew."""
        address = self._typed(self._fields(body))
        self.record({"dir": "note", "type": "favorite", "payload": address})
        kind, _, rest = address.partition(":")[2].partition(":")
        if kind == "//1722":
            return self._open(rest)
        title, keyword = pages.PLACES.get(rest, ("", ""))
        return self._open(keyword) if keyword else b"".join(map(self._stream, pages.not_available(title)))

    def _form(self, body: bytes) -> bytes:
        """AOL asks for a window it does not have itself, by number. Only requests from a
        click carry a response id; the others are made in the background."""
        fields = self._fields(body)
        return self._show_form((fields.get(fdo.DE_DATA) or fields.get(fdo.ADDRESS, b""))[-3:].hex(), fields.get(windows.RESPONSE_ID, b""))

    def _show_form(self, form: str, response_id: bytes, clicked: bool = False) -> bytes:
        self.record({"dir": "note", "type": "form", "payload": form})
        if form in pages.OWN_FORMS:
            return self._stream(fdo.stream(OWN_WINDOWS.get(pages.OWN_FORMS[form], b""), fdo.atom(fdo.WAIT_OFF)))
        if not response_id and not clicked:
            return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
        if self._known(keyword := pages.FORMS.get(form, ("", ""))[1]):
            return self._open(keyword, response_id)
        return b"".join(self._stream(s) for s in pages.open_form(form, self.name, response_id))

    def _room_list(self, response_id: bytes = b"", message: str = "", words: str = "", kind: int = None) -> bytes:
        """The rooms anyone can see: those of the server or those of members, or all with these words in their names."""
        rooms = [room for room in self.rooms.list(self.limit == "teen") if chat.matches(words, room[0])]
        if words:
            kind = chat.SERVERS
            message = tr('Rooms with "{words}" in the name:', words=words) if rooms else tr('There is no room with "{words}" in the name right now.', words=words)
        else:
            servers, members = [room for room in rooms if chat.public(room[0])], [room for room in rooms if not chat.public(room[0])]
            if kind is None:  # where the people are
                kind = chat.MEMBERS if members and not any(people for _, people in servers) else chat.SERVERS
            rooms = members if kind == chat.MEMBERS else servers
            if kind == chat.MEMBERS and not rooms:
                message = message or (tr("Members' rooms are turned off for this screen name.") if self.limit == "teen" else tr("Members have no rooms open right now."))
        if len(rooms) > chat.MOST_LISTED:
            message = f"{message}\n{tr('Only the first {n} of {all} rooms are listed. Use Search for the others.', n=chat.MOST_LISTED, all=len(rooms))}".strip()
        self.listed_as = rooms[:chat.MOST_LISTED]
        self.listed = [name for name, _ in self.listed_as]
        return (self._stream(windows.close("chatlist"))
                + self._stream(chat.list_window(self.listed_as, message, response_id, self.limit == "teen", kind, bool(words), self._works)))

    def _show(self, what: int) -> bytes:
        """A tab or button of the list of rooms."""
        if self.me.kids:
            return self._open("chat")
        if what == chat.START and self.limit != "teen":
            return self._stream(windows.close("startchat")) + self._stream(chat.start_window())
        if what == chat.PRIVATE and self.limit != "teen":
            text = (tr("Click Buddy Chat in your Buddy List, type the screen names of the people to invite and choose a name for the room.") + "\n\n"
                    + tr("Only those who are invited can enter, and the room is not listed."))
            return self._stream(windows.page("privatechat", tr("Private Chat"), text, [(tr("Buddy List"), "buddylist")], height=6))
        return self._room_list(kind=chat.MEMBERS if what == chat.MEMBERS else chat.SERVERS)

    def _who(self, name: str) -> bytes:
        names = self.rooms.who(name)
        text = "\n".join(names) or tr("Nobody is in this room right now.")
        return self._stream(windows.close("whochats")) + self._stream(windows.page("whochats", tr("Who's Chatting: {room}", room=name), text, height=8))

    def _enter(self, name: str) -> bytes:
        if self.me.kids:
            return self._open("chat")
        name = self.rooms.find(chat.room_name(name) or chat.LOBBY)
        if self.limit == "teen" and not chat.public(name):
            return self._room_list(message=tr("This screen name can only enter the rooms of the server, such as the Lobby."))
        self.rooms.leave(self)
        out = self._chat() + self._stream(windows.close("chatroom"))  # what was said there belongs to the old window
        entered = self.rooms.enter(self, name)
        if not entered:
            return out + self._room_list(message=tr("{room} is full, or private.", room=name))
        name = entered
        self.visits = (self.visits + 1) & 0xFFFF
        self.record({"dir": "note", "type": "chat room", "payload": name})
        return out + self._stream(windows.close("chatlist")) + self._stream(chat.room_window(name, self.visits, self.rooms.owns(self), self.styled))

    @property
    def styled(self) -> bool:
        """Whether chat windows have fonts and colors: AOL knows them, but older relays would mix them up in locked rooms."""
        return self.styles or not self.relay

    def _say(self, text: str) -> bytes:
        """Something was typed in a chat room. If the room is locked, the relay sent the words before this, and there are none here."""
        line, self.line = self.line, None
        if not self.rooms.locked(self) or chat.roll(self.name, styled.parse(text)[0]):
            self.rooms.say(self, text)
            return b""
        if isinstance(line, tuple):
            line = "" if self.rooms.say_locked(self, line[0], self.post.get_key(self.name), line[1]) else "Not sent. You left the room."
        elif text and not line:
            line = "Not sent. Your AOL did not lock this."
        return self._data(chat.announced(told(line), self.styled)) if line else b""

    def _chat_now(self) -> bytes:
        name, now = self.rooms.somewhere(self, self.limit == "teen"), self.rooms.places.get(self)
        if now and now[0].name == name:
            return self._stream(windows.page("chatnow", tr("Chat Now"), tr("Nobody is in another room right now.")))
        return self._enter(name)

    def _chosen(self, name: str) -> tuple:
        """(member of this room or None, what to send first) for a button. The one under the list sends the
        name chosen there; the one in a person's window does not know it."""
        out = b""
        if name == chat.PICKED_ONE.decode():
            name, out = self.picked, self._stream(windows.close("person"))
        return self.rooms.neighbor(self, name), out

    def _eject(self, name: str) -> bytes:
        other, out = self._chosen(name)
        if not self.rooms.owns(self):
            text = tr("Only the person who opened a private room can eject people from it.")
        elif not other or other is self:
            text = tr("You cannot eject yourself.") if other else tr("Click a name in the list first, then Eject.")
        else:
            room = self.rooms.places[self][0].name
            self.rooms.eject(self, other)
            other.tell(b"aT" + windows.close("chatroom"))
            with language.speaking(self.post.languages.get(accounts.key(other.name), language.ENGLISH)):
                other.tell(b"aT" + windows.page("buddychat", tr("Buddy Chat"), tr("{name} has removed you from the room {room}.", name=self.name, room=room)))
            text = tr("{name} was removed. Only you can invite them again.", name=other.name)
        return out + self._chat() + self._data(chat.announced(text, self.styled)) + self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))

    def _ignore(self, name: str) -> bytes:
        other, out = self._chosen(name)
        if not other or other is self:
            text = tr("You cannot ignore yourself.") if other else tr("Click a name in the list first, then Ignore.")
        else:
            self.ignored ^= {chat.key(other.name)}
            text = (tr("You no longer see what {name} says. Click Ignore again to undo this.", name=other.name)
                    if chat.key(other.name) in self.ignored else tr("You see what {name} says again.", name=other.name))
        return out + self._data(chat.announced(text, self.styled)) + self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))

    def _room(self) -> str:
        place = self.rooms.places.get(self)
        return place[0].name if place else ""

    def _notify(self, text: str) -> bytes:
        text = chat.clean(text, chat.MAX_REPORT)
        if not text:
            return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
        room = self._room()
        sent = self.reports < 10 and self.hub.report(self.name, f"the chat room {room}" if room else "a problem", text)
        self.reports += sent
        return self._stream(windows.close("notifyaol")) + self._stream(windows.page(
            "notified", tr("Notify AOL"), tr("Thank you. The person who runs this server can read your report now.") if sent else tr("Not sent. Please try again later."), height=4))

    def _locate(self, name: str) -> bytes:
        """Where a member is: only what the Buddy List or the list of rooms would show as well."""
        shown = self._members().get(accounts.key(name)) or chat.clean(name, 16)
        with self.hub.lock:
            mine = self.hub.sessions.get(accounts.key(self.name))
            online = bool(mine and mine.reach(name))
        text = tr("{name} is not signed on right now.", name=shown)
        if online:
            room = next((place[0].name for link, place in list(self.rooms.places.items()) if accounts.key(link.name) == accounts.key(name)), "")
            text = tr("{name} is online, in the chat room {room}.", name=shown, room=room) if room and chat.public(room) else tr("{name} is online.", name=shown)
        return self._stream(windows.close("locate")) + self._stream(windows.page("locate", tr("Locate Member Online"), text))

    def _directory(self, message: str = "", response_id: bytes = b"", entries=()) -> bytes:
        if self.me.kids:
            return self._stream(windows.page("site", tr("Member Directory"), tr("The Member Directory is turned off for this screen name."), (), response_id, height=4))
        return self._stream(windows.close("memberdirectory")) + self._stream(chat.directory_window(message, response_id, entries), secret=True)

    def _search(self, words: str) -> bytes:
        """Members with these words in their name or profile. Only those who wrote a profile are listed, nobody whose
        account has a limit, and nobody who blocks this member or is blocked."""
        words, found = chat.clean(words, chat.MAX_WORDS), []
        if self.me.kids or not words:
            return self._directory()
        people = [account["name"] for account in self.members.load().values() if not account.get("limit")]
        for name in people + ([self.hub.bot.name] if self.hub.bot else []):
            profile = self.hub.profile(name, self.name)
            if profile and chat.matches(words, name, profile):
                with self.hub.lock:
                    mine = self.hub.sessions.get(accounts.key(self.name))
                    online = bool(mine and mine.reach(name))
                found.append((not online, name.lower(), name, f"{name}{tr(' (online)') * online}: {chat.clean(profile, chat.MAX_WORDS)}"))
        found.sort()
        more = " " + tr("The first {n} are listed.", n=chat.MOST_LISTED) if len(found) > chat.MOST_LISTED else ""
        self.found = [name for _, _, name, _ in found[:chat.MOST_LISTED]]
        message = (several(len(found), '{n} member found for "{words}".', '{n} members found for "{words}".', words=words) + f"{more} {tr('Double-click a line to see the profile.')}"
                   if found else tr('Nobody was found for "{words}".', words=words))
        return self._directory(message, entries=[entry for *_, entry in found[:chat.MOST_LISTED]])

    def _board(self, what: int, number: int = 0, page: int = 0, response_id: bytes = b"") -> bytes:
        """One step in the message boards. ``number`` is that of a board, topic or message."""
        def show(window: str, atoms: bytes) -> bytes:
            if window in ("board", "boards"):
                self.lines = boards.lines_of(atoms)
            return self._stream(windows.close(window)) + self._stream(atoms, secret=True)

        if self.me.kids:
            return self._stream(windows.page("site", tr("Message Boards"), tr("The message boards are turned off for this screen name."), (), response_id, height=4))
        forum, hidden = self.forum, sorted(self.hub.denied(self.name))
        board = forum.find(number) if what in (boards.TOPICS, boards.WRITE, boards.POLL, boards.MARK_READ) and number else None
        if what == boards.MARK_READ:
            forum.mark_all(self.name, board.key if board else "")
        if board and what in (boards.TOPICS, boards.MARK_READ):
            return show("board", boards.topics_window(board, forum.topics(self.name, hidden, board.key, page), page, {}, response_id))
        if what in (boards.FIND_NEW, boards.MARK_READ):
            return show("board", boards.topics_window(None, forum.topics(self.name, hidden, page=page, new=True), page, {b.key: b.title for b in forum.all()}))
        if what in (boards.WRITE, boards.POLL, boards.REPLY):
            first = forum.message(next(iter(forum.numbers(number)), 0)) if what == boards.REPLY else None
            if not board and not first:
                return self._board_note(tr("This topic has been deleted."))
            self.writing = (first.board, number, False) if first else (board.key, 0, what == boards.POLL)
            titles = {b.key: b.title for b in forum.all()}
            return show("write", boards.write_window(titles.get(self.writing[0], ""), first.title if first else "", self.writing[2]))
        if what >= boards.VOTE:
            if forum.message(number, hidden):
                forum.vote(self.name, number, what - boards.VOTE)
            what = boards.MESSAGE
        if what == boards.PICTURE:
            return self._stream(web.open_browser(f"{web.START}boardpicture?message={number}"))
        if what in (boards.READ, boards.MESSAGE):
            message = forum.message(forum.start(self.name, number, hidden) if what == boards.READ else number, hidden)
            if not message:
                return self._board_note(tr("This message has been deleted."))
            if message.owner != accounts.key(self.name):  # after an answer, there may be others this member has not read
                forum.mark(self.name, message.topic, message.number)
            return show("message", boards.message_window(message, forum.numbers(message.topic, hidden), message.owner == accounts.key(self.name), forum.votes(self.name, message.number)))
        if what == boards.DELETE:
            return self._board_note(tr("Do you want to delete this message? This cannot be undone. To keep it, close this window."),
                                    [(tr("Delete"), boards.ask(boards.DELETE_NOW, number))])
        if what == boards.DELETE_NOW:
            message = forum.message(number)
            if not forum.remove(number, self.name):
                return self._board_note(tr("This message cannot be deleted. It may be gone already."))
            return (self._stream(windows.close("message")) + self._board(boards.TOPICS, windows.number(message.board))
                    + self._board_note(tr("The message was deleted.")))
        return show("boards", boards.boards_window(forum.all(), forum.counts(self.name, hidden), response_id))

    def _board_note(self, text: str, buttons=()) -> bytes:
        return self._stream(windows.close("boardnote")) + self._stream(windows.page("boardnote", tr("Message Boards"), text, buttons, height=4))

    def _post(self, body: bytes) -> bytes:
        """"Post" in the window for a message."""
        if not self.writing or self.me.kids:
            return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))  # a second click on Post
        try:
            title, text, choices = boards.read_post(body)
            number = self.forum.post(self.name, *self.writing[:2], title, text, choices or "" if self.writing[2] else None)
        except boards.Refused as reason:
            return self._board_note(f"{tr('Not posted.')} {told(str(reason))}")
        except ValueError:
            return self._board_note(f"{tr('Not posted.')} {tr('The message could not be read.')}")
        self.writing = None
        return self._stream(windows.close("write")) + self._board(boards.MESSAGE, number)

    def _look_up(self, name: str) -> bytes:
        """The profile of any member, or of the bot."""
        helper = self.hub.bot
        found = self._members().get(accounts.key(name)) or (helper.name if helper and accounts.key(helper.name) == accounts.key(name) else None)
        out = self._stream(windows.close("memberprofile"))
        if not found:
            return out + self._stream(chat.member_window(tr("There is no member called {name}.", name=chat.clean(name, 16)) if name else ""))
        self.picked = found
        return out + self._stream(windows.close("person")) + self._stream(
            windows.page("person", found, self.hub.profile(found, self.name) or tr("{name} has not written a profile.", name=found),
                         [] if accounts.key(found) == accounts.key(self.name) else [(tr("Send Message"), chat.WRITE)]), secret=True)

    def _person(self, name: str) -> bytes:
        """The profile of somebody in the same room."""
        other = self.rooms.neighbor(self, name)
        if not other:
            return self._stream(windows.page("person", "Chat", tr("This person has left the room.")))
        self.picked = other.name
        return self._stream(windows.close("person")) + self._stream(
            chat.person_window(other.name, self.hub.profile(other.name, self.name), other is self,
                               chat.key(other.name) in self.ignored, self.rooms.owns(self)), secret=True)

    def _invite(self, body: bytes) -> bytes:
        """Buddy Chat: a private room for this member and the people named."""
        def say(text):
            return self._stream(windows.close("buddychat")) + self._stream(windows.page("buddychat", tr("Buddy Chat"), text))

        try:
            people, message, room, window = chat.read_invitation(body)
        except ValueError:
            return say(tr("This invitation could not be read."))
        if self.limit or self.me.kids:
            return say(tr("Private chat rooms are turned off for this screen name."))
        if not people or not room or len(people) > chat.MAX_INVITED:
            return say(tr("Enter 1 to {most} screen names and a name for the room.", most=chat.MAX_INVITED))
        members, me = self.members.load(), accounts.key(self.name)
        guests, away, barred = [], [], self.rooms.barred(self, room)
        readers, unlocked = self.rooms.shut_out(self, room), []
        for name in people:
            k = accounts.key(name)
            with self.hub.lock:
                blocked = self.hub.blocks(k, me) or self.hub.blocks(me, k)
            if k in members and k in self.post.online and k not in barred and not blocked and not members[k].get("limit") and k != me:
                if readers is None or k in readers:
                    guests.append(k)
                else:
                    unlocked.append(name)
            else:
                away.append(name)
        missing = [text + ", ".join(names) for text, names in (
            (tr("Not signed on, or cannot be invited: "), away),
            (tr("Your private rooms are encrypted. These people must sign on with a newer Start AOL and encryption first: "), unlocked)) if names]
        if not guests:
            return say("\n\n".join([tr("Nobody was invited."), *missing]))
        before, out = self.rooms.places.get(self), self._chat()  # what was said so far belongs to the old window
        numbers = self.rooms.invite(self, room, list(dict.fromkeys(guests)))
        if not numbers:
            return out + say(tr("There already is a room called {room}. Choose another name.", room=room))
        for k, number in numbers.items():
            if tell := self.post.online.get(k):
                with language.speaking(self.post.languages.get(k, language.ENGLISH)):
                    tell(b"aT" + chat.invitation(self.name, message, room, number, readers is not None))
        out += self._stream(fdo.stream(fdo.atom(windows.CONTEXT_RESPONSE, window), fdo.atom(windows.CLOSE), fdo.atom(windows.UPDATE), fdo.atom(fdo.WAIT_OFF)))
        if self.rooms.places.get(self) != before:
            self.visits = (self.visits + 1) & 0xFFFF
            out += self._stream(windows.close("chatroom")) + self._stream(chat.room_window(room, self.visits, self.rooms.owns(self), self.styled))
        return out + (say("\n\n".join(missing)) if missing else b"")

    def _join(self, number: int) -> bytes:
        out, room = self._stream(windows.close(f"invitation{number}")), self.rooms.accept(self, number)
        readers = self.rooms.shut_out(self, room) if room else None
        if readers is not None and accounts.key(self.name) not in readers:
            return out + self._stream(windows.page("buddychat", tr("Buddy Chat"), tr("This room is encrypted. To enter it, sign on with a newer Start AOL and encryption.")))
        return out + (self._enter(room) if room else
                      self._stream(windows.page("buddychat", tr("Buddy Chat"), tr("Everybody has left this room."))))

    def _send_mail(self, body: bytes) -> bytes:
        self.draft = self.draft or mail.Draft()
        try:
            self.draft.add(body)
            if not self.draft.finished:
                return b""
            locked, self.locked = self.locked, None
            if self.relay and isinstance(locked, sealed.Outside):
                self.draft.outside(locked.subject, locked.file_name, locked.text)
                locked = None
            elif self.relay and not isinstance(locked, sealed.Sealed):
                raise mail.Refused(locked or "Not sent. The message was not encrypted.")
            if self.draft.has_file:
                self.post.receivers(self.name, self.draft, self._members(), locked)  # refuse it now, not after a long transfer
                self.sending, self.upload, self.draft = (self.draft, locked), None, None
                return self._data(files.ABOUT + files.INFO)
            self.post.send(self.name, self.draft, self._members(), locked)
        except mail.Refused as reason:
            self.draft = None
            return self._stream(mail.not_sent(str(reason)))
        self.draft = None
        self.record({"dir": "note", "type": "mail sent", "payload": self.name})
        return self._stream(mail.sent())

    def _file_announced(self, raw: bytes) -> bytes:
        if not self.sending or self.upload:
            return b""
        size = files.announced(raw)
        try:
            if self.sending[1] and not self.locked_name:
                raise mail.Refused("Not sent. The attached file was not encrypted.")
            self.post.room_for(self.name, size)
        except mail.Refused as reason:
            return self._no_file(str(reason))
        self.upload = files.Upload(size, self.relay)  # the relay takes every file out of AOL's requests
        return self._data(files.ask(size))

    def _file_arrives(self, raw: bytes) -> bytes:
        if not self.upload:
            return b""
        try:
            answer = self._data(self.upload.feed(raw))
        except files.Unreadable:
            return self._no_file("Not sent. The attached file could not be read. Please try again.")
        if not self.upload.finished:
            return answer
        (draft, locked), upload = self.sending, self.upload
        if locked and not upload.tag or upload.tags and set(upload.tags) != set(locked.boxes):
            return answer + self._no_file("Not sent. The attached file was not encrypted.")
        self.sending = self.upload = None
        answer += self._data(files.over())
        try:
            self.post.send(self.name, draft, self._members(), locked,
                           mail.File(self.locked_name if locked else draft.file_name or b"file", upload.data, upload.tag, tags=upload.tags))
        except mail.Refused as reason:
            return answer + self._stream(mail.not_sent(str(reason)))
        self.record({"dir": "note", "type": "mail sent", "payload": f"{self.name}, with a file"})
        return answer + self._stream(mail.sent())

    def _no_file(self, reason: str) -> bytes:
        end = self._data(files.over(tr("The mail was not sent."))) if self.upload else b""
        self.sending = self.upload = None
        return end + self._stream(mail.not_sent(reason))

    def _file_wanted(self, number: int) -> bytes:
        found, head = self.post.file(self.name, number, whole=True), b""
        if not found:
            return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
        if found.tag:
            if not self.relay:
                return self._stream(windows.page("mail", "Download", tr("This file is encrypted. Sign on with Start AOL to download it.")))
            head = sealed.record(sealed.FILE, number.to_bytes(4, "big") + found.tag)
        self.download = files.Download("file" if found.tag else found.name.decode("latin-1"), found.data, bool(found.tag))
        return (self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
                + self._data(files.describe(number, len(found.data))) + head + self._data(self.download.start()))

    def _members(self) -> dict:
        return {k: account["name"] for k, account in self.members.load().items()}

    def _open_mail(self, body: bytes) -> bytes:
        number = int.from_bytes(self._fields(body).get(mail.WHICH, b""), "big")
        found = self.post.open(self.name, number)
        if not found:
            return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
        self.post.lower_flag(self.name)
        public = self.post.sender_key(number)
        heads, locks = self._locks([number])
        if number in locks:
            heads += sealed.record(sealed.TEXT, number.to_bytes(4, "big") + public + found[5])
        elif public:
            found = (*found[:5], sealed.EXPLAIN)
        file = self.post.file(self.name, number)
        if file and file.tag and number not in locks:
            file = None  # nobody could read it here
        return heads + self._stream(mail.message(number, found, number in locks, file), secret=True)

    def _saved_name(self, raw: bytes) -> bytes:
        """The next entry of AOL's list of screen names. Once all are known, add this member."""
        if self.saved is None:
            return b""
        name = (self._fields(raw[2:])["text"] or [""])[0]
        if name and name not in names.AFTER:
            self.saved.append(name)
            if len(self.saved) < names.MOST:
                return self._stream(names.ask(len(self.saved)))
        known, self.saved = self.saved, None
        same = {"".join(n.lower().split()) for n in known}
        if name not in names.AFTER or len(known) >= names.MOST or "".join(self.name.lower().split()) in same:
            return b""  # unreadable, full, or already there
        self.record({"dir": "note", "type": "name saved", "payload": self.name})
        return self._stream(names.save([*known, self.name], name))

    def _button(self, body: bytes) -> bytes:
        fields = self._fields(body)
        number = int.from_bytes(fields.get(fdo.DE_DATA, b""), "big")
        key = next((k for k in [*pages.targets(), *welcome.keywords(), *services.targets(), "buddylist"] if windows.number(k) == number), "")
        return self._open(key, fields.get(windows.RESPONSE_ID, b""))

    def _open(self, keyword: str, response_id: bytes = b"") -> bytes:
        self.record({"dir": "note", "type": "keyword", "payload": keyword})
        key, found = sites.key(keyword), sites.directory.load()
        if key in pages.ALIASES and key not in pages.keywords():
            key = keyword = pages.ALIASES[key]
        limited = f"setparentalcontrols{'kids' if self.me.kids else self.limit}"
        if key == "setparentalcontrols" and limited in pages.keywords():
            key = keyword = limited
        if key not in pages.keywords():
            if key in CHAT_LIST:
                if self.me.kids:
                    return self._stream(windows.page("site", "Chat", tr("Chat rooms are turned off for this screen name."), (), response_id, height=4))
                return self._room_list(response_id)
            if key == "chatnow":
                return self._chat_now()
            if key == "boards":
                return self._board(boards.BOARDS, response_id=response_id)
            if board := self.forum.find(key):
                return self._board(boards.TOPICS, windows.number(board.key), response_id=response_id)
            if key == "memberdirectory":
                return self._directory("", response_id)
            if key == "notifyaol":
                return self._stream(windows.close(key)) + self._stream(chat.notify_window(self._room(), response_id))
            if key == "memberprofile":
                return self._stream(windows.close(key)) + self._stream(chat.member_window("", response_id))
            if key == "onlineclock":
                minutes = int(time.monotonic() - self.started) // 60
                now = datetime.datetime.now()
                text = (tr("It is {time} on {day} on this server.", time=f"{now:%H:%M}", day=language.date(now)) + "\n\n"
                        + several(minutes, "You have been online for {n} minute.", "You have been online for {n} minutes."))
                return self._stream(windows.close(key)) + self._stream(windows.page(key, tr("Online Clock"), text, (), response_id))
            if key in services.KEYWORDS:
                name = services.KEYWORDS[key]
                return self._stream(windows.close(name)) + self._stream(services.WINDOWS[name](response_id, services.About(
                    self.name, self._works, "kids" if self.me.kids else self.limit or "", self.post.unread(self.name), key == "mailcentre")))
            if key in pages.MISSING:
                return b"".join(map(self._stream, pages.not_available(pages.MISSING[key], response_id)))
            if key in OWN_WINDOWS:
                return self._stream(fdo.stream(OWN_WINDOWS[key], fdo.atom(fdo.WAIT_OFF)))
            if key in OWN_PAGES or key in found.names:
                page = OWN_PAGES[key] if key in OWN_PAGES else found.names[key].key
                return self._stream(web.open_browser(web.START + page))
            if key in found.sites:
                site = found.sites[key]
                if self.web.mode != web.OFF:
                    return self._stream(web.open_browser(site.address))
                text = tr("{title} is a web site, and web sites are turned off on this server.", title=site.title)
                return self._stream(windows.close("site")) + self._stream(windows.page("site", site.title, text, (), response_id))
        if key == "welcome":
            return self._stream(windows.close(key)) + self._stream(self._welcome(response_id), secret=True)
        page = b"".join(self._stream(s) for s in pages.open_page(keyword, self.name, response_id, self._works))
        return page + self._enter(chat.SLINGO) if key == "slingo" and not self.me.kids else page

    def _welcome(self, response_id: bytes) -> bytes:
        new = sum(new for _, new in self.forum.counts(self.name, sorted(self.hub.denied(self.name))).values())
        return welcome.window(self.name, self._works, self.post.unread(self.name), self.me.soon(1), new, self.me.kids, response_id)

    def _works(self, keyword: str) -> bool:
        """Whether this member can open it: a keyword, or the address of a web site."""
        found, year = sites.directory.load(), self.web.mode not in (web.OFF, web.LIVE)
        if keyword.startswith("http://"):
            return year and found.for_kids(urlsplit(keyword).hostname) if self.me.kids else self.web.mode != web.OFF
        key = sites.key(keyword)
        key = pages.ALIASES.get(key, key)
        if self.me.kids and (key in NOT_FOR_KIDS or self.forum.find(key)):
            return False
        if key in (*OWN_PAGES, *OWN_WINDOWS, *CHAT_LIST, *pages.keywords(), "boards", "chatnow", "memberdirectory", "memberprofile", "notifyaol", "onlineclock", *services.KEYWORDS):
            return True
        if self.me.kids:
            return year and (key in found.names and found.names[key].key in sites.FOR_KIDS
                             or key in found.sites and found.for_kids(urlsplit(found.sites[key].address).hostname))
        return self.web.mode != web.OFF and self._known(key)

    def _known(self, keyword: str) -> bool:
        found = sites.directory.load()
        return keyword in (*CHAT_LIST, "boards", "chatnow", "memberdirectory", "memberprofile", "onlineclock", *services.KEYWORDS, *OWN_WINDOWS, *OWN_PAGES, *pages.ALIASES, *found.names, *found.sites, *pages.keywords())

    def _stream(self, atoms: bytes, secret: bool = False) -> bytes:
        """Run an atom stream on the client: token aT, or numbered at pieces when it is long.
        A secret one is left out of the captures."""
        if secret:
            record, self.record = self.record, lambda entry: None
            try:
                out = self._stream(atoms)
            finally:
                self.record = record
            self.record({"dir": "note", "type": "mail", "payload": f"{len(atoms)} bytes, not saved"})
            return out
        if len(atoms) <= MAX_STREAM:
            return self._data(b"aT" + atoms)
        self.stream_id += 1
        head = b"at" + self.stream_id.to_bytes(4, "big")
        return b"".join(self._data(head + piece) for piece in fdo.split(atoms, MAX_STREAM))

    def _data(self, payload: bytes) -> bytes:
        if self.flap:
            return self._send_flap(FLAP_DATA, payload)
        self.tx = p3.next_seq(self.tx)
        return self._send(p3.DATA, payload)

    def _send(self, kind: int, payload: bytes = b"") -> bytes:
        frame = p3.Frame(self.tx, self.rx, kind, payload, no_crc=self.no_crc)
        raw = p3.encode(frame)
        self._record_sent(frame.name, payload, raw)
        return sealed.record(sealed.AOL, raw) if self.relay else raw


class Handler(socketserver.BaseRequestHandler):
    def setup(self):
        if self.server.tls:  # here, not on accept, so a slow client cannot hold up the others
            self.request.settimeout(10)
            self.request = self.server.tls.wrap_socket(self.request, server_side=True)
            self.request.settimeout(None)

    def handle(self):
        if not self.server.log:
            return self.talk(lambda entry: None)
        path = self.server.log / f"{time.strftime('%Y%m%d-%H%M%S')}-{self.client_address[1]}.jsonl"
        print(f"connect {self.client_address[0]} -> {path}", flush=True)
        with open(path, "a", encoding="utf-8", opener=lambda name, flags: os.open(name, flags, 0o600)) as log:

            def record(entry):
                log.write(json.dumps({"t": round(time.time(), 3), **entry}) + "\n")
                log.flush()
                print(entry["dir"], entry.get("type", ""), entry.get("payload", entry.get("hex", ""))[:64], flush=True)

            self.talk(record)
        print("disconnected", flush=True)

    def talk(self, record):
        self.bell, ring = socket.socketpair()
        ring.setblocking(False)
        self.last = False  # True to say goodbye and end

        def wake():
            try:
                ring.send(b"!")
            except OSError:
                pass  # it has not heard the earlier rings yet, or is closing

        self.wake = wake
        link = Link(record, self.server.members, self.server.hub, wake, self.server.rooms, self.server.post,
                    self.server.web, self.server.favorites, self.server.forum, self.server.sign_up, self.client_address[0])
        link.speaks = None  # to be found out
        link.relay = bool(self.server.tls) and self.request.selected_alpn_protocol() == sealed.PROTOCOL
        self.server.talks.add(self)
        try:
            self.serve(link)
        except (OSError, ValueError) as error:
            record({"dir": "note", "type": "connection lost", "payload": str(error)})
        finally:
            self.server.talks.discard(self)
            link.end()
            self.bell.close()
            ring.close()

    def serve(self, link: Link):
        beat = 0  # when the last sign of life was sent
        while True:
            more = self.server.tls and self.request.pending()
            wait = 0 if more else 1 if link.tunnel.waiting else sealed.BEAT if link.relay else None
            ready = select.select([self.request, self.bell], [], [], wait)[0]
            if self.bell in ready:
                self.bell.recv(4096)
            if self.last:
                return self.goodbye(link.stop())
            reply = b""
            if more or self.request in ready:
                self.request.settimeout(0.2)  # with TLS, "ready" may be only part of a message
                try:
                    if not (data := self.request.recv(4096)):
                        return
                    reply = link.feed_relay(data) if link.relay else link.feed(data)
                except TimeoutError:
                    pass
            reply += link.flush()
            if link.relay and time.monotonic() - beat >= sealed.BEAT:
                reply, beat = reply + sealed.record(sealed.ALIVE, b""), time.monotonic()
            if reply:
                self.request.settimeout(SEND_WAIT)
                self.request.sendall(reply)

    def goodbye(self, data: bytes):
        """Send this and end. Closing while AOL is still sending would make its PC throw the last words away."""
        self.request.settimeout(1)
        self.request.sendall(data)
        if not self.server.tls:
            self.request.shutdown(socket.SHUT_WR)
        end = time.monotonic() + 1
        while time.monotonic() < end and self.request.recv(4096):
            pass

    def finish(self):
        self.request.close()  # the TLS socket is a new object the base class does not know


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 100  # members who connect at the same moment
    allow_reuse_address = os.name != "nt"  # restart at once; on Windows this would let two servers share a port

    def __init__(self, address, log: Path = None, tls: ssl.SSLContext = None, members: accounts.Accounts = None,
                 hub: oscar.Hub = None, post: mail.Mail = None, pages_from: web.Web = None,
                 favorites: myaol.Favorites = None, forum: boards.Boards = None, sign_up: accounts.SignUp = None):
        self.sign_up = sign_up
        self.log = log  # folder for a log of each connection, or None
        if log:
            log.mkdir(mode=0o700, parents=True, exist_ok=True)
            log.chmod(0o700)
        self.tls = tls
        self.talks = set()  # the handlers of all connections
        self.places = threading.Semaphore(MAX_CONNECTIONS)
        self.members = members or accounts.Accounts()
        self.hub = hub or oscar.Hub()
        self.rooms = chat.Rooms()
        self.post = post or mail.Mail()
        self.web = pages_from or web.Web()
        self.favorites = favorites or myaol.Favorites()
        self.forum = forum or boards.Boards()
        super().__init__(address, Handler)

    def verify_request(self, request, client_address):
        return self.places.acquire(blocking=False)  # without a place, the connection is closed at once

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.places.release()

    def sign_everyone_off(self, patience: float = 3):
        for talk in list(self.talks):
            talk.last = True
            talk.wake()
        end = time.monotonic() + patience
        while self.talks and time.monotonic() < end:
            time.sleep(0.05)

    def handle_error(self, request, client_address):
        error = sys.exc_info()[1]
        if self.log:
            print(f"{client_address[0]}: {error!r}", flush=True)
        elif not isinstance(error, OSError):  # those are connections that broke off; the rest are mistakes in here
            where = traceback.extract_tb(error.__traceback__)[-1]
            print(f"{type(error).__name__} at {Path(where.filename).name}:{where.lineno}. Details: run with --log", flush=True)


def tls_context(cert: Path, key: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols([sealed.PROTOCOL])  # for relays that offer it; others connect without
    return context


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this PC only)")
    parser.add_argument("--port", type=int, default=5190)
    parser.add_argument("--log", "--captures", type=Path, nargs="?", const=Path(__file__).with_name("captures"), metavar="FOLDER",
                        help="for finding problems: log who connects and what they do (default folder: captures)")
    parser.add_argument("--accounts", type=Path, default=accounts.FILE, help="accounts file (see accounts.py)")
    parser.add_argument("--buddies", type=Path, default=Path(__file__).with_name("buddies"),
                        help="folder for members' buddy lists")
    parser.add_argument("--mail", type=Path, default=mail.FILE, help="file for members' mail")
    parser.add_argument("--boards", type=Path, default=boards.FILE, help="file for the message boards")
    parser.add_argument("--internet-mail", type=Path, default=internet.FILE, metavar="FILE",
                        help="settings for mail to and from the internet; off without this file (see internet.py)")
    parser.add_argument("--web", type=web.mode, default=web.DEFAULT, metavar="MODE",
                        help=f"web pages for members: a year from 1996 on for saved pages (default: {web.DEFAULT}), live, or off")
    parser.add_argument("--web-pages", type=Path, default=web.FOLDER, metavar="FOLDER",
                        help="where saved pages are kept once fetched, up to 500 MB")
    parser.add_argument("--bot", nargs="?", const=bot.NAME, metavar="NAME",
                        help=f"a chat bot who is always online for instant messages (default name: {bot.NAME})")
    parser.add_argument("--no-sign-up", action="store_true", help="do not let people create their own screen names in AOL")
    parser.add_argument("--invitation-code", default="", metavar="CODE", help="let only those create a screen name who know this code")
    parser.add_argument("--cert", type=Path, help="certificate file: accept only encrypted connections")
    parser.add_argument("--key", type=Path, help="private key that goes with --cert")
    args = parser.parse_args()
    if bool(args.cert) != bool(args.key):
        parser.error("--cert and --key go together")
    tls = tls_context(args.cert, args.key) if args.cert else None
    members = accounts.Accounts(args.accounts)
    code = args.invitation_code.strip()
    if len(code) > MAX_CODE or not code.isascii():
        parser.error(f"an invitation code has up to {MAX_CODE} plain characters")
    if not members.load() and args.no_sign_up:
        print("no accounts yet, so nobody can sign on: python accounts.py add NAME", flush=True)
    if args.bot and (not accounts.NAME.fullmatch(args.bot) or accounts.key(args.bot) in members.load()):
        parser.error(f"the bot cannot be called {args.bot}: a member has that name, or it is not a screen name")
    post = mail.Mail(args.mail)
    if args.internet_mail.exists():
        try:
            post.internet = internet.Internet(post, members, args.internet_mail)
        except ValueError as error:
            parser.error(str(error))
    with Server((args.host, args.port), args.log, tls, members, oscar.Hub(args.buddies),
                post, web.Web(args.web, args.web_pages), myaol.Favorites(myaol.FILE), boards.Boards(args.boards),
                None if args.no_sign_up else accounts.SignUp(code)) as server:
        print(f"listening on {args.host}:{args.port} ({'TLS' if tls else 'not encrypted'}), Ctrl+C to stop", flush=True)
        if args.bot:
            server.hub.bot = bot.Bot(server.hub, args.bot, bot.KEY_FILE if tls else None, key_of=post.get_key)
            print(f"{args.bot} is online and answers instant messages", flush=True)
        if not args.no_sign_up:
            print("people can create their own screen names" + (" with the invitation code" if code else "") + "; --no-sign-up turns this off", flush=True)
        if post.internet:
            print("mail to and from the internet is on", flush=True)
            post.internet.start()
        print({web.OFF: "web pages are off", web.LIVE: "web pages: today's web"}.get(args.web, f"web pages: from {args.web}, saved by the Internet Archive")
              + ("" if args.web == web.OFF else ". Sites see this server's address; --web off turns them off"), flush=True)
        if args.log:
            print(f"logging members' activity to {args.log}", flush=True)
        try:
            signal.signal(signal.SIGTERM, signal.default_int_handler)  # how Linux services are stopped
            server.serve_forever()
        except KeyboardInterrupt:
            server.sign_everyone_off()


if __name__ == "__main__":
    main()
