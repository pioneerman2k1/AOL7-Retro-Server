"""AOL 7.0 server: brings the P3 link up, answers sign-on and what follows.

Screen names and passwords are managed with accounts.py. The client must first have its security handshake turned off (patch_client.py).

AOL itself sends everything unencrypted. For use beyond one trusted network, give
--cert and --key: the port then speaks TLS only, and each client connects through
relay.py.

Nothing about members' activity is written down unless --log is given, for finding problems.
Passwords and messages are left out of that log too.
"""
import argparse
import json
import os
import select
import socket
import socketserver
import ssl
import sys
import threading
import time
import traceback
from collections import deque
from pathlib import Path

import accounts
import chat
import fdo
import mail
import names
import oscar
import p3
import pages
import sealed
import tunnel
import web
import windows

FLAP = 0x2A  # AOL 7.0 opens with an OSCAR-style FLAP frame: 2A, channel, seq, length
HELLO, FLAP_DATA = 1, 2  # channels. After the hello, UK builds switch to P3 and US builds stay with FLAP
MAIL_DELAY = 4  # seconds; AOL says "Welcome" first, and drops a sound that comes during another
MAX_TRIES = 3  # wrong passwords per connection
MAX_STREAM = 900  # longer atom streams are sent in numbered pieces
FLAP_VERSION = bytes.fromhex("00000001")
PACKET = b"yc"  # token around the packets of tunnel.py
WHOLE_PACKET, GIVEN_ADDRESS, PROBLEM = 0, 3, 8  # fields of the y requests
SEND_WAIT = 10  # seconds before giving up on a client that stopped reading


class Link:
    """Protocol state for one connection. No I/O, so it can be tested directly."""

    def __init__(self, record=lambda entry: None, members: accounts.Accounts = None, hub: oscar.Hub = None,
                 wake=lambda: None, rooms: chat.Rooms = None, post: mail.Mail = None, pages_from: web.Web = None):
        self.members = members or accounts.Accounts()
        self.hub = hub or oscar.Hub()
        self.rooms = rooms or chat.Rooms()
        self.post = post or mail.Mail()
        self.web = pages_from or web.Web()
        self.draft = None        # the message being sent
        self.relay = False       # True if a relay on the member's PC locks and opens messages: sealed.py
        self.records = bytearray()
        self.instant = sealed.Instant(self._to_relay, self._not_sent)
        self.locked = None       # what the relay gave for the message being sent: Sealed, or why it cannot be sent
        self.known = set()       # locked messages the relay can already open
        self.visits = 0          # rooms entered so far
        self.heard = deque()     # requests from the chat room and mailbox, from any thread
        self.wake = wake  # called from any thread when flush() has something to send
        self.tunnel = tunnel.Network(self._messaging, self._browser)
        self.messages = deque()  # (connection, session, bytes for its client, or None to close), from any thread;
        # without a connection, a record for the relay
        self.tries = 0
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
            elif kind == sealed.REFUSE:
                self.locked = body.decode("latin-1")[:300]
            elif kind == sealed.INSTANT:
                self.instant.locked(body, accounts.key(self.name), self.post.get_key(self.name))
            elif kind == sealed.NOT_INSTANT:
                self.instant.add(body[:8], body[8:].decode("latin-1")[:300])
        return out + self.flush()

    def _keys(self, names: bytes) -> bytes:
        members, out = self._members(), b""
        for name in names.decode("latin-1").split("\0")[:sealed.MAX_PEOPLE]:
            if name:
                public = self.post.get_key(name) if name in members else None
                out += b"\2" + public if public else b"\1" if name in members else b"\0"
        return out

    def _locks(self, numbers: list) -> tuple:
        """What the relay needs for these messages, and which of them are locked for it to open."""
        locks = self.post.locks(self.name) if self.relay else {}
        new = [n for n in numbers if n in locks and n not in self.known]
        self.known.update(new)
        return b"".join(sealed.record(sealed.HEAD, n.to_bytes(4, "big") + locks[n]) for n in new), locks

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

    def flush(self) -> bytes:
        """What other members caused to be sent by now. Call only from the thread that calls feed()."""
        out = b""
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

    def end(self):
        if self.name:
            self.post.leave(self.name, self.tell)
        self.tunnel.drop()
        self.rooms.leave(self)

    def tell(self, payload: bytes):
        """Something happened in this member's chat room or mailbox. Called from any thread."""
        self.heard.append(payload)
        self.wake()

    def _to_relay(self, record: bytes):
        """Called from any thread."""
        self.messages.append((None, None, record))
        self.wake()

    def _not_sent(self, reason: str):
        self.tell(b"aT" + windows.page("instant", "Instant Message", f"Your message was not sent. {reason}"))

    def _chat(self) -> bytes:
        out = b""
        while self.heard:
            out += self._data(self.heard.popleft())
        return out

    def _messaging(self) -> oscar.Session:
        """AOL has opened its messaging connection."""
        queue = self._queue(self.tunnel.messaging)
        self.record({"dir": "note", "type": "messaging", "payload": self.name})
        return oscar.Session(self.hub, self.name, queue, lambda: queue(None), self.record,
                             self.instant if self.relay else None)

    def _browser(self, connection: tunnel.Tunnel) -> web.Visit:
        """AOL's browser asks for a page."""
        return web.Visit(self.web, self._queue(connection))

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
        if payload[:2] in (chat.SAY, chat.LINE, mail.SEND):
            return f"{payload[:2].decode()} ({len(payload)} bytes, not saved)"
        return payload.hex()

    def _record_sent(self, kind: str, payload: bytes, raw: bytes):
        self.record({"dir": "tx", "type": kind, "payload": self._loggable(payload)} if payload[:2] in (PACKET, chat.LINE)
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
            if token in (b"Dd", windows.SIGN_ON):
                return self._sign_on(body)
            if not self.online or token == b"Tr":
                return b""
            return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))  # nothing works before sign-on
        if token == b"Kk":
            return self._keyword(body)
        if token == windows.OPEN_PAGE:
            return self._button(body)
        if token == b"f1":
            return self._form(body)
        if token == chat.ENTER:
            return self._enter((self._fields(body)["text"] or [""])[0])
        if token == chat.SAY:
            self.rooms.say(self, (self._fields(body)["text"] or [""])[0])
            return b""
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
        if token in (mail.STATUS, mail.UNSEND):
            number = int.from_bytes(self._fields(body).get(mail.ABOUT, b""), "big")
            if token == mail.STATUS:
                title, text = "Status of Mail", self.post.status(self.name, number, self._members())
            else:
                title, text = "Unsend", self.post.unsend(self.name, number)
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
        if token in (b"ye", b"ya"):
            return self._adapter(token, raw)
        if token == b"BR":  # asks for the messaging server; 0 is a ticket, not needed here
            where = "1:%s:%d:0" % (".".join(map(str, tunnel.SERVER)), tunnel.PORT)
            return self._stream(fdo.stream(fdo.atom(fdo.BUDDY_CONNECT, where.encode())))
        self.record({"dir": "note", "type": "not supported", "payload": token.decode("latin-1")})
        return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))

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
            atoms = fdo.decode(body)
        except ValueError as error:
            self.record({"dir": "note", "type": "unreadable", "payload": str(error)})
            return {"text": []}
        return {**dict(atoms), "text": [d.decode("latin-1").strip(" \0") for k, d in atoms if k == fdo.DE_DATA]}

    def _sign_on(self, body: bytes) -> bytes:
        """AOL sends a name and password, or "New User" and a blank one for "Existing
        Member". Without a correct pair the client gets a form to fill in."""
        if self.tries >= MAX_TRIES:
            return self._sign_off()
        name, password = (self._fields(body)["text"] + ["", ""])[:2]
        out = b"" if self.online else self._stream(fdo.stream(fdo.atom(fdo.ASYNC_ONLINE), fdo.atom(fdo.WAIT_OFF)))
        self.online = True
        message = "Enter your screen name and password."
        if name and password:
            self.name = self.members.check(name, password)
            self.record({"dir": "note", "type": "sign-on" if self.name else "refused", "payload": name[:16]})
            if self.name:
                out += self._stream(web.settings())
                out += self._stream(fdo.stream(fdo.atom(fdo.SCREEN_NAME, self.name.encode("latin-1", "replace")),
                                               fdo.atom(fdo.ASYNC_ONLINE, b"\1")))  # 1: with internet, for messaging
                self.saved = []
                self.post.join(self.name, self.tell)
                if self.relay:
                    self.known.clear()
                    out += sealed.record(sealed.NAME, self.name.encode("latin-1", "replace"))
                timer = threading.Timer(MAIL_DELAY, self._waiting_mail, [self.name])
                timer.daemon = True
                timer.start()
                return out + self._stream(windows.close("signon")) + self._open("welcome") + self._stream(names.ask(0))
            self.tries += 1
            if self.tries >= MAX_TRIES:
                return out + self._sign_off()
            message = "That screen name and password do not match an account. Please try again."
        form = windows.sign_on_form(message, 16, accounts.MAX_PASSWORD)
        return out + self._stream(windows.close("signon")) + self._stream(form)

    def _waiting_mail(self, name: str):
        if self.name == name and self.post.unread(name):
            self.tell(b"aT" + mail.notice(True))

    def _sign_off(self) -> bytes:
        if self.name:
            self.post.leave(self.name, self.tell)
        self.tunnel.drop()
        self.rooms.leave(self)
        self.heard.clear()
        self.draft = None
        self.name = None
        return self._data(b"XS\0")

    def _keyword(self, body: bytes) -> bytes:
        fields = self._fields(body)
        keyword = (fields["text"] or [""])[0]
        if url := web.address(keyword):
            return self._stream(web.open_browser(url), secret=True)
        return self._open(keyword, fields.get(windows.RESPONSE_ID, b""))

    def _form(self, body: bytes) -> bytes:
        """AOL asks for a window it does not have itself, by number. Only requests from a
        click carry a response id; the others are made in the background."""
        fields = self._fields(body)
        form = fields.get(fdo.DE_DATA, b"")[-3:].hex()
        self.record({"dir": "note", "type": "form", "payload": form})
        if form in pages.BUDDY_FORMS:
            return self._stream(fdo.stream(fdo.atom(fdo.BUDDY_ACTION, bytes([pages.BUDDY_FORMS[form]])),
                                           fdo.atom(fdo.WAIT_OFF)))
        response_id = fields.get(windows.RESPONSE_ID, b"")
        if not response_id:
            return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))
        if pages.FORMS.get(form, ("", ""))[1] == "chat":
            return self._room_list(response_id)
        if pages.FORMS.get(form, ("", ""))[1] == "internet" and "internet" not in pages.keywords():
            return self._stream(web.open_browser(web.START))
        return b"".join(self._stream(s) for s in pages.open_form(form, self.name, response_id))

    def _room_list(self, response_id: bytes = b"", message: str = "") -> bytes:
        return (self._stream(windows.close("chatlist"))
                + self._stream(chat.list_window(self.rooms.list(), message, response_id)))

    def _enter(self, name: str) -> bytes:
        name = self.rooms.find(chat.clean(name, chat.MAX_NAME) or chat.LOBBY)
        self.rooms.leave(self)
        out = self._chat() + self._stream(windows.close("chatroom"))  # what was said there belongs to the old window
        if not self.rooms.enter(self, name):
            return out + self._room_list(message=f"{name} is full.")
        self.visits = (self.visits + 1) & 0xFFFF
        self.record({"dir": "note", "type": "chat room", "payload": name})
        return out + self._stream(windows.close("chatlist")) + self._stream(chat.room_window(name, self.visits))

    def _send_mail(self, body: bytes) -> bytes:
        self.draft = self.draft or mail.Draft()
        try:
            self.draft.add(body)
            if not self.draft.finished:
                return b""
            locked, self.locked = self.locked, None
            if self.relay and not isinstance(locked, sealed.Sealed):
                raise mail.Refused(locked or "Not sent. The message was not encrypted.")
            self.post.send(self.name, self.draft, self._members(), locked)
        except mail.Refused as reason:
            self.draft = None
            return self._stream(mail.not_sent(str(reason)))
        self.draft = None
        self.record({"dir": "note", "type": "mail sent", "payload": self.name})
        return self._stream(mail.sent())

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
        return heads + self._stream(mail.message(number, found, number in locks), secret=True)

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
        if not name or len(known) >= names.MOST or "".join(self.name.lower().split()) in same:
            return b""  # unreadable, full, or already there
        self.record({"dir": "note", "type": "name saved", "payload": self.name})
        return self._stream(names.save([*known, self.name]))

    def _button(self, body: bytes) -> bytes:
        fields = self._fields(body)
        number = int.from_bytes(fields.get(fdo.DE_DATA, b""), "big")
        key = next((k for k in pages.keywords() if windows.number(k) == number), "")
        return self._open(key, fields.get(windows.RESPONSE_ID, b""))

    def _open(self, keyword: str, response_id: bytes = b"") -> bytes:
        self.record({"dir": "note", "type": "keyword", "payload": keyword})
        if chat.key(keyword) == "chat":
            return self._room_list(response_id)
        if chat.key(keyword) in ("internet", "web") and chat.key(keyword) not in pages.keywords():
            return self._stream(web.open_browser(web.START))
        return b"".join(self._stream(s) for s in pages.open_page(keyword, self.name, response_id))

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

        def wake():
            try:
                ring.send(b"!")
            except OSError:
                pass  # it has not heard the earlier rings yet, or is closing

        link = Link(record, self.server.members, self.server.hub, wake, self.server.rooms, self.server.post,
                    self.server.web)
        link.relay = bool(self.server.tls) and self.request.selected_alpn_protocol() == sealed.PROTOCOL
        try:
            self.serve(link)
        except (OSError, ValueError) as error:
            record({"dir": "note", "type": "connection lost", "payload": str(error)})
        finally:
            link.end()
            self.bell.close()
            ring.close()

    def serve(self, link: Link):
        while True:
            more = self.server.tls and self.request.pending()
            wait = 0 if more else 1 if link.tunnel.waiting else None
            ready = select.select([self.request, self.bell], [], [], wait)[0]
            if self.bell in ready:
                self.bell.recv(4096)
            reply = b""
            if more or self.request in ready:
                self.request.settimeout(0.2)  # with TLS, "ready" may be only part of a message
                try:
                    if not (data := self.request.recv(4096)):
                        return
                    reply = link.feed_relay(data) if link.relay else link.feed(data)
                except TimeoutError:
                    pass
            if reply := reply + link.flush():
                self.request.settimeout(SEND_WAIT)
                self.request.sendall(reply)

    def finish(self):
        self.request.close()  # the TLS socket is a new object the base class does not know


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # restart at once; on Windows this would let two servers share a port

    def __init__(self, address, log: Path = None, tls: ssl.SSLContext = None, members: accounts.Accounts = None,
                 hub: oscar.Hub = None, post: mail.Mail = None, pages_from: web.Web = None):
        self.log = log  # folder for a log of each connection, or None
        if log:
            log.mkdir(mode=0o700, parents=True, exist_ok=True)
            log.chmod(0o700)
        self.tls = tls
        self.members = members or accounts.Accounts()
        self.hub = hub or oscar.Hub()
        self.rooms = chat.Rooms()
        self.post = post or mail.Mail()
        self.web = pages_from or web.Web()
        super().__init__(address, Handler)

    def handle_error(self, request, client_address):
        error = sys.exc_info()[1]
        if self.log:
            print(f"{client_address[0]}: {error!r}", flush=True)
        elif not isinstance(error, OSError):  # those are connections that broke off; the rest are mistakes in here
            where = traceback.extract_tb(error.__traceback__)[-1]
            print(f"{type(error).__name__} at {Path(where.filename).name}:{where.lineno}. Details: run with --log", flush=True)


def tls_context(cert: Path, key: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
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
    parser.add_argument("--web", type=web.mode, default=web.OFF, metavar="MODE",
                        help="web pages for members: off (default), live, or a year from 1996 on for saved pages")
    parser.add_argument("--cert", type=Path, help="certificate file: accept only encrypted connections")
    parser.add_argument("--key", type=Path, help="private key that goes with --cert")
    args = parser.parse_args()
    if bool(args.cert) != bool(args.key):
        parser.error("--cert and --key go together")
    tls = tls_context(args.cert, args.key) if args.cert else None
    members = accounts.Accounts(args.accounts)
    if not members.load():
        print("no accounts yet, so nobody can sign on: python accounts.py add NAME", flush=True)
    with Server((args.host, args.port), args.log, tls, members, oscar.Hub(args.buddies),
                mail.Mail(args.mail), web.Web(args.web)) as server:
        print(f"listening on {args.host}:{args.port} ({'TLS' if tls else 'not encrypted'}), Ctrl+C to stop", flush=True)
        if args.log:
            print(f"logging members' activity to {args.log}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
