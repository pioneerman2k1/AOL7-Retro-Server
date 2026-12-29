"""Instant messages and buddy lists.

AOL 7.0 leaves these to a built-in copy of AIM, which opens its own connection (see
tunnel.py) and speaks AIM's protocol, OSCAR. Requests ("SNACs") carry a family and a type:
1 general, 2 profiles, 3 who is online, 4 messages, 9 privacy, 0x13 the stored buddy list.
"""
import html
import json
import os
import re
import struct
import threading
import time
from pathlib import Path

import sealed
from accounts import key

FLAP = 0x2A
HELLO, SNAC, GOODBYE = 1, 2, 4  # channels
VERSION = bytes.fromhex("00000001")
FAMILIES = {1: 3, 2: 1, 3: 1, 4: 1, 9: 1, 0x13: 3}  # family -> version
MAX_ITEMS, MAX_ITEM, MAX_MESSAGE, MAX_PROFILE = 1000, 1024, 8000, 4096
MAX_BUFFER = 70000  # one full FLAP frame
REPORTS, MAX_REPORTS, MAX_COMMENT, MAX_NAME = "reports.txt", 1_000_000, 1000, 97
BUDDY, GROUP, DENY, MODE = 0, 1, 3, 4  # kinds of list items
MEMBERS = 0xC8  # in a group: the numbers of what is in it
PERMIT = 2
NOT_ONLINE, NOT_SENT, NOT_SUPPORTED, TOO_LONG = 4, 5, 8, 0x0A  # error codes
MEMBER, AWAY = 0x04, 0x20  # who someone is: without MEMBER, AOL warns of "an Internet user"
ALLOW_ALL, BLOCK_ALL, ONLY_PERMITTED, NOT_DENIED, ONLY_BUDDIES = 1, 2, 3, 4, 5  # privacy settings


def tlv(kind: int, data: bytes) -> bytes:
    return struct.pack(">HH", kind, len(data)) + data


def read_tlvs(data: bytes) -> list:
    found, i = [], 0
    while i + 4 <= len(data):
        kind, size = struct.unpack_from(">HH", data, i)
        if i + 4 + size > len(data):
            break
        found.append((kind, data[i + 4:i + 4 + size]))
        i += 4 + size
    return found


def text(name: str) -> bytes:
    raw = name.encode("latin-1", "replace")
    return bytes([len(raw)]) + raw


def read_names(data: bytes) -> list:
    names = []
    while data:
        names.append(data[1:1 + data[0]].decode("latin-1"))
        data = data[1 + data[0]:]
    return names


LOCKED_AWAY = 5 + 8 + sealed.NAME_SIZE + sealed.PUBLIC_SIZE + sealed.AWAY_HEAD  # bytes of the relay's record around the text
NOT_LOCKED = "<B>[Not encrypted]</B> "  # the relay (setup-tool/im98.c) shows nothing that lacks this
LOCKED = "<B>(Encrypted)</B> Sign on with Start AOL on the computer where you set up AOL with encryption."


FOR_BUDDIES = "<HTML>Away. Only people on this member's Buddy List can read the message, with the newest aol7patch.exe.</HTML>"
PLAIN = b'text/x-aolrtf; charset="us-ascii"'


def words(message: str) -> bytes:
    """The field with a message's text: one part that lists abilities, one with the character set and the text."""
    raw = message.encode("latin-1", "xmlcharrefreplace")
    return bytes.fromhex("0501000101") + b"\1\1" + struct.pack(">HI", len(raw) + 4, 0) + raw


def read_words(data: bytes) -> str:
    found, i = "", 0
    while i + 4 <= len(data):
        size = struct.unpack_from(">H", data, i + 2)[0]
        if data[i] == 1:
            raw = data[i + 8:i + 4 + size]
            found += raw.decode("utf-16-be" if data[i + 4:i + 6] == b"\0\2" else "latin-1", "replace")
        i += 4 + size
    return found


KEPT = ("json", "profile", "bot")  # files of a member: buddy list, profile, what bot.py remembers
MOST_WRITTEN = 500  # characters in a profile written at keyword: profile


class Hub:
    """Everyone connected for messages, and their stored buddy lists."""

    def __init__(self, folder: Path = None):
        self.folder = folder  # None keeps the lists in memory only
        self.lock = threading.RLock()
        self.sessions = {}  # key -> Session
        self.profiles = {}  # key -> what was written at keyword: profile, if there is no folder
        self.bot = None     # bot.Bot, if there is one
        self.lists = {}     # key -> {(group, id): [name, kind, data]}

    def items(self, name: str) -> dict:
        k = key(name)
        if k not in self.lists:
            self.lists[k] = {}
            if self.folder and (path := self.folder / f"{k}.json").exists():
                self.lists[k] = {(g, i): [n, kind, bytes.fromhex(d)] for g, i, n, kind, d
                                 in json.loads(path.read_text(encoding="utf-8"))}
        return self.lists[k]

    def welcome(self, name: str):
        """Give a member who never had a buddy list one with the bot in it. Whoever removes the bot does not get it back."""
        k = key(name)
        if not self.bot or k == key(self.bot.name) or k in self.lists or self.folder and (self.folder / f"{k}.json").exists():
            return
        self.lists[k] = {(0, 0): ["", GROUP, tlv(MEMBERS, b"\0\1")], (1, 0): ["Buddies", GROUP, tlv(MEMBERS, b"\0\1")],
                         (1, 1): [self.bot.name, BUDDY, b""]}
        self.save(name)

    def online(self, name: str) -> list:
        """The buddies this member can see now."""
        with self.lock:
            session = self.sessions.get(key(name))
            return session.online() if session else []

    def profile(self, name: str, reader: str) -> str:
        """A member's profile as plain text, or "" if there is none or one of the two blocks the other."""
        with self.lock:
            session = self.sessions.get(key(name))
            if self.blocks(name, reader) or self.blocks(reader, name):
                return ""
            if not session or not session.profile.get(2):
                return self.written(name)
            kind, data = session.profile.get(1, b""), session.profile.get(2, b"")
        text = data.decode("utf-16-be" if b"unicode" in kind.lower() else "latin-1", "replace")
        text = re.sub(r"(?is)<(style|title)\b.*?</\1\s*>|[\r\n]+", "", text)
        text = html.unescape(re.sub(r"<[^>]*>", "", re.sub(r"(?i)<(br|p|/p|/div)\b[^>]*>", "\n", text)))
        return re.sub(r"\n{3,}", "\n\n", text).strip()

    def written(self, name: str) -> str:
        """The profile this member wrote at keyword: profile."""
        path = self.folder and self.folder / f"{key(name)}.profile"
        if path and path.exists():
            return path.read_text(encoding="utf-8")
        return self.profiles.get(key(name), "")

    def write(self, name: str, text: str):
        text = re.sub(r"[^\n\x20-\x7e\xa0-\xff]", "", text.replace("\r\n", "\n")).strip()[:MOST_WRITTEN]
        if not self.folder:
            self.profiles[key(name)] = text
        else:
            self.folder.mkdir(mode=0o700, exist_ok=True)
            path = self.folder / f"{key(name)}.profile"
            temporary = path.with_name(path.name + ".new")
            temporary.write_text(text, encoding="utf-8")
            os.replace(temporary, path)

    def keeps(self, name: str) -> bool:
        return any(self.folder and (self.folder / f"{key(name)}.{kind}").exists() for kind in KEPT)

    def forget(self, name: str):
        for kind in KEPT:
            (self.folder / f"{key(name)}.{kind}").unlink(missing_ok=True)

    def save(self, name: str):
        if not self.folder:
            return
        self.folder.mkdir(mode=0o700, exist_ok=True)
        path = self.folder / f"{key(name)}.json"
        rows = [[g, i, n, kind, d.hex()] for (g, i), (n, kind, d) in self.items(name).items()]
        temporary = path.with_name(path.name + ".new")
        temporary.write_text(json.dumps(rows), encoding="utf-8")
        os.replace(temporary, path)

    def report(self, sender: str, about: str, comment: str) -> bool:
        """Keep a member's complaint for the server's owner, in a file beside the lists."""
        if not self.folder:
            return False
        self.folder.mkdir(mode=0o700, exist_ok=True)
        path = self.folder / REPORTS
        if path.exists() and path.stat().st_size > MAX_REPORTS:
            return False
        line = " ".join("".join(c if c.isprintable() else " " for c in part) for part in (
            time.strftime("%Y-%m-%d %H:%M"), f"{sender} reports {about[:MAX_NAME]}:", comment[:MAX_COMMENT]))
        with path.open("a", encoding="utf-8") as file:
            file.write(line.strip() + "\n")
        return True

    def denied(self, owner: str) -> set:
        """Keys of the people this member has blocked by name. AOL keeps the names when blocking is turned off."""
        with self.lock:
            return set() if self._mode(owner) == ALLOW_ALL else {key(name) for name, kind, _ in self.items(owner).values() if kind == DENY}

    def _mode(self, owner: str) -> int:
        setting = next((dict(read_tlvs(data)).get(0xCA) for _, kind, data in reversed(self.items(owner).values()) if kind == MODE), b"")
        return setting[0] if setting else NOT_DENIED

    def blocks(self, owner: str, other: str) -> bool:
        """Has ``owner`` chosen not to be reached by ``other``?"""
        names = {kind: set() for kind in (BUDDY, PERMIT, DENY)}
        for name, kind, _ in self.items(owner).values():
            if kind in names:
                names[kind].add(key(name))
        k = key(other)
        return {ALLOW_ALL: False, BLOCK_ALL: True, ONLY_PERMITTED: k not in names[PERMIT],
                ONLY_BUDDIES: k not in names[BUDDY]}.get(self._mode(owner), k in names[DENY])


class Session:
    """One messaging connection. ``send`` must queue the bytes and return at once."""

    def __init__(self, hub: Hub, name: str, send, close=lambda: None, record=lambda entry: None,
                 instant=None):
        self.instant = instant  # sealed.Instant if this member's relay locks messages
        self.hub, self.name, self.send_raw, self.close, self.record = hub, name, send, close, record
        self.buf = bytearray()
        self.seq = 0
        self.started = self.ready = False
        self.reports = 0
        self.flap(HELLO, VERSION)  # the server speaks first
        self.since = int(time.time())
        self.watching = set()  # buddies named by the client itself, not in the stored list
        self.profile = {}      # 1 profile type, 2 profile, 3 away type, 4 away message, 5 abilities

    def start(self):
        with self.hub.lock:
            self.started = True
            old = self.hub.sessions.get(key(self.name))
            if self.hub.folder and not old:
                self.hub.lists.pop(key(self.name), None)  # read it again: accounts.py may have erased it
            self.hub.welcome(self.name)
            self.hub.sessions[key(self.name)] = self
            if old:  # signed on again elsewhere
                old.leave()
            self.snac(1, 3, b"".join(struct.pack(">H", f) for f in FAMILIES))

    def leave(self):
        with self.hub.lock:
            if self.hub.sessions.get(key(self.name)) is self:
                del self.hub.sessions[key(self.name)]
                self.announce(online=False)
            self.started = self.ready = False
            while self.instant and self.instant.asked:  # these wait for this member's away message
                self.instant.asked.popitem()[1](None)
            self.flap(GOODBYE, b"")
            self.close()

    # frames

    def flap(self, channel: int, data: bytes):
        self.send_raw(struct.pack(">BBHH", FLAP, channel, self.seq, len(data)) + data)
        self.seq = (self.seq + 1) & 0xFFFF

    def snac(self, family: int, kind: int, data: bytes = b"", request: int = 0):
        self.record({"dir": "tx", "type": f"SNAC {family:02x}/{kind:02x}", "payload": f"{len(data)} bytes"})
        self.flap(SNAC, struct.pack(">HHHI", family, kind, 0, request) + data)

    def feed(self, data: bytes):
        self.buf += data
        while len(self.buf) >= 6:
            size = 6 + int.from_bytes(self.buf[4:6], "big")
            if self.buf[0] != FLAP or len(self.buf) > MAX_BUFFER + 6:
                return self.leave()
            if len(self.buf) < size:
                return None
            channel, body = self.buf[1], bytes(self.buf[6:size])
            del self.buf[:size]
            if channel == GOODBYE:
                return self.leave()
            if channel == HELLO and not self.started:
                self.start()  # it carries a ticket, not needed: this member has signed on already
            if channel == SNAC and len(body) >= 10 and self.started:
                family, kind, _, request = struct.unpack_from(">HHHI", body)
                # contents are private: only what was asked is recorded
                self.record({"dir": "rx", "type": f"SNAC {family:02x}/{kind:02x}", "payload": f"{len(body) - 10} bytes"})
                with self.hub.lock:
                    self.answer(family, kind, body[10:], request)

    def answer(self, family: int, kind: int, data: bytes, request: int):
        handler = getattr(self, f"on_{family:02x}_{kind:02x}", None)
        if not handler:
            self.record({"dir": "note", "type": "not supported", "payload": f"SNAC {family:02x}/{kind:02x}"})
            return self.snac(family, 1, struct.pack(">H", NOT_SUPPORTED), request)
        try:
            handler(data, request)
        except (IndexError, struct.error):
            self.record({"dir": "note", "type": "unreadable", "payload": f"SNAC {family:02x}/{kind:02x}"})

    # 1: general

    def on_01_17(self, data, request):  # versions
        self.snac(1, 0x18, b"".join(struct.pack(">HH", f, v) for f, v in FAMILIES.items()), request)

    def on_01_06(self, data, request):  # speed limits: one generous class for everything
        limits = struct.pack(">HIIIIIII", 1, 80, 2500, 2000, 1500, 800, 6000, 6000) + bytes(5)
        pairs = [(f, kind) for f in FAMILIES for kind in range(1, 0x20)]
        group = struct.pack(">HH", 1, len(pairs)) + b"".join(struct.pack(">HH", *pair) for pair in pairs)
        self.snac(1, 7, struct.pack(">H", 1) + limits + group, request)

    def on_01_0e(self, data, request):  # who am I
        self.snac(1, 0x0F, self.info(), request)

    def on_01_02(self, data, request):  # the client has finished setting up
        self.ready = True
        self.show_buddies(self.buddies())
        self.announce()

    def ignore(self, data, request):
        """Accepted, and nothing to answer: speed limits seen, privacy flags, idle time, keep-alive."""

    on_01_08 = on_01_14 = on_01_11 = on_01_16 = on_01_1e = ignore

    def info(self) -> bytes:
        tlvs = [tlv(1, struct.pack(">H", MEMBER | (AWAY if self.profile.get(4) else 0))),
                tlv(0x0F, struct.pack(">I", int(time.time()) - self.since)), tlv(3, struct.pack(">I", self.since))]
        if self.profile.get(5):
            tlvs.append(tlv(0x0D, self.profile[5]))
        return text(self.name) + struct.pack(">HH", 0, len(tlvs)) + b"".join(tlvs)

    # 2: profiles and away messages

    def on_02_02(self, data, request):
        self.snac(2, 3, tlv(1, struct.pack(">H", MAX_PROFILE)) + tlv(2, struct.pack(">H", 32)), request)

    def on_02_04(self, data, request):
        away = bool(self.profile.get(4))
        for kind, value in read_tlvs(data):
            self.profile[kind] = value[:MAX_PROFILE]
        if self.ready and bool(self.profile.get(4)) != away:
            self.announce()

    def on_02_05(self, data, request):
        self.profile_of(struct.unpack_from(">H", data)[0], read_names(data[2:])[0], request)

    def on_02_15(self, data, request):  # the same, with a set of flags
        flags = struct.unpack_from(">I", data)[0]
        self.profile_of(3 if flags & 2 else 1, read_names(data[4:])[0], request)

    def profile_of(self, wanted: int, name: str, request: int):
        other = self.reach(name)
        if not other:
            return self.snac(2, 1, struct.pack(">H", NOT_ONLINE), request)
        if wanted == 3 and other.profile.get(4):
            return self.away_of(other, request)
        parts = b"".join(tlv(k, other.profile[k]) for k in (1, 2) if wanted != 3 and other.profile.get(k))
        self.snac(2, 6, other.info() + parts, request)

    def away_of(self, other, request: int):
        """Show somebody's away message. If their relay keeps it, it has to lock it first."""
        opens, kind, message = bool(self.instant and self.instant.aways), other.profile.get(3, PLAIN), other.profile[4]
        if not (other.instant and other.instant.aways):
            if opens:  # the relay shows nothing readable that lacks this
                shown = message.decode("utf-16-be" if b"unicode" in kind.lower() else "latin-1", "replace")
                kind, message = PLAIN, (NOT_LOCKED + shown).encode("latin-1", "xmlcharrefreplace")
            return self.snac(2, 6, other.info() + tlv(3, kind) + tlv(4, message), request)

        def done(locked: bytes | None):
            if self.hub.sessions.get(key(self.name)) is not self:
                return
            if self.reach(other.name) is not other:
                return self.snac(2, 1, struct.pack(">H", NOT_ONLINE), request)
            if locked:
                self.instant.give(locked)
                size = len(locked) - LOCKED_AWAY
                return self.snac(2, 6, other.info() + tlv(3, kind) + tlv(4, bytes(size)), request)
            message = bytes(len(FOR_BUDDIES)) if opens else FOR_BUDDIES.encode()  # blank: the relay writes it itself
            self.snac(2, 6, other.info() + tlv(3, PLAIN) + tlv(4, message), request)

        if not opens:
            return done(None)
        other.instant.ask_away(struct.pack(">I", request) + bytes(4), key(self.name), self.instant.public(), done)

    # 3: who is online

    def on_03_02(self, data, request):
        self.snac(3, 3, tlv(1, struct.pack(">H", MAX_ITEMS)) + tlv(2, struct.pack(">H", MAX_ITEMS)), request)

    def on_03_04(self, data, request):
        new = {key(n) for n in read_names(data)[:MAX_ITEMS - len(self.watching)]}
        self.watching |= new
        if self.ready:
            self.show_buddies(new)

    def on_03_05(self, data, request):
        self.watching -= {key(n) for n in read_names(data)}

    def buddies(self) -> set:
        return self.watching | {key(n) for n, kind, _ in self.hub.items(self.name).values() if kind == BUDDY}

    def reach(self, name: str):
        """The other member's session, unless offline or one of the two blocks the other."""
        other = self.hub.sessions.get(key(name))
        if not other or not other.ready or self.hub.blocks(other.name, self.name) or self.hub.blocks(self.name, name):
            return None
        return other

    def online(self) -> list:
        return sorted((other.name for n in self.buddies() if (other := self.reach(n))), key=str.lower)

    def show_buddies(self, names):
        for name in names:
            if other := self.reach(name):
                self.snac(3, 0x0B, other.info())

    def announce(self, online: bool = True):
        """Tell everyone who has this member on their list."""
        for other in list(self.hub.sessions.values()):
            if other is not self and other.ready and key(self.name) in other.buddies():
                if not online or not other.reach(self.name):
                    other.snac(3, 0x0C, text(self.name) + struct.pack(">HH", 0, 0))
                else:
                    other.snac(3, 0x0B, self.info())

    # 4: messages

    def on_04_04(self, data, request):
        self.snac(4, 5, struct.pack(">HIHHHI", 0, 0x0B, MAX_MESSAGE, 999, 999, 0), request)

    on_04_02 = ignore  # message settings

    def on_04_12(self, data, request):  # the Notify AOL button; the message itself is not part of it
        name = read_names(data[:1 + data[0]])[0]
        size = struct.unpack_from(">H", data, 1 + data[0])[0]
        comment = data[3 + data[0]:3 + data[0] + size].decode("latin-1")
        if self.reports >= 10 or not self.hub.report(self.name, name, comment):
            return self.snac(4, 1, struct.pack(">H", NOT_SENT), request)
        self.reports += 1
        self.snac(4, 0x13, b"", request)

    def on_04_06(self, data, request):
        cookie, channel = data[:8], struct.unpack_from(">H", data, 8)[0]
        name = read_names(data[10:11 + data[10]])[0]
        parts = read_tlvs(data[11 + data[10]:])
        if len(data) > MAX_MESSAGE:
            return self.snac(4, 1, struct.pack(">H", TOO_LONG), request)
        locked = None
        if self.instant:  # the words are blank here
            locked = self.instant.waiting.pop(cookie, "It was not encrypted.")
            if isinstance(locked, str) or locked[0] != key(name):
                self.instant.tell(locked if isinstance(locked, str) else "It was locked for somebody else.")
                return self.snac(4, 1, struct.pack(">H", NOT_SENT), request)
        other = self.reach(name)
        if not other:
            return self.snac(4, 1, struct.pack(">H", NOT_ONLINE), request)
        if locked and other.instant:
            other.instant.give(locked[1])
        elif locked or other.instant:  # one side has no relay
            if channel != 1:
                return self.snac(4, 1, struct.pack(">H", NOT_SUPPORTED), request)
            shown = LOCKED if locked else NOT_LOCKED + read_words(dict(parts).get(2, b""))
            parts = [(2, words(shown))] + [part for part in parts if part[0] != 2]  # the relay expects this one first
        passed = b"".join(tlv(k, v) for k, v in parts if k not in (3, 6))  # 3 asks for a receipt, 6 to store it
        other.snac(4, 7, cookie + struct.pack(">H", channel) + self.info() + passed)
        if any(k == 3 for k, _ in parts):
            self.snac(4, 0x0C, cookie + struct.pack(">H", channel) + text(name), request)

    def on_04_14(self, data, request):  # "is typing"
        head, name, event = data[:10], read_names(data[10:11 + data[10]])[0], data[11 + data[10]:]
        if other := self.reach(name):
            other.snac(4, 0x14, head + text(self.name) + event)

    def on_04_08(self, data, request):  # warnings are not offered
        self.snac(4, 1, struct.pack(">H", NOT_SUPPORTED), request)

    # 9: privacy, for clients that do not keep it in the stored list

    def on_09_02(self, data, request):
        self.snac(9, 3, tlv(1, struct.pack(">H", MAX_ITEMS)) + tlv(2, struct.pack(">H", MAX_ITEMS)), request)

    # 0x13: the stored buddy list

    def on_13_02(self, data, request):
        limits = {4: [MAX_ITEMS] * 20, 2: [254], 3: [508], 5: [0], 6: [97], 7: [200], 8: [10]}
        self.snac(0x13, 3, b"".join(tlv(k, struct.pack(f">{len(v)}H", *v)) for k, v in limits.items()), request)

    def on_13_04(self, data, request):
        items = self.hub.items(self.name)
        rows = b"".join(struct.pack(">H", len(n.encode("latin-1"))) + n.encode("latin-1")
                        + struct.pack(">HHHH", g, i, kind, len(d)) + d for (g, i), (n, kind, d) in items.items())
        self.snac(0x13, 6, struct.pack(">BH", 0, len(items)) + rows + struct.pack(">I", int(time.time())), request)

    on_13_05 = on_13_04  # "only if changed": sending it always is allowed
    on_13_07 = on_13_11 = on_13_12 = ignore  # list in use; start and end of a group of changes

    def on_13_08(self, data, request):
        self.change(data, request, "add")

    def on_13_09(self, data, request):
        self.change(data, request, "update")

    def on_13_0a(self, data, request):
        self.change(data, request, "remove")

    def change(self, data: bytes, request: int, action: str):
        items, results, i = self.hub.items(self.name), b"", 0
        before = self.buddies()
        shown = {n for n in before if self.reach(n)}
        seen_by = {k for k, s in self.hub.sessions.items() if s.reach(self.name)}
        while i < len(data):
            size = struct.unpack_from(">H", data, i)[0]
            name = data[i + 2:i + 2 + size].decode("latin-1")
            group, number, kind, length = struct.unpack_from(">HHHH", data, i + 2 + size)
            value = data[i + 10 + size:i + 10 + size + length]
            i += 10 + size + length
            place, exists = (group, number), (group, number) in items
            if exists == (action == "add"):
                results += struct.pack(">H", 3 if exists else 2)  # already there / not there
                continue
            if action != "remove" and (len(items) >= MAX_ITEMS and not exists or len(value) > MAX_ITEM or size > 97):
                results += struct.pack(">H", 0x0C)  # list full
                continue
            if action == "remove":
                del items[place]
            else:
                items[place] = [name, kind, value]
            results += struct.pack(">H", 0)
        self.hub.save(self.name)
        self.snac(0x13, 0x0E, results, request)
        if self.ready:
            self.refresh(shown, seen_by)

    def refresh(self, shown: set, seen_by: set):
        """After a change: show new buddies, hide newly blocked ones, on both sides."""
        now = {n for n in self.buddies() if self.reach(n)}
        self.show_buddies(now - shown)
        for name in (shown - now) & self.buddies():
            self.snac(3, 0x0C, text(name) + struct.pack(">HH", 0, 0))
        for k, other in self.hub.sessions.items():
            if other is not self and other.ready and key(self.name) in other.buddies():
                visible = bool(other.reach(self.name))
                if visible != (k in seen_by):
                    other.snac(3, 0x0B if visible else 0x0C,
                               self.info() if visible else text(self.name) + struct.pack(">HH", 0, 0))
