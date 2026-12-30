"""Mail between members of this server, kept in mail.db.

AOL's own windows do the work: its mail module (MIP.TOL) fills the mailbox from the
atoms of group 9 and opens messages from those of group 17. Mail to and from
the internet, if the owner of the server wants it: internet.py. Messages that a member's relay has locked are kept as they are (sealed.py).
"""
import sqlite3
import threading
import time
import zlib
from dataclasses import dataclass
from pathlib import Path

import fdo
import files
import language
import sealed
from accounts import key
from language import tr

FILE = Path(__file__).with_name("mail.db")
# requests from AOL
LISTS = {b"m7": "new", b"m9": "old", b"m8": "sent"}
OPEN_MAILBOX = (17, 29)  # 1D new, 1E old, 1F sent
WRITE_MAIL = (17, 54)  # a new mail, as "Write Mail" in AOL's menu
OPEN, CHANGE, SEND, STATUS, UNSEND = b"m3", b"m2", b"mN", b"oS", b"oR"
# mailbox atoms
LIST, LIST_END, ROW, ROW_END, ROW_ID = (9, 3), (9, 4), (9, 5), (9, 6), (9, 10)
ROW_FLAGS, ROW_TEXT, ROW_TAB, ROW_DATE = (9, 27), (9, 34), (9, 35), (9, 36)
# message atoms
START, END, DONE, PROBLEM, FAILED = (17, 0), (17, 2), (17, 4), (17, 5), (17, 6)
ADDRESS, SUBJECT, BODY, ID, SENDER, DATE = (17, 9), (17, 10), (17, 11), (17, 14), (17, 15), (17, 16)
KIND, WHICH, WHAT = (17, 19), (17, 43), (17, 44)
ATTACHED, ATTACHED_END = (17, 7), (17, 8)  # around what is said about an attached file
ATTACHED_KIND, FILE_NAME, FILE_SIZE = (17, 20), (17, 21), (17, 22)
A_FILE = b"\0\1"  # the kind; without it AOL ignores the file
RECEIPT = (17, 26)  # the writer wants to know when it is read
HAS_FILE = 1  # row flag. 2 would be a picture in the text
TYPE = (0, 22)  # the kind of data in the next atom
LARGE, LARGE_PART, LARGE_END = fdo.LARGE, fdo.LARGE_PART, fdo.LARGE_END
TEXT, PACKED_TEXT = b"\x40\0", b"\x44\0"
TO, CC, BCC = 0, 1, 2

PLAY = (13, 15)  # one of AOL's own sounds, by name
ABOUT = (0, 14)  # the message that STATUS and UNSEND ask about
MAIN_WINDOW, NEW_MAIL, NO_NEW_MAIL = b"\1", b"\x80", b"\x81"  # AOL's own actions: "You've Got Mail"

KEEP_NEW, READ, DELETE, DELETE_SENT = 2, 3, 4, 6  # what CHANGE asks for

DAY_ONLY = b"\x10"  # shown in front of a date: leave out the time of day

MAX_BODY = 256 * 1024
MAX_UPLOAD = 2 * MAX_BODY  # of one message, before unpacking
MAX_PEOPLE = 50
MAX_BOX = 500       # messages in one member's mailbox, all lists together
MAX_FILES = 100 << 20  # bytes of all files a member has sent and somebody still has
ROBOT = "AOL"  # signs return receipts
CHUNK = 200


MAX_REFUSED, MAX_REFUSED_NAME = 200, 100


class Refused(Exception):
    """A message that cannot be sent; the text is shown to its writer."""


@dataclass
class File:
    """One attached to a message. If the relay locked it, name and data are unreadable here and there is a tag."""
    name: bytes
    data: bytes = b""
    tag: bytes = b""
    size: int = 0
    tags: dict = None  # one for each member who can open it; older relays make only ``tag``


class Draft:
    """Collects one outgoing message, which arrives in several requests."""

    def __init__(self):
        self.people = {TO: [], CC: [], BCC: []}
        self.subject = ""
        self.body = b""
        self.finished = self.has_file = self.receipt = False
        self.file_name = b""
        self._kind, self._type, self._large, self._size = TO, b"", None, 0

    def add(self, stream: bytes):
        self._size += len(stream)
        if self._size > MAX_UPLOAD:
            raise Refused("This message is too long.")
        try:
            atoms = fdo.decode(stream)
        except ValueError:
            raise Refused("This message could not be read.") from None
        for kind, data in atoms:
            if kind == LARGE:
                self._large, self._type = [tuple(data[:2]), b"", self._type], b""
            elif kind in (LARGE_PART, LARGE_END) and self._large:
                self._large[1] += data
                if kind == LARGE_END:
                    (whole, value, self._type), self._large = self._large, None
                    self._atom(whole, value)
            else:
                self._atom(kind, data)

    def outside(self, subject: bytes, file_name: bytes, text: bytes):
        """The relay took these out, and gives them back because the mail goes to the internet."""
        if any("@" not in name for people in self.people.values() for name in people):
            raise Refused("Not sent. Send mail to members and to the internet separately.")
        if len(text) > MAX_BODY:
            raise Refused("This message is too long.")
        self.subject, self.body = _line(subject)[:200], text
        self.file_name = plain_name(file_name) if self.has_file else b""

    def _atom(self, kind: tuple, data: bytes):
        if kind == TYPE:
            self._type = data
            return
        if kind == KIND:
            self._kind = int.from_bytes(data, "big")
        elif kind == ADDRESS and self._kind in self.people:
            self.people[self._kind].append(_line(data))
        elif kind == SUBJECT:
            self.subject = _line(data)[:200]
        elif kind == BODY:
            self.body += _unpack(data) if self._type[:1] == PACKED_TEXT[:1] else data
            if len(self.body) > MAX_BODY:
                raise Refused("This message is too long.")
        elif kind == ATTACHED:
            self.has_file = True
        elif kind == FILE_NAME:
            self.file_name = plain_name(data)
        elif kind == RECEIPT:
            self.receipt = any(data)
        elif kind == END:
            self.finished = True
        self._type = b""


def plain_name(data: bytes) -> bytes:
    """Only a name, whatever folder or odd characters came with it."""
    name = _line(data.replace(b"/", b"\\").split(b"\\")[-1])
    return bytes(c if 32 <= c != 127 and c not in b'"*:<>?|' else 95 for c in name.encode("latin-1"))[-100:] or b"file"


def _line(data: bytes) -> str:
    return " ".join(data.decode("latin-1").replace("\0", " ").split())


def _unpack(data: bytes) -> bytes:
    unpacker = zlib.decompressobj()
    try:
        text = unpacker.decompress(data, MAX_BODY + 1)
    except zlib.error:
        raise Refused("This message could not be read.") from None
    return text


class Mail:
    """Everyone's mailboxes. Used by the threads of all connections."""

    def __init__(self, path=":memory:"):
        self.lock = threading.Lock()
        self.internet = None  # internet.Internet, if mail can leave this server
        self.online = {}  # account key -> function that sends a request to that member's AOL
        self.languages = {}  # account key -> the language that member's AOL had last
        if path != ":memory:":
            Path(path).touch(mode=0o600)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript("""
            create table if not exists message (id integer primary key autoincrement, sender text, recipients text,
                                                copies text, subject text, sent integer, body blob);
            create table if not exists box (owner text, message integer, list text, read integer default 0,
                                            primary key (owner, message, list));
            create table if not exists member_key (owner text primary key, key blob);
            create table if not exists sealed (message integer primary key, head blob, sender_key blob);
            create table if not exists lock (message integer, owner text, box blob, primary key (message, owner));
            create table if not exists file (message integer primary key, name blob, size integer, data blob, tag blob);
            create table if not exists file_tag (message integer, owner text, tag blob, primary key (message, owner));
            create table if not exists refused (owner text, sender text, primary key (owner, sender));
            create table if not exists receipt (message integer, owner text, primary key (message, owner));
            create trigger if not exists detach after delete on message begin
                delete from file where message = old.id;
                delete from receipt where message = old.id;
            end;
            create trigger if not exists unseal after delete on message begin
                delete from sealed where message = old.id;
                delete from lock where message = old.id;
            end;
            create trigger if not exists untag after delete on message begin
                delete from file_tag where message = old.id;
            end;
        """)

    def __del__(self):
        self.db.close()

    def keeps(self, owner: str) -> bool:
        with self.lock:
            return any(self.db.execute(f"select 1 from {table} where owner=? limit 1", (key(owner),)).fetchone() for table in ("box", "member_key", "refused"))

    def forget(self, owner: str):
        """Erase a mailbox. What this member sent stays in the mailboxes of others."""
        with self.lock, self.db:
            for table in ("box", "member_key", "lock", "file_tag", "receipt", "refused"):
                self.db.execute(f"delete from {table} where owner=?", (key(owner),))
            self.db.execute("delete from message where id not in (select message from box)")

    def refused(self, owner: str) -> list:
        """The screen names, addresses and @domains this member wants no mail from."""
        with self.lock:
            return [row[0] for row in self.db.execute("select sender from refused where owner=? order by sender", (key(owner),))]

    def refuse(self, owner: str, sender: str, on: bool = True):
        sender = key(sender)[:MAX_REFUSED_NAME]
        if on and (not sender.strip("@") or len(self.refused(owner)) >= MAX_REFUSED):
            return
        with self.lock, self.db:
            self.db.execute("insert or ignore into refused values (?,?)" if on else "delete from refused where owner=? and sender=?", (key(owner), sender))

    def refuses(self, owner: str, sender: str) -> bool:
        """``sender`` is a screen name, or an address on the internet."""
        sender = key(sender)
        return bool({sender, *(["@" + sender.rpartition("@")[2]] if "@" in sender else [])} & set(self.refused(owner)))

    def set_key(self, owner: str, public: bytes):
        with self.lock, self.db:
            self.db.execute("replace into member_key values (?,?)", (key(owner), public))

    def get_key(self, owner: str):
        with self.lock:
            found = self.db.execute("select key from member_key where owner=?", (key(owner),)).fetchone()
        return found and found[0]

    def locks(self, owner: str) -> dict:
        """What this member needs to open locked messages: {number: head and box}."""
        with self.lock:
            return {n: head + box for n, head, box in self.db.execute(
                "select sealed.message, head, lock.box from sealed join lock on lock.message = sealed.message where owner=?", (key(owner),))}

    def file(self, owner: str, number: int, whole: bool = False):
        """What is attached to a message of this member, or None. ``whole`` includes the data."""
        with self.lock:
            found = self.db.execute(f"select name, {'data' if whole else 'null'},"
                                    " coalesce((select tag from file_tag t where t.message = file.message and t.owner = box.owner), tag), size from file join box using (message)"
                                    " where owner=? and message=?", (key(owner), number)).fetchone()
        return found and File(*found)

    def sender_key(self, number: int):
        """The key of whoever wrote a locked message, or None if it is not locked."""
        with self.lock:
            found = self.db.execute("select sender_key from sealed where message=?", (number,)).fetchone()
        return found and found[0]

    def receivers(self, sender: str, draft: Draft, members: dict, locked: sealed.Sealed = None) -> list:
        """The keys of those who get this message, or Refused. ``members`` maps account keys to screen names."""
        wanted = [name for people in draft.people.values() for name in people]
        if not wanted:
            raise Refused("Enter the screen name of someone to send this to.")
        if len(wanted) > MAX_PEOPLE:
            raise Refused(f"A message can go to at most {MAX_PEOPLE} people.")
        outside = [name for name in wanted if "@" in name]
        if outside and not self.internet:
            raise Refused("Not sent. This server has no mail to the internet. Enter screen names of members.")
        if outside and locked:
            raise Refused("Not sent. Mail to the internet cannot be encrypted.")
        if outside:
            self.internet.check(sender, list(dict.fromkeys(outside)))
        wanted = [name for name in wanted if "@" not in name]
        unknown = [name for name in wanted if key(name) not in members]
        if unknown:
            raise Refused("Not sent. There is no member here called " + ", ".join(unknown)[:200] + ".")
        receivers = list(dict.fromkeys(key(name) for name in wanted))
        if locked and (not (own_key := self.get_key(sender)) or set(locked.boxes) != {*receivers, key(sender)}):
            raise Refused("Not sent. The encrypted message is not complete. Please try again.")
        if closed := [members[k] for k in receivers if k != key(sender) and self.refuses(k, sender)]:
            raise Refused("Not sent. " + ", ".join(closed)[:200] + " does not accept mail from you.")
        with self.lock:
            for owner in dict.fromkeys([*receivers, key(sender)]):
                if self.db.execute("select count(*) from box where owner=?", (owner,)).fetchone()[0] >= MAX_BOX:
                    raise Refused(f"Not sent. The mailbox of {members.get(owner, sender)} is full.")
        return receivers

    def room_for(self, sender: str, size: int):
        """Raises Refused if a file of this size cannot be attached."""
        if not size:
            raise Refused("Not sent. The attached file is empty.")
        if size > files.MAX_FILE:
            raise Refused(f"Not sent. An attached file can have at most {files.MAX_FILE >> 20} MB.")
        with self.lock:
            used = self.db.execute("select total(size) from file join message on id = message where sender=?", (sender,)).fetchone()[0]
        if used + size > MAX_FILES:
            raise Refused(f"Not sent. The files in mail you have sent take up {MAX_FILES >> 20} MB already. Some have to be deleted first.")

    def send(self, sender: str, draft: Draft, members: dict, locked: sealed.Sealed = None, file: File = None) -> list:
        """Deliver a message. Returns the receivers' keys."""
        receivers = self.receivers(sender, draft, members, locked)
        if draft.has_file and not file:
            raise Refused("Not sent. The attached file did not arrive. Please try again.")
        if file:
            self.room_for(sender, len(file.data))
        shown = [", ".join(n if "@" in n else members[key(n)] for n in draft.people[kind]) for kind in (TO, CC)]
        if outside := list(dict.fromkeys(n for people in draft.people.values() for n in people if "@" in n)):
            self.internet.send(sender, outside, draft, file)
        own_key = self.get_key(sender)
        with self.lock, self.db:
            message = self.db.execute("insert into message (sender, recipients, copies, subject, sent, body) values (?,?,?,?,?,?)",
                                      (sender, *shown, sealed.SUBJECT if locked else draft.subject, now(),
                                       locked.text if locked else draft.body)).lastrowid
            if locked:
                self.db.execute("insert into sealed values (?,?,?)", (message, locked.head, own_key))
                self.db.executemany("insert into lock values (?,?,?)", [(message, owner, box) for owner, box in locked.boxes.items()])
            if file:
                self.db.execute("insert into file values (?,?,?,?,?)", (message, file.name, len(file.data), file.data, file.tag))
                self.db.executemany("insert into file_tag values (?,?,?)", [(message, owner, tag) for owner, tag in (file.tags or {}).items()])
            if draft.receipt:
                self.db.executemany("insert into receipt values (?,?)", [(message, owner) for owner in receivers if owner != key(sender)])
            self.db.executemany("insert into box (owner, message, list) values (?,?,?)",
                                [(owner, message, "new") for owner in receivers] + [(key(sender), message, "sent")])
        for owner in receivers:
            if tell := self.online.get(owner):
                tell(b"aT" + notice(True))
        return receivers

    def join(self, owner: str, tell, speaks: str = language.ENGLISH):
        self.online[key(owner)], self.languages[key(owner)] = tell, speaks

    def leave(self, owner: str, tell):
        """As on AOL, mail that was read moves to Old Mail at the end of a visit."""
        if self.online.get(key(owner)) == tell:  # not if the same member signed on again elsewhere
            del self.online[key(owner)]
        with self.lock, self.db:
            self.db.execute("update or replace box set list='old' where owner=? and list='new' and read>0", (key(owner),))

    def lower_flag(self, owner: str):
        """Once nothing in this member's mailbox is unread."""
        tell = self.online.get(key(owner))
        if tell and not self.unread(owner):
            tell(b"aT" + notice(False))

    def unread(self, owner: str) -> bool:
        with self.lock:
            return bool(self.db.execute("select 1 from box where owner=? and list='new' and read=0", (key(owner),)).fetchone())

    def status(self, owner: str, number: int, members: dict) -> str:
        """Who has read a message. Only its writer learns about hidden copies."""
        with self.lock:
            found = self.db.execute("select sender, recipients, copies from box join message on id = message"
                                    " where owner=? and message=?", (key(owner), number)).fetchone()
            seen = dict(self.db.execute("select owner, read from box where message=? and list!='sent'", (number,)))
        if not found:
            return tr("This message is no longer there.")
        people = [key(name) for names in found[1:] for name in names.split(", ") if name and "@" not in name]
        outside = [name for names in found[1:] for name in names.split(", ") if "@" in name]
        if key(found[0]) == key(owner):
            people += seen
        lines = []
        for who in dict.fromkeys(people):
            when = tr("Deleted") if who not in seen else tr("Not yet read")
            if seen.get(who):
                when = tr("Read on {day}", day=_day(seen[who]))
            lines.append(f"{members.get(who, who)}: {when}")
        lines += [f"{name}: {tr('On the internet, so not known')}" for name in dict.fromkeys(outside)]
        return "\n".join(lines)

    def unsend(self, owner: str, number: int) -> str:
        """Take a message back while nobody has read it. Returns what to tell its writer."""
        with self.lock, self.db:
            if not self.db.execute("select 1 from box where owner=? and message=? and list='sent'", (key(owner), number)).fetchone():
                return tr("Only mail that you sent can be taken back.")
            if "@" in "".join(self.db.execute("select recipients, copies from message where id=?", (number,)).fetchone()):
                return tr("Mail to the internet cannot be taken back.")
            people = self.db.execute("select owner, read from box where message=? and list!='sent'", (number,)).fetchall()
            if not people or any(read for _, read in people):
                return tr("This message can no longer be taken back, because it has been read or deleted.")
            self.db.execute("delete from box where message=?", (number,))
            self.db.execute("delete from message where id=?", (number,))
        for who, _ in people:
            self.lower_flag(who)
        return tr("The message was taken back. It is gone the next time you open your mailbox.")

    def rows(self, owner: str, name: str) -> list:
        """[(number, date, sender or receivers, subject, read, has a file)], newest first."""
        with self.lock:
            return self.db.execute(
                f"select id, sent, {'recipients' if name == 'sent' else 'sender'}, subject, read,"
                " exists (select 1 from file where file.message = id) from box join message on id = message where owner=? and list=? order by id desc", (key(owner), name)).fetchall()

    def open(self, owner: str, number: int):
        """(sender, to, copies, subject, date, body), or None if this member has no such message."""
        with self.lock, self.db:
            found = self.db.execute("select sender, recipients, copies, subject, sent, body from box join message on id = message"
                                    " where owner=? and message=?", (key(owner), number)).fetchone()
            if found:
                self.db.execute("update box set read=? where owner=? and message=? and list='new' and read=0", (now(), key(owner), number))
        if found:
            self._receipt(owner, number, found[0], found[4])
        return found

    def _receipt(self, owner: str, number: int, writer: str, sent: int):
        """Tell the writer that a message was read, once, if that was asked for."""
        with self.lock, self.db:
            if not self.db.execute("delete from receipt where message=? and owner=?", (number, key(owner))).rowcount:
                return
        with language.speaking(self.languages.get(key(writer), language.ENGLISH)):
            text = tr("{name} read the mail that you sent on {sent}. It was read on {read}.", name=owner, sent=_day(sent), read=_day(now()))
            self.deliver(writer, ROBOT, tr("Return Receipt"), text.encode("latin-1", "replace"))

    def has_room(self, owner: str) -> bool:
        with self.lock:
            return self.db.execute("select count(*) from box where owner=?", (key(owner),)).fetchone()[0] < MAX_BOX

    def deliver(self, owner: str, sender: str, subject: str, body: bytes, file: File = None):
        """Put a message that no member wrote into a mailbox."""
        if not self.has_room(owner):
            return
        with self.lock, self.db:
            message = self.db.execute("insert into message (sender, recipients, copies, subject, sent, body) values (?,?,'',?,?,?)",
                                      (sender, owner, subject, now(), body)).lastrowid
            if file:
                self.db.execute("insert into file values (?,?,?,?,?)", (message, file.name, len(file.data), file.data, b""))
            self.db.execute("insert into box (owner, message, list) values (?,?,'new')", (key(owner), message))
        if tell := self.online.get(key(owner)):
            tell(b"aT" + notice(True))

    def change(self, owner: str, number: int, what: int):
        """Do what a button of the mailbox asks for. Returns False if that is not known."""
        with self.lock, self.db:
            where = (key(owner), number)
            if what == KEEP_NEW:
                self.db.execute("update or replace box set read=0, list='new' where owner=? and message=? and list!='sent'", where)
            elif what == READ:
                self.db.execute("update box set read=? where owner=? and message=? and list='new' and read=0", (now(), *where))
            elif what == DELETE:
                self.db.execute("delete from box where owner=? and message=? and list!='sent'", where)
            elif what == DELETE_SENT:
                self.db.execute("delete from box where owner=? and message=? and list='sent'", where)
            else:
                return False
            self.db.execute("delete from message where id=? and id not in (select message from box)", (number,))
            return True


def now() -> int:
    return int(time.time())


def _day(when: int) -> str:
    return language.moment(when)


def notice(unread: bool) -> bytes:
    atoms = [fdo.atom((1, 9), MAIN_WINDOW), fdo.atom((2, 1), NEW_MAIL if unread else NO_NEW_MAIL)]
    return fdo.stream(*atoms, *([fdo.atom(PLAY, b"You've Got Mail")] if unread else []))


def mailbox(rows: list, marked=()) -> bytes:
    """The answer to a request for one of the three lists. The relay fills in the subjects of ``marked`` messages."""
    a = fdo.atom
    atoms = [a(LIST)]
    for number, sent, who, subject, _, has_file in rows:
        atoms += [a(ROW, b"\0"), a(ROW_ID, number.to_bytes(4, "big")), a(ROW_FLAGS, bytes([HAS_FILE * has_file])),
                  a(ROW_DATE, DAY_ONLY + _date(sent)), a(ROW_TAB), a(ROW_TEXT, _bytes(who[:60]) + b"\0"), a(ROW_TAB),
                  a(ROW_TEXT, sealed.mark(number) if number in marked else _bytes(subject[:100]) + b"\0"), a(ROW_END)]
    return fdo.stream(*atoms, a(LIST_END), a(fdo.WAIT_OFF))


def message(number: int, found: tuple, marked: bool = False, file: File = None) -> bytes:
    """Opens a message. The relay fills in the subject, text and file name of a ``marked`` one."""
    sender, to, copies, subject, sent, body = found
    a = fdo.atom
    atoms = [a(START, bytes(4)), a(ID, number.to_bytes(4, "big")), a(DATE, _date(sent)),
             a(SENDER, _bytes(sender) + b"\0")]
    for kind, names in ((TO, to), (CC, copies)):
        if names:
            atoms.append(a(KIND, bytes([0, kind])))
            atoms += [a(ADDRESS, _bytes(name) + b"\0") for name in names.split(", ")]
    atoms.append(a(SUBJECT, sealed.mark(number) if marked else _bytes(subject or tr("(No Subject)")) + b"\0"))
    if file:  # before the text, because AOL draws the top of its window when that begins
        atoms += [a(ATTACHED), a(ATTACHED_KIND, A_FILE), a(FILE_NAME, sealed.mark(number) if marked else file.name + b"\0"),
                  a(FILE_SIZE, file.size.to_bytes(4, "big")), a(ATTACHED_END)]
    for piece in sealed.marks(number, body) if marked else [body[i:i + CHUNK] for i in range(0, len(body), CHUNK)]:
        atoms += [a(TYPE, TEXT), a(BODY, piece)]
    return fdo.stream(*atoms, a(END), a(fdo.WAIT_OFF))


def sent() -> bytes:
    return fdo.stream(fdo.atom(DONE), fdo.atom(fdo.WAIT_OFF))


def not_sent(reason: str) -> bytes:
    return fdo.stream(fdo.atom(PROBLEM, b"\1" + _bytes(language.told(reason)) + b"\0"), fdo.atom(FAILED), fdo.atom(fdo.WAIT_OFF))


def _date(when: int) -> bytes:
    """AOL counts seconds from 1980, in UTC, and shows them in the time zone of the computer."""
    return max(when - 315532800, 0).to_bytes(4, "big")


def _bytes(text: str) -> bytes:
    return text.encode("latin-1", "replace")
