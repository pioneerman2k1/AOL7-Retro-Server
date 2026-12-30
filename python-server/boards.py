"""Message boards: topics and messages that stay until somebody deletes them, kept in boards.db.

    python boards.py list               every topic with its number
    python boards.py show TOPIC         the messages of a topic with their numbers
    python boards.py remove MESSAGE     delete one message
    python boards.py remove-topic TOPIC delete a topic with all its messages
    python boards.py picture MESSAGE    save the picture of a message here, to look at it
    python boards.py remove-picture MESSAGE

These work while the server is running. The boards themselves are listed in boards.txt.

AOL has windows of its own for this (forms 2000bd, 200726, 200065), but they need pieces that only AOL's servers
had, so the ones here are the server's, with the same words. No source was found that shows a poll or a picture on a
board of AOL 7.0, and its form for a message has only a subject and a text: both are this server's own additions.
"""
import argparse
import datetime
import html
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import NamedTuple

import fdo
import language
import layout
import sites
import windows
from language import several, tr
from accounts import key

FILE = Path(__file__).with_name("boards.db")
LIST = Path(__file__).with_name("boards.txt")
MAX_TITLE, MAX_TEXT = 60, 2000  # characters
PER_PAGE = 25                   # topics in one window
MOST_AT_ONCE, WINDOW = 10, 600  # messages a member can write in so many seconds
MOST_IN_TOPIC, MOST_PER_MEMBER = 500, 2000
MOST_CHOICES, MAX_CHOICE = 8, 40  # of a poll
MAX_PICTURE, MAX_SIDE, MOST_PICTURES = 200 * 1024, 1600, 30  # bytes, pixels, and pictures of one member
BOARD, POST, OPEN = b"zB", b"zW", b"zD"  # our own tokens: a button or line of these windows, "Post", and a button that opens the chosen line
BOARDS, TOPICS, READ, MESSAGE, WRITE, REPLY, DELETE, DELETE_NOW, FIND_NEW, MARK_READ, POLL, PICTURE = range(12)  # what BOARD asks for
VOTE = 20                       # and the choice, from 0
PAGED = (BOARDS, TOPICS, WRITE, FIND_NEW, MARK_READ, POLL)  # these have the number of a board and a page, the others that of a topic or message
LAST_PAGE = 255
TITLE_TAG, TEXT_TAG, CHOICES_TAG = b"\2\0", b"\2\1", b"\2\2"
LIST_TAG = b"\1"
COLUMN_AT = b"\x32"               # where the second column of a list starts, in characters
MAX_SHOWN = 64                   # characters of a line in a list
PAPER, VIOLET = "e8ecd8", "6666cc"
BUTTON, SMALL_BUTTON = (VIOLET, "ffffff", "9999ff", windows.BOLD), (VIOLET, "ffffff", "9999ff", windows.SMALL)
HELP = windows.OPEN_PAGE + windows.number("help").to_bytes(2, "big")
KEPT = "Members and the server's owner can read it until it is deleted."


class Refused(Exception):
    """A message that cannot be posted; the text is shown to its writer."""


class Board(NamedTuple):
    key: str
    title: str
    about: str


class Topic(NamedTuple):
    number: int
    title: str
    board: str
    messages: int
    new: int
    last: int      # number of the newest message
    name: str      # who wrote that, and when
    written: int


class Message(NamedTuple):
    number: int
    topic: int
    title: str     # of the topic
    board: str
    owner: str     # key of the writer
    name: str
    written: int
    text: str
    poll: str      # its choices, one on each line
    picture: bool


class Boards:
    """Used by the threads of all connections. ``hidden``: keys of members whose messages the reader does not want."""

    def __init__(self, path=":memory:", names: Path = LIST):
        self.names, self.lock = names, threading.Lock()
        if path != ":memory:":
            Path(path).touch(mode=0o600)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript("""
            create table if not exists topic (id integer primary key autoincrement, board text, title text);
            create table if not exists message (id integer primary key autoincrement, topic integer, owner text, name text,
                                                written integer, text text);
            create table if not exists vote (message integer, owner text, choice integer, primary key (message, owner));
            create table if not exists picture (message integer primary key, kind text, data blob);
            create table if not exists seen (owner text, topic integer, message integer, primary key (owner, topic));
            create index if not exists message_topic on message (topic);
            create index if not exists message_owner on message (owner);
            create trigger if not exists last_message after delete on message
                when not exists (select 1 from message where topic = old.topic) begin
                delete from topic where id = old.topic;
                delete from seen where topic = old.topic;
            end;
            create trigger if not exists with_message after delete on message begin
                delete from vote where message = old.id;
                delete from picture where message = old.id;
            end;
        """)
        if "poll" not in [row[1] for row in self.db.execute("pragma table_info(message)")]:
            self.db.execute("alter table message add column poll text not null default ''")

    def __del__(self):
        self.db.close()

    def all(self) -> list:
        """The boards. Read every time, so changes show up without a restart."""
        lines = self.names.read_text(encoding="utf-8").splitlines() if self.names.exists() else []
        found = [Board(sites.key(line.partition("=")[0]), line.partition("=")[0].strip(), line.partition("=")[2].strip())
                 for line in lines if not line.startswith("#")]
        return list({board.key: board for board in found if board.key}.values())

    def find(self, wanted):
        """A board by its number in a request, or by a keyword such as "games board", or None."""
        return next((board for board in self.all() if wanted in (windows.number(board.key), board.key + "board", board.key + "boards")), None)

    def topics(self, reader: str, hidden=(), board: str = "", page: int = 0, new: bool = False) -> list:
        """The topics of a board, or of all boards, those with the latest messages first. One more than fits on a page, if there are."""
        shown = [board] if board else [b.key for b in self.all()]
        with self.lock:
            rows = self.db.execute(
                "select topic.id, title, board, count(*), sum(message.id > coalesce(seen.message, 0) and message.owner != ?) as new,"
                " max(message.id) as last, name, written from topic join message on message.topic = topic.id"  # name and written are those of the max
                " left join seen on seen.topic = topic.id and seen.owner = ?"
                f" where board in ({_marks(shown)}) and message.owner not in ({_marks(hidden)}) group by topic.id"
                f" {'having new > 0' if new else ''} order by last desc limit ? offset ?",
                (key(reader), key(reader), *shown, *hidden, PER_PAGE + 1, page * PER_PAGE)).fetchall()
        return [Topic(*row) for row in rows]

    def counts(self, reader: str, hidden=()) -> dict:
        """{board: (topics, new messages)}, only for boards with messages."""
        with self.lock:
            return {board: (topics, new) for board, topics, new in self.db.execute(
                "select board, count(distinct topic.id), sum(message.id > coalesce(seen.message, 0) and message.owner != ?)"
                " from topic join message on message.topic = topic.id left join seen on seen.topic = topic.id and seen.owner = ?"
                f" where message.owner not in ({_marks(hidden)}) group by board", (key(reader), key(reader), *hidden))}

    def message(self, number: int, hidden=()):
        """A Message, or None."""
        with self.lock:
            row = self.db.execute("select message.id, topic, title, board, owner, name, written, text, poll,"
                                  " exists (select 1 from picture where picture.message = message.id) from message join topic on topic.id = topic"
                                  f" where message.id = ? and owner not in ({_marks(hidden)})", (number, *hidden)).fetchone()
        return Message(*row[:-1], bool(row[-1])) if row else None

    def numbers(self, topic: int, hidden=()) -> list:
        """Of the messages in a topic, oldest first."""
        with self.lock:
            return [n for n, in self.db.execute(f"select id from message where topic = ? and owner not in ({_marks(hidden)}) order by id",
                                                (topic, *hidden))]

    def start(self, reader: str, topic: int, hidden=()) -> int:
        """Where to go on reading a topic: at the first new message, or else at the first of all. 0 if the topic is gone."""
        with self.lock:
            new = self.db.execute("select min(id) from message where topic = ? and owner != ? and id > coalesce("
                                  f"(select message from seen where owner = ? and topic = ?), 0) and owner not in ({_marks(hidden)})",
                                  (topic, key(reader), key(reader), topic, *hidden)).fetchone()[0]
        return new or next(iter(self.numbers(topic, hidden)), 0)

    def mark(self, reader: str, topic: int, number: int):
        """This member has read a topic up to this message."""
        with self.lock, self.db:
            self.db.execute("insert into seen select ?, id, ? from topic where id = ?"
                            " on conflict do update set message = max(message, excluded.message)", (key(reader), number, topic))

    def mark_all(self, reader: str, board: str = ""):
        with self.lock, self.db:
            self.db.execute("replace into seen select ?, topic.id, max(message.id) from topic join message on message.topic = topic.id"
                            f" {'where board = ?' if board else ''} group by topic.id", (key(reader), *([board] if board else [])))

    def post(self, name: str, board: str, topic: int, title: str, text: str, poll: str = None) -> int:
        """Start a topic, or answer in one if ``topic`` is not 0. ``poll``: the choices of one, a line for each. Returns the number of the message, or raises Refused."""
        title, text = " ".join(_clean(title).split())[:MAX_TITLE].strip(), _clean(text)
        if not topic and not title:
            raise Refused("Enter a subject.")
        if poll is not None:
            poll = list(dict.fromkeys(filter(None, (" ".join(line.split()) for line in _clean(poll).split("\n")))))
            if not 2 <= len(poll) <= MOST_CHOICES:
                raise Refused(f"Enter 2 to {MOST_CHOICES} different choices, each on its own line.")
            if any(len(choice) > MAX_CHOICE for choice in poll):
                raise Refused(f"A choice can have at most {MAX_CHOICE} characters.")
        elif not text:
            raise Refused("Enter a message.")
        if len(text) > MAX_TEXT:
            raise Refused(f"A message can have at most {MAX_TEXT} characters. This one has {len(text)}.")
        now, owner = int(time.time()), key(name)
        with self.lock, self.db:
            written, recent = self.db.execute("select count(*), total(written > ?) from message where owner = ?", (now - WINDOW, owner)).fetchone()
            if recent >= MOST_AT_ONCE:
                raise Refused("You have posted many messages in a short time. Please wait a few minutes.")
            if written >= MOST_PER_MEMBER:
                raise Refused(f"You have {MOST_PER_MEMBER} messages on the boards. Delete some first.")
            if not topic:
                topic = self.db.execute("insert into topic (board, title) values (?,?)", (board, title)).lastrowid
            elif not (count := self.db.execute("select count(*) from message where topic = ?", (topic,)).fetchone()[0]):
                raise Refused("This topic has been deleted.")
            elif count >= MOST_IN_TOPIC:
                raise Refused("This topic is full. Please start a new one.")
            return self.db.execute("insert into message (topic, owner, name, written, text, poll) values (?,?,?,?,?,?)",
                                   (topic, owner, name, now, text, "\n".join(poll or ()))).lastrowid

    def vote(self, name: str, number: int, choice: int):
        """One vote for each member; a later one takes its place."""
        message = self.message(number)
        if message and message.poll and 0 <= choice <= message.poll.count("\n"):
            with self.lock, self.db:
                self.db.execute("replace into vote select id, ?, ? from message where id = ?", (key(name), choice, number))

    def votes(self, name: str, number: int) -> tuple:
        """({choice: votes}, the choice of this member or None)"""
        with self.lock:
            return (dict(self.db.execute("select choice, count(*) from vote where message = ? group by choice", (number,))),
                    (self.db.execute("select choice from vote where message = ? and owner = ?", (number, key(name))).fetchone() or (None,))[0])

    def add_picture(self, name: str, number: int, data: bytes):
        """To a message of this member. Raises Refused."""
        kind, data = checked(data)
        with self.lock, self.db:
            if not self.db.execute("select 1 from message where id = ? and owner = ?", (number, key(name))).fetchone():
                raise Refused("This is not one of your messages.")
            if self.db.execute("select count(*) from picture join message on id = message where owner = ? and id != ?", (key(name), number)).fetchone()[0] >= MOST_PICTURES:
                raise Refused(f"You have {MOST_PICTURES} pictures on the boards. Remove some first.")
            self.db.execute("replace into picture values (?,?,?)", (number, kind, data))

    def picture(self, number: int):
        """("gif" or "jpeg", its bytes), or None."""
        with self.lock:
            return self.db.execute("select kind, data from picture where message = ?", (number,)).fetchone()

    def remove_picture(self, number: int, owner: str = "") -> bool:
        with self.lock, self.db:
            return self.db.execute("delete from picture where message = ?"
                                   f" {'and message in (select id from message where owner = ?)' if owner else ''}", (number, *([key(owner)] if owner else []))).rowcount > 0

    def remove(self, number: int, owner: str = "") -> bool:
        """Delete a message, only if it is by ``owner`` when that is given. A topic ends with its last message."""
        with self.lock, self.db:
            return self.db.execute(f"delete from message where id = ? {'and owner = ?' if owner else ''}",
                                   (number, *([key(owner)] if owner else []))).rowcount > 0

    def remove_topic(self, topic: int) -> bool:
        with self.lock, self.db:
            return self.db.execute("delete from message where topic = ?", (topic,)).rowcount > 0

    def keeps(self, name: str) -> bool:
        with self.lock:
            return any(self.db.execute(f"select 1 from {table} where owner = ? limit 1", (key(name),)).fetchone() for table in ("message", "seen", "vote"))

    def forget(self, name: str):
        """Erase what a member wrote. The title of a topic stays while others have messages in it."""
        with self.lock, self.db:
            for table in ("message", "seen", "vote"):
                self.db.execute(f"delete from {table} where owner = ?", (key(name),))


def _marks(values) -> str:
    return ",".join("?" * len(values))


def _clean(text: str) -> str:
    """Characters that Windows 98 can show, and no more than one empty line in a row."""
    text = re.sub(r"[^\n\x20-\x7e\xa0-\xff]", "", re.sub(r"\r\n?|\x7f", "\n", text))
    return re.sub(r"\n{3,}", "\n\n", "\n".join(line.rstrip() for line in text.split("\n"))).strip()


def checked(data: bytes) -> tuple:
    """("gif" or "jpeg", the picture without comments and what a camera wrote about it, such as the place). Raises Refused."""
    if not data:
        raise Refused("Choose a picture first.")
    if len(data) > MAX_PICTURE:
        raise Refused(f"A picture can have at most {MAX_PICTURE // 1024} KB. This one has {len(data) // 1024 + 1}.")
    make = {b"GIF": ("gif", _gif), b"\xff\xd8\xff": ("jpeg", _jpeg)}.get(data[:3])
    if not make:
        raise Refused("Only GIF and JPEG pictures can be shown.")
    try:
        width, height, found = make[1](data)
    except (IndexError, ValueError):
        raise Refused("This picture is damaged.") from None
    if not (0 < width <= MAX_SIDE and 0 < height <= MAX_SIDE):
        raise Refused(f"A picture can be at most {MAX_SIDE} dots wide and high.")
    return make[0], found


def _gif(data: bytes) -> tuple:
    if data[:6] not in (b"GIF87a", b"GIF89a"):
        raise ValueError
    colors = lambda flags: 3 * 2 ** ((flags & 7) + 1) if flags & 0x80 else 0
    at = 13 + colors(data[10])
    out, images = data[:at], 0
    while data[at] != 0x3B:
        start = at
        if data[at] == 0x2C:
            at, images = at + 11 + colors(data[at + 9]), images + 1
        elif data[at] == 0x21:
            at += 2
        else:
            raise ValueError
        while data[at]:  # the pieces, each after its size
            at += 1 + data[at]
        at += 1
        if data[start] == 0x2C or data[start + 1] == 0xF9 or data[start + 1:start + 14] == b"\xff\x0bNETSCAPE2.0":  # an image, its timing, its repeats
            out += data[start:at]
    if not images:
        raise ValueError
    return int.from_bytes(data[6:8], "little"), int.from_bytes(data[8:10], "little"), out + b"\x3b"


def _jpeg(data: bytes) -> tuple:
    at, out, size = 2, data[:2], (0, 0)
    while data[at + 1] != 0xDA:
        kind, end = data[at + 1], at + 2 + int.from_bytes(data[at + 2:at + 4], "big")
        if data[at] != 0xFF or end < at + 4 or end > len(data):
            raise ValueError
        if kind in (0xC0, 0xC1, 0xC2):
            size = int.from_bytes(data[at + 7:at + 9], "big"), int.from_bytes(data[at + 5:at + 7], "big")
        if not (0xE1 <= kind <= 0xED or kind in (0xEF, 0xFE)):  # what programs and cameras add, and comments
            out += data[at:end]
        at = end
    end = data.index(b"\xff\xd9", at) + 2
    return *size, out + data[at:end]


def _day(when: int, whole: bool = False) -> str:
    return language.moment(when, short=True) if whole else language.date(datetime.date.fromtimestamp(when), short=True)


def _count(number: int, what: str) -> str:
    return f"{number} {what}{'s' * (number != 1)}"


def ask(what: int, number: int = 0, page: int = 0) -> bytes:
    """The request of a button or a line. AOL sends only four bytes of it, after the token."""
    return BOARD + bytes([what]) + (number.to_bytes(2, "big") + bytes([page]) if what in PAGED else number.to_bytes(3, "big"))


def read_ask(data: bytes) -> tuple:
    """(what, number, page)"""
    what, rest = data[0] if data else BOARDS, data[1:4]
    return (what, int.from_bytes(rest[:2], "big"), int.from_bytes(rest[2:], "big")) if what in PAGED else (what, int.from_bytes(rest, "big"), 0)


def read_post(body: bytes) -> tuple:
    """(title, text, choices of a poll or None) as typed. Raises ValueError."""
    fields, tag = {}, b""
    for kind, data in fdo.whole(fdo.decode(body)):
        if kind == windows.CONTEXT_TAG:
            tag = int.from_bytes(data, "big")
        elif kind == fdo.DE_DATA:
            fields[tag] = data.decode("latin-1").strip("\0")
    found = [fields.get(int.from_bytes(t, "big")) for t in (TITLE_TAG, TEXT_TAG, CHOICES_TAG)]
    return found[0] or "", found[1] or "", found[2]


def _bar() -> list:
    """What is always in the bar below."""
    return [(tr("HELP"), 42, HELP)]


def _board(key: str, title: str, about: str, heads: tuple, lines: list, buttons: list, bar: list, response_id: bytes) -> bytes:
    """A window like those of AOL 7.0's message boards (a screenshot of September 2001 exists): two columns, violet buttons
    and a violet bar. ``lines``: (text, number, request). ``buttons`` and ``bar``: (label, width, request); without a
    request the button opens the line that is chosen."""
    a, act = fdo.atom, windows.ask
    open_line = fdo.stream(a(windows.START_EXTRACT), a(windows.BUFFER_TOKEN, OPEN), a(windows.CONTEXT_TAG, LIST_TAG), a(windows.GET_DATA),
                           a(windows.END_CONTEXT), a(windows.END_EXTRACT), a(windows.SEND_BUFFER))
    label = lambda text, x, y, width: [a(windows.START_SIBLING, bytes([windows.LABEL]) + windows.text_bytes(text)), *layout.place(x, y, width, 16), a(windows.FONT, windows.BOLD)]
    shown = {}
    for text, number, request in lines:
        line, same = f"{text[:MAX_SHOWN]}\t{number}", 1
        while line in shown:  # AOL tells only the words of the chosen line
            same += 1
            line = f"{text[:MAX_SHOWN - 5]} ({same})\t{number}"
        shown[line] = request
    listed = windows.choices(list(shown.items()), 60, 14)
    atoms = [a(windows.RESPONSE_ID, response_id)] if response_id else []
    atoms += [*layout.window(key, title, 562, 330, PAPER), *layout.text(html.escape(about, quote=False), 6, 5, 550, 34, first=True)]
    band = [a(windows.START_SIBLING, bytes([windows.GROUP])), a(windows.ORIENTATION, layout.FREE),
            *layout.place(0, 310, 562, 20, VIOLET), a(layout.EXACT_SIZE, b"\1"), a(layout.EXACT_PLACES, b"\1")]
    x = 40
    for i, (text, width, request) in enumerate(bar):
        made = layout.button(text, act(request), x, 312, width, 16, SMALL_BUTTON)
        band += made if i else [a(windows.START_OBJECT, bytes([windows.BUTTON]) + windows.text_bytes(text)), *made[1:]]
        x += width + 10
    if lines or buttons:
        atoms += [*label(heads[0], 12, 42, 200), *label(heads[1], 412, 42, 130), a(windows.START_SIBLING, bytes([windows.LIST])), a(windows.TAG, LIST_TAG), a(windows.TABS, COLUMN_AT), *layout.place(12, 60, 538, 206),
                  a(windows.FONT, windows.SMALL), *listed[2:]]
    x = 16
    for text, width, request in buttons:
        atoms += layout.button(text, act(request) if request else open_line, x, 277, width, 22, BUTTON)
        x += width + 22
    return fdo.stream(*atoms, *band, a(windows.END_OBJECT), a(windows.END_OBJECT), a(windows.UPDATE), a(fdo.WAIT_OFF))


def lines_of(window: bytes) -> dict:
    """{words of a line: its request} of a window from here, for the buttons that open the chosen line."""
    found, line = {}, ""
    for kind, data in fdo.decode(window):
        if kind in (windows.START_OBJECT, windows.START_SIBLING):
            line = data[1:].decode("latin-1") if data[:1] == bytes([windows.BUTTON]) and b"\t" in data else ""
        elif kind == windows.SELECT_ACTION and line:
            found[" ".join(line.split())] = fdo.decode(data)[-1][1]
    return found


def boards_window(boards: list, counts: dict, response_id: bytes = b"") -> bytes:
    lines = []
    for board in boards:
        topics, new = counts.get(board.key, (0, 0))
        lines.append((board.title + (tr(" ({new} new)", new=new) if new else ""), topics, ask(TOPICS, windows.number(board.key))))
    about = tr("Talk about anything here. Choose a board to see its subjects. Find New lists the subjects with posts you have not read.") if lines else tr("This server has no message boards.")
    return _board("boards", tr("Message Boards"), about, (tr("Boards"), tr("Subjects")), lines,
                  [(tr("List Subjects"), 112, b""), (tr("Find New"), 84, ask(FIND_NEW))] if lines else [], _bar(), response_id)


def topics_window(board, topics: list, page: int, titles: dict, response_id: bytes = b"") -> bytes:
    """The topics of a board, or those with new messages on all boards if ``board`` is None."""
    more, topics = len(topics) > PER_PAGE, topics[:PER_PAGE]
    lines = [((f"{titles[t.board]}: " if not board else "") + t.title + (tr(" ({new} new)", new=t.new) if t.new else ""), t.messages, ask(READ, t.number)) for t in topics]
    what, number = (TOPICS, windows.number(board.key)) if board else (FIND_NEW, 0)
    about = (board.about if board else "") or tr("Subjects with posts you have not read, on all boards.")
    if not topics:
        about = f"{board.about.rstrip('.') + '. ' if board.about else ''}{tr('There are no posts on this board yet.')}" if board else tr("There are no new posts.")
    buttons = [(tr("Read Post"), 84, b"")] if topics else []
    if page:
        buttons.append((tr("Newer"), 58, ask(what, number, page - 1)))
    if more and page < LAST_PAGE:
        buttons.append((tr("More"), 54, ask(what, number, page + 1)))
    if board:
        buttons += [(tr("Create Subject"), 116, ask(WRITE, number)), (tr("Create Poll"), 90, ask(POLL, number))]
    bar = [(tr("ALL BOARDS"), 74, ask(BOARDS)), *([(tr("MARK ALL READ"), 88, ask(MARK_READ, number))] if any(t.new for t in topics) else []), *_bar()]
    return _board("board", tr("{title} Board", title=board.title) if board else tr("New Posts"), about, (tr("Subjects"), tr("Postings")), lines, buttons, bar, response_id)


def message_window(message: Message, numbers: list, mine: bool, votes: tuple = ({}, None)) -> bytes:
    """``votes``: see Boards.votes."""
    at = numbers.index(message.number)
    text = (tr("From: {name}\nDate: {date}\nMessage {n} of {all}", name=message.name, date=_day(message.written, True), n=at + 1, all=len(numbers)) + f"\n\n{message.text}").rstrip()
    choices = message.poll.split("\n") if message.poll else []
    if choices:
        text += "\n\n" + several(sum(votes[0].values()), "Poll: {n} vote so far. Double-click a line to vote, or to change your vote.", "Poll: {n} votes so far. Double-click a line to vote, or to change your vote.")
    lines = [(f"{choice}: {votes[0].get(i, 0)}{tr(' (your vote)') if votes[1] == i else ''}", ask(VOTE + i, message.number)) for i, choice in enumerate(choices)]
    buttons = [(tr("Previous"), ask(MESSAGE, numbers[at - 1]))] if at else []
    if at + 1 < len(numbers):
        buttons.append((tr("Next"), ask(MESSAGE, numbers[at + 1])))
    buttons.append((tr("Reply"), ask(REPLY, message.topic)))
    if message.picture or mine:
        buttons.append((tr("See Picture") if message.picture else tr("Add Picture"), ask(PICTURE, message.number)))
    if mine:
        buttons.append((tr("Delete"), ask(DELETE, message.number)))
    return windows.page("message", message.title, text, [*buttons, (tr("Subjects"), ask(TOPICS, windows.number(message.board)))], height=8 if lines else 14, lines=lines)


def write_window(to: str, title: str = "", poll: bool = False) -> bytes:
    """For a new topic on the board ``to``, with a ``poll`` or without, or an answer in the topic ``title``. The words are those of AOL's own form 200065."""
    a, yes = fdo.atom, b"\1"
    collect = [a(windows.START_EXTRACT), a(windows.BUFFER_TOKEN, POST)]
    for tag in (*(() if title else (TITLE_TAG,)), TEXT_TAG, *((CHOICES_TAG,) if poll else ())):
        collect += [a(windows.CONTEXT_TAG, tag), a(windows.GET_DATA), a(windows.END_CONTEXT)]
    sibling = lambda kind, text="": a(windows.START_SIBLING, bytes([kind]) + windows.text_bytes(text))
    atoms = [a(windows.PRESET_GID, windows.window_id("write")),
             a(windows.START_OBJECT, bytes([windows.WINDOW]) + windows.text_bytes(tr("Reply") if title else tr("Create Poll") if poll else tr("Add A Message"))),
             a(windows.ORIENTATION, windows.COLUMN), a(windows.POSITION, windows.CENTER), windows.color(windows.FACE, windows.CREAM),
             a(windows.START_OBJECT, bytes([windows.LABEL]) + windows.text_bytes(tr("Post To:  {board}", board=to))), a(windows.FONT, windows.BOLD)]
    if title:
        atoms += [sibling(windows.LABEL, tr("Subject:  {title}", title=title)), a(windows.FONT, windows.SMALL_BOLD)]
    else:
        atoms += [sibling(windows.EDIT, tr("Enter Subject:")), a(windows.TAG, TITLE_TAG),
                  a(windows.SIZE, bytes([46, 1]) + MAX_TITLE.to_bytes(2, "big")), a(windows.TITLE_LEFT, b"\0"), a(windows.WRITABLE, yes)]
    atoms += [sibling(windows.EDIT, tr("Enter Text:")), a(windows.TAG, TEXT_TAG),
              a(windows.SIZE, bytes([56, 4 if poll else 9]) + MAX_TEXT.to_bytes(2, "big")), a(windows.WRITABLE, yes)]
    if poll:
        atoms += [sibling(windows.EDIT, tr("Choices, 2 to {most}, each on its own line:", most=MOST_CHOICES)), a(windows.TAG, CHOICES_TAG),
                  a(windows.SIZE, bytes([56, MOST_CHOICES]) + (MOST_CHOICES * (MAX_CHOICE + 2)).to_bytes(2, "big")), a(windows.WRITABLE, yes)]
    atoms += [sibling(windows.BUTTON, f"    {tr('Post')}    "), *windows.colors(),
              a(windows.SELECT_ACTION, fdo.stream(*collect, a(windows.END_EXTRACT), a(windows.SEND_BUFFER))),
              sibling(windows.LABEL, KEPT), a(windows.FONT, windows.SMALL), a(windows.END_OBJECT)]
    return fdo.stream(*atoms, a(windows.CONTEXT_TAG, TEXT_TAG if title else TITLE_TAG), a(windows.FOCUS), a(windows.END_CONTEXT),
                      a(windows.UPDATE), a(fdo.WAIT_OFF))


def main():
    parser = argparse.ArgumentParser(description="Look after the message boards.")
    parser.add_argument("action", choices=["list", "show", "remove", "remove-topic", "picture", "remove-picture"])
    parser.add_argument("number", nargs="?", type=int)
    parser.add_argument("--file", type=Path, default=FILE)
    args = parser.parse_args()
    if not args.file.exists():
        raise SystemExit("no messages yet")
    boards = Boards(args.file)
    if args.action == "list":
        page = 0
        while topics := boards.topics("", page=page):
            for t in topics[:PER_PAGE]:
                print(f"{t.number}: [{t.board}] {t.title} ({_count(t.messages, 'message')}, last by {t.name}, {_day(t.written)})")
            page += 1
        return
    if args.number is None:
        parser.error("give a number")
    if args.action == "show":
        for message in map(boards.message, boards.numbers(args.number)):
            print(f"--- {message.number}: {message.name}, {_day(message.written, True)}\n{message.text}")
            votes = boards.votes("", message.number)[0]
            for i, choice in enumerate(message.poll.split("\n") if message.poll else ()):
                print(f"[{votes.get(i, 0)}] {choice}")
            if message.picture:
                print(f"(with a picture: python boards.py picture {message.number})")
        return
    if args.action == "picture":
        if not (found := boards.picture(args.number)):
            raise SystemExit("error: there is no picture with this number")
        name = f"picture-{args.number}.{found[0]}"
        Path(name).write_bytes(found[1])
        return print(f"saved as {name}")
    if not {"remove": boards.remove, "remove-topic": boards.remove_topic, "remove-picture": boards.remove_picture}[args.action](args.number):
        raise SystemExit("error: there is nothing with this number")
    print("done")


if __name__ == "__main__":
    main()
