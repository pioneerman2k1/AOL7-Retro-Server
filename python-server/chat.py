"""Chat rooms.

AOL's own chat tool runs the room window: it lists the people, writes the lines and
announces who comes and goes. The server sends it short requests that name people by
their number in the room.
"""
import html
import re
import secrets
import threading

import art
import fdo
import language
import layout
import sealed
import services
import styled
import windows
from language import tr

LOBBY, SLINGO = "Lobby", "Slingo"  # when one of these is full, "Lobby 2" opens; rooms of members have no copies
NUMBERED = re.compile(r"(?i)(lobby|slingo)(\d{1,3})")  # of a key
MOST = 23        # people in one room
MAX_NAME = 20    # characters in a room's name
MAX_LINE = 200   # characters in one line
LOOK_UP = b"zV"  # our own token: show the profile of the member typed in
ENTER, SAY, LEAVE, JOIN = b"zR", b"zT", b"zL", b"zI"  # our own tokens, sent by the windows below
NOW, IGNORE, EJECT = b"zC", b"zG", b"zE"  # "Chat Now" in the list of rooms, and "Ignore" and "Eject" for a person
FIND, GO_IN = b"zJ", b"zK"  # "Search" in the list of rooms, and a double click on one of them
GO, WHO, SHOW = b"zU", b"zX", b"zY"  # "Go Chat" and "Who's Chatting" for the chosen room, and which rooms to list or window to open
SERVERS, MEMBERS, START, PRIVATE = range(4)  # what SHOW asks for
ROOMS_TAG = b"\2\1"
SEARCH, FOUND = b"zQ", b"zO"  # the same for members, in the Member Directory
MAX_WORDS = 40   # characters to search for
MOST_LISTED = 50  # rooms or members in one list
PICKED, WRITE = b"zP", b"zM"  # a double click on a person in the list, and "Send Message" in the window that opens
PICKED_ONE = b"\1"  # in place of a name: the person last picked
NOTIFY, MAX_REPORT = b"zH", 400  # "Send" in the form of Notify AOL, and the characters in it
ROOM_COLOR = "ccffff"      # the real one is "d0e6f3", which turns gray on a screen with 256 colors
INVITE = b"3Y"    # "Send Now" in AOL's Buddy Chat window
MAX_INVITED = 50  # names in one invitation
ARRIVED, LEFT, LINE = b"CA", b"CB", b"AA"         # AOL's tokens, each followed by a person's number
ANNOUNCED = b"Ab"                                 # a line from somebody who is not in the list: name and text
HOST = "OnlineHost"
RELAY = b"\0\0"  # in front of what is told to a member's relay, not to AOL (sealed.py)
ROLL = re.compile(r"(?i)//roll((?:\s*-\s*(?:dice|sides)\s*\d{1,3})*)")
MOST_DICE, MOST_SIDES = 15, 999                   # as on AOL; two dice with six sides if nothing is said
TEXT_TAG, PEOPLE_TAG = b"\1\0", b"\1\1"           # where the chat tool expects the text and the list
COUNT_TAG = b"\2\3"                              # "People Here - 5"
TYPED_TAG = b"\2\0"                              # not below 256: the people in the list have those
NEW_MESSAGE, TO_FIELD, MESSAGE_FIELD = bytes.fromhex("29b443"), b"\1", b"\2"  # AOL's window for an instant message
FONTS_TAG = b"\2\4"
FOLLOW = (16, 33)                                 # a text area that scrolls down to each new line, as AOL's own for messages do
MOST_TEXT = (16, 67)                              # when there is more, the oldest goes. Without it, nothing new is shown once the area is full
LIST_KIND = (16, 69)                              # 0: one line that opens
TEXT_OF_CHOSEN, KEEP_COLLECTED, USE_COLLECTED, RUN_WITH = (3, 9), (0, 12), (0, 21), (0, 10)  # what is chosen in a list, handed to another command
SET_COLOR, SET_SIZE, SET_LOOK, SET_FONT = (25, 6), (25, 9), (25, 10), (25, 20)  # for what is typed next, or for the marked words
FONT_BUTTONS = [("Bold", "01007ae8", fdo.atom(SET_LOOK, b"\1")), ("Italics", "01007ae9", fdo.atom(SET_LOOK, b"\2")),
                ("Underline", "01007aea", fdo.atom(SET_LOOK, b"\4")), ("Text Color", "01007ae6", fdo.atom(SET_COLOR)),
                ("Reduce Font Size", "01007ae3", fdo.atom(SET_SIZE, b"\1")), ("Reset Font Size", "01007ae4", fdo.atom(SET_SIZE, b"\3")),
                ("Enlarge Font Size", "01007ae5", fdo.atom(SET_SIZE, b"\7"))]
USE_WINDOW = (11, 0)                              # the chat tool takes over the selected window


def key(name: str) -> str:
    """Capitals and spaces do not matter."""
    return "".join(name.lower().split())


def proper(name: str) -> str:
    """The usual way to write the name of a room of the server: "LOBBY2" is "Lobby 2", and "lobby 1" the lobby itself."""
    found = NUMBERED.fullmatch(key(name))
    base = next((room for room in (LOBBY, SLINGO) if key(room) == (found[1] if found else key(name))), "")
    return (f"{base} {int(found[2])}" if found and int(found[2]) > 1 else base) or name


def public(name: str) -> bool:
    """Is this a room of the server, such as "Lobby 2"?"""
    return re.sub(r" \d+$", "", proper(name)) in (LOBBY, SLINGO)


def copies(name: str):
    """The room itself, then those to try when it is full."""
    yield name
    base = re.sub(r" \d+$", "", name)
    if base in (LOBBY, SLINGO):
        yield from (proper(f"{base} {n}") for n in range(1, 1000))


def clean(text: str, limit: int) -> str:
    return " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", text).split())[:limit].strip()


def room_name(typed: str) -> str:
    """AOL writes it in the window as it is, where it could be taken for HTML."""
    return clean(re.sub("[<>&]", " ", typed), MAX_NAME)


def matches(words: str, name: str, text: str = "") -> bool:
    """Is every word somewhere in the name, or at the start of a word of the text?"""
    return all(key(word) in key(name) or re.search(r"\b" + re.escape(word), text, re.I) for word in words.split())


class Room:
    def __init__(self, name: str):
        self.name = name
        self.people = {}  # number -> member
        self.owner = ""   # key of whoever opened it, if it is private
        self.ejected = set()  # keys of those whom only the owner can invite again
        self.locked = False   # True if only the relays of the people in it can read what is said
        self.number = secrets.token_bytes(sealed.ROOM_SIZE)  # their relays lock each line for this room

    def tell(self, payload: bytes):
        for member in self.people.values():
            member.tell(payload)


class Rooms:
    """All rooms of the server. A member is anything with a ``name``, ``tell(payload)`` and ``ignored``
    (keys of the people whose lines this member does not want), and is in one room at most. Called from the threads of all connections."""

    def __init__(self):
        self.lock = threading.Lock()
        self.rooms = {}   # key -> Room, only while somebody is in it
        self.places = {}  # member -> (Room, number)
        self.guests = {}  # key of a private room -> keys of those who may enter, as long as it exists
        self.invited = {}  # number of an invitation -> (key of the guest, room)
        self.invitations = 0
        self.relays = {}  # key of a member -> member, if the relay on their PC can lock lines

    def list(self, only_public: bool = False) -> list:
        """(name, people) for every room that is not private, the lobby first even when it is empty."""
        with self.lock:
            found = {LOBBY: 0, **{room.name: len(room.people) for k, room in self.rooms.items()
                                  if k not in self.guests and (public(room.name) or not only_public)}}
        return sorted(found.items(), key=lambda item: (not re.fullmatch(LOBBY + r"( \d+)?", item[0]),
                                                       [(int(n or 0), word) for n, word in re.findall(r"(\d+)|(\D+)", item[0].lower())]))

    def who(self, name: str) -> list:
        """Who is in a room that anyone can enter."""
        with self.lock:
            room = self.rooms.get(key(name))
            return sorted(member.name for member in room.people.values()) if room and key(name) not in self.guests else []

    def find(self, name: str) -> str:
        """The name as the room already writes it."""
        with self.lock:
            room = self.rooms.get(key(name))
            return room.name if room else proper(name)

    def somewhere(self, member, only_public: bool = False) -> str:
        """A room where people are talking, for "Chat Now", or the lobby. Not a full one, nor the one this member is in."""
        with self.lock:
            inside = self.places.get(member, (None, 0))[0]
            found = [room.name for k, room in self.rooms.items() if k not in self.guests and room is not inside
                     and len(room.people) < MOST and (public(room.name) or not only_public)]
        return secrets.choice(found or [LOBBY])

    def enter(self, member, name: str) -> str:
        """The name of the room, which is another one if a room of the server is full. "" if a room of
        somebody else is full, or private and this member was not invited."""
        self.leave(member)
        with self.lock:
            if key(member.name) not in self.guests.get(key(name), {key(member.name)}):
                return ""
            name = next((n for n in copies(name) if key(n) not in self.rooms or len(self.rooms[key(n)].people) < MOST), "")
            if not name:
                return ""
            room = self.rooms.get(key(name)) or Room(name)
            able = self.relays.get(key(member.name)) is member
            if not room.people:
                room.locked = able and key(name) in self.guests
            if room.locked and not able:
                return ""
            number = next(n for n in range(1, MOST + 1) if n not in room.people)
            self.rooms[key(name)] = room
            if able:
                member.tell(_notice(room, member.styled))
            room.tell(ARRIVED + bytes([number]) + _text(member.name))
            for n, other in room.people.items():
                member.tell(ARRIVED + bytes([n]) + _text(other.name))
            room.people[number] = member
            self.places[member] = room, number
            member.tell(ARRIVED + bytes([number]) + _text(member.name))
            return name

    def leave(self, member):
        with self.lock:
            room, number = self.places.pop(member, (None, 0))
            if room is None:
                return
            del room.people[number]
            if room.people:
                room.tell(LEFT + bytes([number]))
            else:
                del self.rooms[key(room.name)]
                self.guests.pop(key(room.name), None)

    def count(self, member) -> int:
        """How many people are in this member's room. Somebody who is just entering is counted: this waits for the lock."""
        with self.lock:
            room = self.places.get(member, (None, 0))[0]
            return len(room.people) if room else 0

    def able(self, member, yes: bool):
        """Whether this member's relay can lock what is said in private rooms."""
        with self.lock:
            if yes:
                self.relays[key(member.name)] = member
            elif self.relays.get(key(member.name)) is member:
                del self.relays[key(member.name)]

    def shut_out(self, member, name: str) -> set | None:
        """If a private room of this name is locked, or would be if this member opened it: keys of those who could read it. Otherwise None."""
        with self.lock:
            room = self.rooms.get(key(name))
            return set(self.relays) if (room.locked if room else self.relays.get(key(member.name)) is member) else None

    def locked(self, member) -> bool:
        """Is this member in a room whose lines only the people in it can read?"""
        with self.lock:
            room = self.places.get(member, (None, 0))[0]
            return bool(room) and room.locked

    def invite(self, member, name: str, guests: list) -> dict:
        """Open a private room with this member in it, or ask more people in. Returns {key of a guest: number of the
        invitation}, or nothing if the room belongs to others."""
        with self.lock:
            place, inside = key(name), self.places.get(member, (None, 0))[0]
            if public(name) or place in self.rooms and self.rooms[place] is not inside:
                return {}
            fresh = place not in self.rooms
            if fresh:
                self.guests[place] = {key(member.name)}
        if fresh and not self.enter(member, name):
            return {}
        with self.lock:
            if fresh:
                self.rooms[place].owner = key(member.name)
            numbers = {}
            for guest in guests:
                self.rooms[place].ejected.discard(guest)
                if place in self.guests:
                    self.guests[place].add(guest)
                self.invitations = self.invitations % 0xFFFFFF + 1
                self.invited[self.invitations] = guest, self.rooms[place]
                numbers[guest] = self.invitations
            self.invited = {n: found for n, found in self.invited.items() if self.rooms.get(key(found[1].name)) is found[1]}
            return numbers

    def owns(self, member) -> bool:
        """Did this member open the private room they are in?"""
        with self.lock:
            room = self.places.get(member, (None, 0))[0]
            return bool(room) and room.owner == key(member.name)

    def barred(self, member, name: str) -> set:
        """Keys of the people this member cannot invite to a room, because its owner ejected them."""
        with self.lock:
            room = self.rooms.get(key(name))
            return set(room.ejected) if room and room.owner != key(member.name) else set()

    def eject(self, member, other):
        """Only for the owner of a private room."""
        with self.lock:
            room = self.places.get(member, (None, 0))[0]
            if not room or room.owner != key(member.name) or self.places.get(other, (None, 0))[0] is not room or other is member:
                return
            room.ejected.add(key(other.name))
            self.guests[key(room.name)].discard(key(other.name))
        self.leave(other)

    def accept(self, member, number: int) -> str:
        """The name of the room this invitation is for, or "" if it is somebody else's or everybody has left the room."""
        with self.lock:
            guest, room = self.invited.get(number, ("", None))
            return room.name if guest == key(member.name) and self.rooms.get(key(room.name)) is room else ""

    def neighbor(self, member, name: str):
        """The other person of this name in the same room, or None."""
        with self.lock:
            room = self.places.get(member, (None, 0))[0]
            return next((other for other in room.people.values() if key(other.name) == key(name)), None) if room else None

    def say(self, member, text: str):
        text, styles = styled.parse(text) if member.styled else (clean(text, MAX_LINE), [])
        with self.lock:
            room, number = self.places.get(member, (None, 0))
            rolled = roll(member.name, text)
            if room and text and (rolled or not room.locked):
                line = LINE + bytes([number])
                for other in room.people.values():
                    if key(member.name) not in other.ignored:
                        other.tell(announced(rolled, other.styled) if rolled else line + _text(styled.markup(text, styles) if other.styled else text))

    def say_locked(self, member, number: bytes, public: bytes, line: sealed.Sealed) -> bool:
        """Pass on a line that the relay of this member locked for each person. False if it is not for this room."""
        with self.lock:
            room, place = self.places.get(member, (None, 0))
            if not room or not room.locked or number != room.number:
                return False
            for other in room.people.values():
                box = line.boxes.get(key(other.name))
                if box and key(member.name) not in other.ignored:  # nobody has one who came after it was typed
                    other.tell(RELAY + sealed.record(sealed.HEARD, bytes([place]) + public + line.head + box + line.text))
                    other.tell(LINE + bytes([place]) + sealed.MARK + b"\0")
            return True


def roll(name: str, text: str) -> str:
    """What the room hears after "//roll" or "//roll-dice3-sides20", or "" if the line is something else."""
    asked = ROLL.fullmatch(text)
    if not asked:
        return ""
    given = {k.lower(): int(n) for k, n in re.findall(r"([A-Za-z]+)\s*(\d+)", asked[1])}
    dice, sides = given.get("dice", 2), given.get("sides", 6)
    if not (1 <= dice <= MOST_DICE and 1 <= sides <= MOST_SIDES):
        return ""
    numbers = " ".join(str(secrets.randbelow(sides) + 1) for _ in range(dice))
    return f"{name} rolled {dice} {sides}-sided {'die' if dice == 1 else 'dice'}: {numbers}"


def announced(text: str, in_html: bool = False) -> bytes:
    """A line from the server, for a window that shows HTML or not. Each part: its size and the two bytes of its character set (0 is the usual one), then the text."""
    text = text[:200]
    parts = [part.encode("latin-1", "replace")[:250] for part in (HOST, html.escape(text, quote=False) if in_html else text)]
    return ANNOUNCED + b"".join(bytes([len(part) + 2, 0, 0]) + part for part in parts)


def _notice(room: Room, in_html: bool = False) -> bytes:
    """The first line of a room, for a relay: it writes there whether the room is encrypted. It has to know what the window shows."""
    parts = HOST.encode(), sealed.MARK + bytes([room.locked]) + room.number + bytes([in_html])
    return ANNOUNCED + b"".join(bytes([len(part) + 2, 0, 0]) + part for part in parts)


def _text(text: str) -> bytes:
    return text.encode("latin-1", "replace") + b"\0"


def read_invitation(body: bytes) -> tuple:
    """(names, message, room, number to name the window by) from AOL's Buddy Chat window. Raises ValueError."""
    fields, tag, window = {}, 0, b""
    for kind, data in fdo.whole(fdo.decode(body)):
        if kind == windows.RESPONSE_ID:
            window = data
        elif kind == windows.CONTEXT_TAG:
            tag = int.from_bytes(data, "big")
        elif kind == fdo.DE_DATA:
            fields[tag] = data.decode("latin-1")
    names = [clean(name, 40) for name in re.split(r"[,;\r\n]", fields.get(6, ""))]
    return [name for name in names if name], clean(fields.get(2, ""), MAX_LINE), room_name(fields.get(5, "")), window


def invitation(sender: str, message: str, room: str, number: int, locked: bool = False) -> bytes:
    readers = (tr("What is said in this room is encrypted: only the people in it can read it.") if locked
               else tr("What is said in this room is not encrypted: the owner of the server can read it."))
    text = f"{tr('{sender} invites you to a private chat room.', sender=sender)}\n\n{message} {room}\n\n{readers}"
    return windows.page(f"invitation{number}", tr("Buddy Chat Invitation"), text, [(tr("Go"), JOIN + number.to_bytes(3, "big"))])


def _font_bar() -> list:
    """AOL's own commands, as in its windows for chat and instant messages, with the little pictures AOL already has for them.
    The three for the size are only in the latter; the real chat window has none."""
    a, sibling, bar = fdo.atom, windows.START_SIBLING, 263
    field = (a(windows.CONTEXT_TAG, TYPED_TAG), a(windows.FOCUS), a(windows.END_CONTEXT), a(windows.UPDATE))
    chosen = fdo.stream(a(windows.CONTEXT_TAG, FONTS_TAG), a(windows.START_EXTRACT, b"\0"), a(TEXT_OF_CHOSEN), a(KEEP_COLLECTED), a(windows.END_CONTEXT),
                        a(windows.CONTEXT_TAG, TYPED_TAG), a(windows.FOCUS), a(windows.UPDATE), a(USE_COLLECTED), a(RUN_WITH, bytes(SET_FONT)),
                        a(windows.END_EXTRACT), a(windows.END_CONTEXT))
    atoms = [a(sibling, bytes([windows.LIST])), a(windows.TAG, FONTS_TAG), a(LIST_KIND, b"\1"), *layout.place(6, bar, 176, 20), a(windows.FONT, windows.SMALL)]
    for i, font in enumerate(reversed(styled.FONTS)):  # AOL puts each new one on top, and shows the last
        atoms += [a(sibling if i else windows.START_OBJECT, bytes([windows.BUTTON]) + font.encode())]
    atoms += [a(windows.END_OBJECT), a(windows.SELECT_ACTION, chosen)]
    for i, (tip, picture, command) in enumerate(FONT_BUTTONS):
        atoms += [a(sibling, bytes([windows.BUTTON])), *layout.place(190 + 25 * i, bar, 23, 19), a(layout.TIP, windows.text_bytes(tr(tip))), a(art.ART, bytes.fromhex(picture)),
                  a(windows.STYLE, layout.PICTURE_ONLY), a(windows.SELECT_ACTION, fdo.stream(*field, command))]
    return atoms


def room_window(name: str, visit: int, owner: bool = False, in_html: bool = True) -> bytes:
    """The window for a room, laid out like the one in a recording of AOL UK 7.0. Its owner can eject people.
    ``visit`` comes back when it is closed. ``in_html``: with fonts and colors, which setup programs before 2027 do not know."""
    a, sibling = fdo.atom, windows.START_SIBLING
    rich = [a(windows.MAKE_HTML)] if in_html else []
    part = lambda name, action=b"": services.shown("chatroom", name, action=action)
    chosen = lambda token: fdo.stream(a(windows.START_EXTRACT), a(windows.BUFFER_TOKEN, token), a(windows.CONTEXT_TAG, PEOPLE_TAG),
                                      a(windows.GET_DATA), a(windows.END_CONTEXT), a(windows.END_EXTRACT), a(windows.SEND_BUFFER))
    send = _send_typed(SAY)[:-len(fdo.atom(fdo.END))] + b"".join((
        a(windows.CONTEXT_TAG, TYPED_TAG), a(windows.REPLACE), a(windows.END_DATA), a(windows.UPDATE), a(windows.FOCUS), a(windows.END_CONTEXT), a(fdo.END)))
    closed = fdo.stream(a(windows.SEND_TOKEN_ARG, LEAVE + visit.to_bytes(2, "big")))
    return fdo.stream(
        *layout.window("chatroom", name, 664, 345, ROOM_COLOR), a(windows.CRITERION, windows.CLOSING), a(windows.ACTION, closed),
        a(windows.START_OBJECT, bytes([windows.VIEW])), *rich, a(windows.TAG, TEXT_TAG), a(FOLLOW, b"\1"), a(MOST_TEXT, b"\x60\0"), *layout.place(5, 2, 468, 256 if in_html else 280), *(_font_bar() if in_html else []),
        *part("options"), *part("help"),
        a(sibling, bytes([windows.LABEL]) + windows.text_bytes(tr("People Here - {n}", n=1))), a(windows.TAG, COUNT_TAG), *layout.place(487, 32, 120, 14), a(windows.FONT, windows.SMALL_BOLD),
        *part("tab"), a(sibling, bytes([windows.LIST])), a(windows.TAG, PEOPLE_TAG), *layout.place(478, 79, 182, 181), a(windows.SELECT_ACTION, chosen(PICKED)),
        a(sibling, bytes([windows.EDIT])), *rich, a(windows.TAG, TYPED_TAG), a(windows.SIZE, bytes([60, 1]) + MAX_LINE.to_bytes(2, "big")),
        *layout.place(5, 290, 411, 24), a(windows.WRITABLE, b"\1"), a(windows.END_DATA), *part("send", send), a(windows.DEFAULT, b"\1"),
        *part("info", chosen(PICKED)), *part("ignore", chosen(IGNORE)), *(part("eject", chosen(EJECT)) if owner else []),
        *layout.text(layout.link("notifyaol", tr("Notify AOL")), *((500, 322, 160, 18) if language.now() else (536, 322, 90, 18))),
        a(windows.END_OBJECT), a(windows.CONTEXT_TAG, TYPED_TAG), a(windows.FOCUS), a(windows.END_CONTEXT),
        a(windows.UPDATE), a(USE_WINDOW), a(fdo.WAIT_OFF))


def count(people: int) -> bytes:
    """Write how many people are here, if the room's window is open. AOL's chat tool does not."""
    a = fdo.atom
    return fdo.stream(a(windows.CONTEXT_GID, windows.window_id("chatroom")), a(windows.IF_FOUND, b"\1\2"), a(windows.CONTEXT_TAG, COUNT_TAG),
                      a(windows.WORDS, windows.text_bytes(tr("People Here - {n}", n=people))), a(windows.END_CONTEXT), a(windows.UPDATE), a(windows.END_CONTEXT),
                      a(windows.SKIP_TO, b"\1"), a(windows.SKIP_TO, b"\2"))


def notify_window(room: str = "", response_id: bytes = b"") -> bytes:
    """A short form to tell the server's owner about a problem."""
    a = fdo.atom
    words = (tr("Tell the person who runs this server about a problem in {room}. Write who it was and what happened. What was said in the room is not sent along.",
                room=f"<B>{html.escape(room, quote=False)}</B>") if room
             else tr("Tell the person who runs this server about a problem. Write who it was and what happened."))
    return fdo.stream(
        *([a(windows.RESPONSE_ID, response_id)] if response_id else []), *layout.window("notifyaol", tr("Notify AOL"), 360, 200, ROOM_COLOR),
        *layout.text(words, 10, 8, 340, 48, first=True),
        a(windows.START_SIBLING, bytes([windows.EDIT])), a(windows.TAG, TYPED_TAG), a(windows.SIZE, bytes([50, 6]) + MAX_REPORT.to_bytes(2, "big")),
        *layout.place(10, 60, 340, 100), a(windows.WRITABLE, b"\1"), a(windows.END_DATA), *layout.button(tr("Send"), _send_typed(NOTIFY), 145, 168, 70, 22),
        a(windows.END_OBJECT), a(windows.CONTEXT_TAG, TYPED_TAG), a(windows.FOCUS), a(windows.END_CONTEXT), a(windows.UPDATE), a(fdo.WAIT_OFF))


def person_window(name: str, profile: str, me: bool, ignored: bool = False, owner: bool = False) -> bytes:
    """What a double click on somebody in the list opens."""
    text = profile or (tr("You have not written a profile yet. Keyword: profile") if me else tr("{name} has not written a profile.", name=name))
    buttons = [(tr("Send Message"), WRITE), (tr("Stop Ignoring") if ignored else tr("Ignore"), IGNORE + PICKED_ONE), (tr("Eject"), EJECT + PICKED_ONE)]
    return windows.page("person", name, text, [] if me else buttons[:2 + owner])


def message_window(name: str) -> bytes:
    """AOL's own window for an instant message, with the name filled in and the cursor in the field for the text."""
    a = fdo.atom
    return fdo.stream(a(fdo.INVOKE_LOCAL, NEW_MESSAGE), a(windows.CONTEXT_TAG, TO_FIELD), a(windows.REPLACE, _text(name)[:-1]),
                      a(windows.END_DATA), a(windows.END_CONTEXT), a(windows.CONTEXT_TAG, MESSAGE_FIELD), a(windows.FOCUS),
                      a(windows.END_CONTEXT), a(windows.UPDATE), a(fdo.WAIT_OFF))


def list_window(rooms: list, message: str = "", response_id: bytes = b"", only_public: bool = False, kind: int = SERVERS, found: bool = False,
                works=lambda keyword: True) -> bytes:
    """AOL 7.0's Chat Room Listings: which rooms there are, those of the server or those of members, or ``found`` by a search."""
    a, show = fdo.atom, lambda what: windows.ask(SHOW + bytes([what]))
    part = lambda name, action=b"", first=False: services.shown("chatlist", name, first, action)
    chosen = lambda token: fdo.stream(a(windows.START_EXTRACT), a(windows.BUFFER_TOKEN, token), a(windows.CONTEXT_TAG, ROOMS_TAG),
                                      a(windows.GET_DATA), a(windows.END_CONTEXT), a(windows.END_EXTRACT), a(windows.SEND_BUFFER))
    listing = lambda tag, lines, x, y, width, height: [
        a(windows.START_SIBLING, bytes([windows.LIST])), *([a(windows.TAG, tag)] if tag else []), a(windows.TABS, COUNT_AT), *layout.place(x, y, width, height),
        a(windows.FONT, windows.SMALL), *windows.choices(lines, 30, 4)[2:]]
    links = lambda *pairs: "<BR>".join(f"- {layout.link(keyword, tr(words))}" for keyword, words in pairs if works(keyword))
    atoms = [a(windows.RESPONSE_ID, response_id)] if response_id else []
    atoms += [*layout.window("chatlist", tr("AOL Chat Room Listings"), 602, 418, services.PANEL), *part("head", first=True), *part("main"), *part("help"),
              *layout.text(f"<B>{tr('Search All Chats by Topic:')}</B>", 10, 70, 190, 16),
              a(windows.START_SIBLING, bytes([windows.EDIT])), a(windows.TAG, TYPED_TAG), a(windows.SIZE, bytes([MAX_NAME, 1]) + MAX_NAME.to_bytes(2, "big")),
              *layout.place(10, 86, 144, 22), a(windows.WRITABLE, b"\1"), a(windows.END_DATA),
              *part("search", _send_typed(FIND)), a(windows.DEFAULT, b"\1"),
              *layout.text(html.escape(message, quote=False).replace("\n", "<BR>"), 222, 66, 196, 54),
              *part("tab1on" if kind == SERVERS else "tab1off", show(SERVERS)), *part("tab2on" if kind == MEMBERS else "tab2off", show(MEMBERS)),
              *(atom for name in ("steps", "left", "gap", "right", "low") for atom in part(name)),
              *listing(b"", [(tr("Found") if found else tr("Members' Rooms") if kind == MEMBERS else tr("This Server"), show(kind))], 16, 203, 144, 177),
              *listing(ROOMS_TAG, [(room_line(name, people), GO_IN + i.to_bytes(2, "big")) for i, (name, people) in enumerate(rooms)], 166, 203, 239, 161),
              *part("go", chosen(GO)), *part("who", chosen(WHO)), *part("more"),
              *layout.text(f"<B>{tr('Make new friends online')}</B><BR>" + links(("chatnow", "Chat Now"), ("memberdirectory", "Member Directory"), ("slingo", "Slingo Room")), 432, 72, 168, 72)]
    if not only_public:
        atoms += [*part("own", show(START)), *part("private", show(PRIVATE))]
    atoms += [*layout.text(f"<B>{tr('HOT STUFF!')}</B><BR>" + links(("games", "Play Free Online Games"), ("radio", "Listen to Radio"), ("boards", "Message Boards")), 432, 222, 168, 72),
              *layout.text(f"<B>{tr('Express Yourself')}</B>", 432, 314, 168, 17), *part("face"),
              *layout.text(links(("dice", "Roll dice"), ("lolonline", "Smileys and LOL")), 495, 338, 106, 50),
              *layout.text(tr("AOL Keyword: Chat Room Listings"), 386, 400, 214, 17)]
    return fdo.stream(*atoms, a(windows.END_OBJECT), a(windows.CONTEXT_TAG, TYPED_TAG), a(windows.FOCUS), a(windows.END_CONTEXT), a(windows.UPDATE), a(fdo.WAIT_OFF))


COUNT_AT = bytes([8])  # where the names of the rooms start, in characters


def room_line(name: str, people: int) -> str:
    """How a room is listed. As in AOL, an empty one has no number."""
    return f"{people or ' '}\t{name}"


def start_window(response_id: bytes = b"") -> bytes:
    return _question("startchat", tr("Start Your Own Chat"), [tr("Type a name for your room. Everyone can see it in the list and come in."), "", tr("If the room exists, you enter it.")],
                     4, tr("Room:"), "", MAX_NAME, tr("Enter"), ENTER, response_id)


def directory_window(message: str = "", response_id: bytes = b"", entries=()) -> bytes:
    """A field for words to find members by, and those found."""
    lines = [message or tr("Type words to look for in screen names and profiles."), "",
             tr("Only members who wrote a profile are listed. To be listed yourself, use keyword: profile.")]
    return _question("memberdirectory", tr("Member Directory"), lines, 5, tr("Find:"), "", MAX_WORDS, tr("Search"), SEARCH, response_id,
                     entries=entries, chosen=FOUND)


def _send_typed(token: bytes) -> bytes:
    """What a button does that sends ``token`` with what was typed."""
    a = fdo.atom
    return fdo.stream(a(windows.START_EXTRACT), a(windows.BUFFER_TOKEN, token), a(windows.CONTEXT_TAG, TYPED_TAG),
                      a(windows.GET_DATA), a(windows.END_CONTEXT), a(windows.END_EXTRACT), a(windows.SEND_BUFFER))


def member_window(message: str = "", response_id: bytes = b"") -> bytes:
    """A field for the screen name of a member whose profile to show."""
    lines = [*([message, ""] if message else []), tr("Type a screen name to see that member's profile.")]
    return _question("memberprofile", tr("Member Profile"), lines, 4, tr("Name:"), "", 16, "OK", LOOK_UP, response_id)


def _question(key: str, title: str, lines: list, height: int, label: str, typed: str, longest: int, button: str, token: bytes,
              response_id: bytes, more=(), entries=(), chosen: bytes = b"") -> bytes:
    """A window with text, a field, and a button that sends ``token`` with what was typed. ``more``: (label, action) of others.
    ``entries``: lines of a list; a double click on one sends ``chosen`` and its number, from 0."""
    a, yes = fdo.atom, b"\1"
    body = windows.text_bytes("\n".join(lines))
    atoms = [a(windows.RESPONSE_ID, response_id)] if response_id else []
    atoms += [a(windows.PRESET_GID, windows.window_id(key)),
              a(windows.START_OBJECT, bytes([windows.WINDOW]) + windows.text_bytes(title)),
              a(windows.ORIENTATION, windows.COLUMN), a(windows.POSITION, windows.CENTER), windows.color(windows.FACE, windows.CREAM),
              *windows.head(title, windows.PICTURES.get(key, "")), a(windows.START_SIBLING, bytes([windows.VIEW])), a(windows.SIZE, bytes([44, height]))]
    atoms += [a(windows.APPEND, body[i:i + windows.TEXT_CHUNK]) for i in range(0, len(body), windows.TEXT_CHUNK)]
    listed = windows.choices([(entry, chosen + i.to_bytes(2, "big")) for i, entry in enumerate(entries)], 44, 8)
    others = [atom for text, action in more for atom in (a(windows.START_SIBLING, bytes([windows.BUTTON]) + windows.text_bytes(f"  {text}  ")), *windows.colors(),
                                                         a(windows.SELECT_ACTION, action))]
    return fdo.stream(
        *atoms, a(windows.END_DATA), *listed,
        a(windows.START_SIBLING, bytes([windows.EDIT]) + windows.text_bytes(label)), a(windows.TAG, TYPED_TAG),
        a(windows.SIZE, bytes([longest + 4, 1]) + longest.to_bytes(2, "big")), a(windows.TITLE_LEFT, b"\0"),
        a(windows.WRITABLE, yes), *([a(windows.APPEND, windows.text_bytes(typed))] if typed else []), a(windows.END_DATA),
        a(windows.START_SIBLING, bytes([windows.GROUP])), a(windows.ORIENTATION, windows.ROW),
        a(windows.START_OBJECT, bytes([windows.BUTTON]) + windows.text_bytes(f"  {button}  ")), *windows.colors(), a(windows.DEFAULT, yes),
        a(windows.SELECT_ACTION, _send_typed(token)), *others, a(windows.END_OBJECT), a(windows.END_OBJECT),
        a(windows.CONTEXT_TAG, TYPED_TAG), a(windows.FOCUS), a(windows.END_CONTEXT), a(windows.UPDATE), a(fdo.WAIT_OFF))
