"""Build AOL windows out of atoms."""
import zlib

import art
import fdo
from language import tr

GROUP, WINDOW, LIST, BUTTON, LABEL, VIEW, EDIT = 0, 1, 4, 6, 7, 8, 9  # object types
START_OBJECT, START_SIBLING, END_OBJECT, CLOSE = (1, 0), (1, 1), (1, 2), (1, 3)
RESPONSE_ID = (1, 7)     # ties a reply to the request that asked for it
CONTEXT_RESPONSE = (1, 8)  # select the window a request came from
CONTEXT_GID = (1, 9)     # select a window by its id
CONTEXT_TAG, END_CONTEXT = (1, 10), (1, 29)  # select a field by its tag, and leave it
UPDATE, APPEND, PRESET_GID, END_DATA = (1, 17), (1, 20), (1, 22), (1, 73)
REPLACE, FOCUS = (1, 21), (1, 53)
SELECT_ACTION = (2, 4)   # what a button does
CRITERION, ACTION = (2, 0), (2, 3)  # what happens on another event
CLOSING = b"\2"
SEND_TOKEN_ARG = (14, 12)
ORIENTATION, SIZE, POSITION = (16, 8), (16, 23), (16, 64)
DEFAULT, TAG, TITLE_LEFT, HIDE_TYPING, WRITABLE = (16, 2), (16, 11), (16, 17), (16, 34), (16, 39)
START_EXTRACT, GET_DATA, END_EXTRACT = (3, 2), (3, 6), (3, 7)  # collect form fields
BUFFER_TOKEN, SEND_BUFFER = (4, 6), (4, 8)
COLUMN, ROW, CENTER, CORNER = b"\x43", b"\x03", b"\x05", b"\1"
CREAM = "fffbf0"         # the windows of AOL 7.0 have this color, with blue buttons
FACE, INK, LIGHT, DARK, SHADOW, STYLE, FONT = (16, 82), (16, 83), (16, 84), (16, 85), (16, 96), (16, 88), (16, 10)
WORDS = (16, 24)         # those on a label or button
SMALL, SMALL_BOLD, BOLD, LARGE = b"\0\x08\0", b"\0\x08\1", b"\0\x0a\1", b"\0\x10\1"  # fonts: family, size, 1 for bold
BLUE_BUTTON = ("006daa", "ffffff", "91b6ff", SMALL)  # color, text, upper edge, font: as AOL's own
CHOSEN = b"\1"           # the event of a click, or a double click in a list
SCROLLS, EDGE = (16, 3), (16, 4)  # a scroll bar and a border
MAKE_HTML, HTML_LINKS, HTML_DONE = (25, 0), (25, 4), (25, 15)  # a text view that shows HTML, with links
TABS = (16, 18)          # where columns start, in characters
RUN = (2, 1)             # make an event happen
PICTURES = {"setparentalcontrols": "h_lock", "setparentalcontrolskids": "h_lock", "setparentalcontrolsteen": "h_lock", "mailcontrols": "h_lock", "startchat": "h_chat",
            "chatnow": "h_chat", "lolonline": "h_chat", "dice": "h_chat", "chatoptions": "h_chat", "memberdirectory": "h_people", "memberprofile": "h_people", "person": "h_people",
            "news": "h_news", "aollive": "h_live", "help": "h_help"}  # next to the name of a window
OPEN_PAGE = b"zA"        # our own token: a button asks for page number n
SIGN_ON = b"zS"          # our own token: the sign-on form was sent
SIGN_UP, BACK = b"\1", b"\2"  # sent with it, alone: show the form for a new member, or the usual one again
TEXT_CHUNK = 200
IF_FOUND, SKIP_TO = (15, 19), (0, 7)  # if the last step worked, go on up to mark 1, or else from there to mark 2
MISSING_ART = b"fh"      # a window needs pictures AOL does not have, and stays hidden until it knows
ART_REQUEST = (0, 60)    # the number of the request for one picture, also in the answer
ART_ID, NO_SIZE, NO_ART = (27, 2), (27, 11), (27, 8)  # no size: goes on with the window


def number(key: str) -> int:
    """A stable number per page. It does not shift when pages are added."""
    return 50000 + zlib.crc32(key.encode()) % 15000


def window_id(key: str) -> bytes:
    """Opening a page again replaces its window, because the id is the same."""
    return b"\x20" + number(key).to_bytes(2, "big")


def text_bytes(text: str) -> bytes:
    """Windows 98 text: Latin-1, with CR LF line ends."""
    return "\r\n".join(text.splitlines()).encode("latin-1", "replace")


def color(kind: tuple, value: str) -> bytes:
    return fdo.atom(kind, bytes.fromhex(value))


def colors(look: tuple = BLUE_BUTTON) -> list:
    """Make a button look like those of AOL 7.0."""
    face, ink, light, font = look
    return [color(FACE, face), color(INK, ink), color(LIGHT, light), color(DARK, "010101"), color(SHADOW, "010101"),
            fdo.atom(STYLE, b"\2"), fdo.atom(FONT, font)]


def ask(request: bytes) -> bytes:
    """The action of a button that sends this to the server."""
    return fdo.atom(fdo.START_WAIT) + fdo.atom(SEND_TOKEN_ARG, request)


def head(title: str, picture: str = "") -> list:
    """The first thing in a window: its name in large letters, with a picture, as in AOL's Mailbox."""
    a = fdo.atom
    shown = [a(START_OBJECT, bytes([LABEL])), a(art.ART, art.picture(picture))] if picture else []
    return [a(START_OBJECT, bytes([GROUP])), a(ORIENTATION, ROW), *shown,
            a(START_SIBLING if shown else START_OBJECT, bytes([LABEL]) + text_bytes(title)), a(FONT, LARGE), color(INK, "003366"), a(END_OBJECT)]


def art_answers(asked: list, find=lambda number: []) -> list:
    """Answer a request for pictures. ``find`` gives the atoms of a picture, or [] if the server does not have it."""
    answers, request = [], b""
    for kind, data in asked:
        if kind == ART_REQUEST and len(data) == 4:
            request = data
        elif kind == ART_ID and request:
            parts = find(data)
            answers += [fdo.stream(fdo.atom(ART_REQUEST, request), *part) for part in ([parts] if parts else [[fdo.atom(NO_SIZE)], [fdo.atom(NO_ART)]])]
            request = b""
    return answers


def close(key: str) -> bytes:
    """Close this window if it is open. Without the test, AOL would close the one in front."""
    a = fdo.atom
    return fdo.stream(a(CONTEXT_GID, window_id(key)), a(IF_FOUND, b"\1\2"), a(CLOSE), a(UPDATE), a(SKIP_TO, b"\1"), a(SKIP_TO, b"\2"))


def choices(lines, width: int, height: int) -> list:
    """The atoms of a list of (text, request) lines. A double click on one sends its request."""
    atoms = [fdo.atom(START_SIBLING, bytes([LIST])), fdo.atom(SIZE, bytes([width, height]))]
    for i, (text, request) in enumerate(lines):
        atoms += [fdo.atom(START_SIBLING if i else START_OBJECT, bytes([BUTTON]) + text_bytes(text)),
                  fdo.atom(SELECT_ACTION, fdo.atom(fdo.START_WAIT) + fdo.atom(SEND_TOKEN_ARG, request))]
    return [*atoms, fdo.atom(END_OBJECT)] if lines else []


def page(key: str, title: str, text: str, buttons=(), response_id: bytes = b"", place: bytes = CENTER, height: int = 12, lines=(),
         html: str = "") -> bytes:
    """A window with text, a list if there are ``lines`` (see choices), and a row of (label, page key) buttons. In place of a
    key, bytes are the request to send. ``html``: the text with links, in its place."""
    a, body = fdo.atom, html.encode("latin-1", "xmlcharrefreplace") if html else text_bytes(text)
    atoms = [a(RESPONSE_ID, response_id)] if response_id else []
    atoms += [a(PRESET_GID, window_id(key)),
              a(START_OBJECT, bytes([WINDOW]) + text_bytes(title)), a(ORIENTATION, COLUMN), a(POSITION, place), color(FACE, CREAM),
              *head(title, PICTURES.get(key, "")), a(START_SIBLING, bytes([VIEW])), *([a(MAKE_HTML)] if html else []), a(SIZE, bytes([56, height])),
              *([a(HTML_LINKS, b"\1"), a(SCROLLS, b"\1")] if html else [])]  # with HTML_DONE there would be no scroll bar
    atoms += [a(APPEND, body[i:i + TEXT_CHUNK]) for i in range(0, len(body), TEXT_CHUNK)]
    atoms += [a(END_DATA), *choices(lines, 56, 10)]
    if buttons:
        atoms += [a(START_SIBLING, bytes([GROUP])), a(ORIENTATION, ROW)]
        for i, (label, target) in enumerate(buttons):
            request = target if isinstance(target, bytes) else OPEN_PAGE + number(target).to_bytes(2, "big")
            atoms += [a(START_SIBLING if i else START_OBJECT, bytes([BUTTON]) + text_bytes(f"  {label}  ")), *colors(),
                      a(SELECT_ACTION, ask(request))]
        atoms.append(a(END_OBJECT))
    return fdo.stream(*atoms, a(END_OBJECT), a(UPDATE), a(fdo.WAIT_OFF))


def _typing_form(name: str, title: str, message: str, rows: int, fields: list, button: str, others: list, typed: str = "") -> bytes:
    """``fields``: (label, characters, hide what is typed); ``typed`` is already in the first. The button sends them all as SIGN_ON; ``others`` are (label, what to send)."""
    a, yes = fdo.atom, b"\1"
    atoms = [a(PRESET_GID, window_id(name)),
             a(START_OBJECT, bytes([WINDOW]) + text_bytes(title)), a(ORIENTATION, COLUMN), a(POSITION, CENTER), color(FACE, CREAM),
             a(START_OBJECT, bytes([VIEW])), a(SIZE, bytes([44, rows])), a(APPEND, text_bytes(message)), a(END_DATA)]
    collect = [a(START_EXTRACT), a(BUFFER_TOKEN, SIGN_ON)]
    for tag, (label, size, hide) in enumerate(fields, 1):
        atoms += [a(START_SIBLING, bytes([EDIT]) + text_bytes(label)), a(SIZE, bytes([20, 1]) + size.to_bytes(2, "big")),
                  a(TAG, bytes([tag])), a(TITLE_LEFT, b"\0"), a(WRITABLE, yes), *([a(HIDE_TYPING, yes)] if hide else []),
                  *([a(APPEND, text_bytes(typed)), a(END_DATA)] if typed and tag == 1 else [])]
        collect += [a(CONTEXT_TAG, bytes([tag])), a(GET_DATA), a(END_CONTEXT)]
    atoms += [a(START_SIBLING, bytes([BUTTON]) + text_bytes(f"  {button}  ")), *colors(), a(DEFAULT, yes),
              a(SELECT_ACTION, fdo.stream(*collect, a(END_EXTRACT), a(SEND_BUFFER)))]
    for label, what in others:
        atoms += [a(START_SIBLING, bytes([BUTTON]) + text_bytes(f"  {label}  ")), *colors(), a(SELECT_ACTION, ask(SIGN_ON + what))]
    return fdo.stream(*atoms, a(END_OBJECT), a(CONTEXT_TAG, yes), a(FOCUS), a(END_CONTEXT), a(UPDATE), a(fdo.WAIT_OFF))


def sign_on_form(message: str, name_size: int, password_size: int, sign_up: bool = False) -> bytes:
    """Ask for a screen name and password; the button sends both as SIGN_ON."""
    return _typing_form("signon", tr("Sign On"), message, 3, [(tr("Screen Name:"), name_size, False), (tr("Password:"), password_size, True)], tr("Sign On"),
                        [(tr("Create a Screen Name"), SIGN_UP)] if sign_up else [])


def sign_up_form(message: str, name_size: int, password_size: int, code_size: int = 0, name: str = "") -> bytes:
    """For a new member. ``code_size`` is 0 if no invitation code is needed."""
    return _typing_form("signup", tr("Create a Screen Name"), message, 7,
                        [(tr("Screen Name:"), name_size, False), (tr("Password:"), password_size, True), (tr("Password again:"), password_size, True),
                         *([(tr("Invitation code:"), code_size, False)] if code_size else [])], tr("Create"), [(tr("Back"), BACK)], name)
