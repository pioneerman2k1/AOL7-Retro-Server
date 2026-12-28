"""Build AOL windows out of atoms."""
import zlib

import fdo

GROUP, WINDOW, LIST, BUTTON, VIEW, EDIT = 0, 1, 4, 6, 8, 9  # object types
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
OPEN_PAGE = b"zA"        # our own token: a button asks for page number n
SIGN_ON = b"zS"          # our own token: the sign-on form was sent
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


def page(key: str, title: str, text: str, buttons=(), response_id: bytes = b"", place: bytes = CENTER, height: int = 12, lines=()) -> bytes:
    """A window with text, a list if there are ``lines`` (see choices), and a row of (label, page key) buttons. In place of a
    key, bytes are the request to send."""
    a, body = fdo.atom, text_bytes(text)
    atoms = [a(RESPONSE_ID, response_id)] if response_id else []
    atoms += [a(PRESET_GID, window_id(key)),
              a(START_OBJECT, bytes([WINDOW]) + text_bytes(title)), a(ORIENTATION, COLUMN), a(POSITION, place),
              a(START_OBJECT, bytes([VIEW])), a(SIZE, bytes([56, height]))]
    atoms += [a(APPEND, body[i:i + TEXT_CHUNK]) for i in range(0, len(body), TEXT_CHUNK)]
    atoms += [a(END_DATA), *choices(lines, 56, 10)]
    if buttons:
        atoms += [a(START_SIBLING, bytes([GROUP])), a(ORIENTATION, ROW)]
        for i, (label, target) in enumerate(buttons):
            request = target if isinstance(target, bytes) else OPEN_PAGE + number(target).to_bytes(2, "big")
            action = fdo.atom(fdo.START_WAIT) + a(SEND_TOKEN_ARG, request)
            atoms += [a(START_SIBLING if i else START_OBJECT, bytes([BUTTON]) + text_bytes(label)),
                      a(SELECT_ACTION, action)]
        atoms.append(a(END_OBJECT))
    return fdo.stream(*atoms, a(END_OBJECT), a(UPDATE), a(fdo.WAIT_OFF))


def sign_on_form(message: str, name_size: int, password_size: int) -> bytes:
    """Ask for a screen name and password; the button sends both as SIGN_ON."""
    a, yes = fdo.atom, b"\1"
    atoms = [a(PRESET_GID, window_id("signon")),
             a(START_OBJECT, bytes([WINDOW]) + b"Sign On"), a(ORIENTATION, COLUMN), a(POSITION, CENTER),
             a(START_OBJECT, bytes([VIEW])), a(SIZE, bytes([44, 3])), a(APPEND, text_bytes(message)), a(END_DATA)]
    for tag, (label, size) in enumerate((("Screen Name:", name_size), ("Password:", password_size)), 1):
        atoms += [a(START_SIBLING, bytes([EDIT]) + label.encode()), a(SIZE, bytes([20, 1]) + size.to_bytes(2, "big")),
                  a(TAG, bytes([tag])), a(TITLE_LEFT, b"\0"), a(WRITABLE, yes)]
    atoms.append(a(HIDE_TYPING, yes))  # the last field, the password
    collect = [a(START_EXTRACT), a(BUFFER_TOKEN, SIGN_ON)]
    for tag in (1, 2):
        collect += [a(CONTEXT_TAG, bytes([tag])), a(GET_DATA), a(END_CONTEXT)]
    atoms += [a(START_SIBLING, bytes([BUTTON]) + b"Sign On"), a(DEFAULT, yes),
              a(SELECT_ACTION, fdo.stream(*collect, a(END_EXTRACT), a(SEND_BUFFER)))]
    return fdo.stream(*atoms, a(END_OBJECT), a(UPDATE), a(fdo.WAIT_OFF))
