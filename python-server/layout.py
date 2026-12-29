"""Windows in which everything has its own place, in pixels."""
import html

import art
import fdo
import windows

FREE = b"\x5b"  # orientation: what is inside has its own place, in pixels
GROUP, LABEL = windows.GROUP, windows.LABEL
WIDE, HIGH, LEFT, TOP, FACE, INK = (16, 78), (16, 79), (16, 80), (16, 81), (16, 82), (16, 83)
ACROSS, DOWN, EDGE = (16, 0), windows.SCROLLS, windows.EDGE  # scroll bars and a border
FILLED, CLEAR = (16, 37), (16, 39)  # whether text has a background of its own
STYLE, TIP = (16, 88), (16, 193)
EXACT_SIZE, EXACT_PLACES = (16, 77), (16, 94)  # of a window: without these, AOL puts everything one below the other
PICTURE_ONLY = b"\x09"
HIDDEN = (16, 7)


def place(x: int, y: int, width: int, height: int, color: str = "") -> list:
    number = lambda n: n.to_bytes(1 if n < 128 else 2, "big")
    return [*(fdo.atom(kind, number(n)) for kind, n in ((LEFT, x), (TOP, y), (WIDE, width), (HIGH, height))),
            *([fdo.atom(FACE, bytes.fromhex(color))] if color else [])]


def window(key: str, title: str, width: int, height: int, color: str) -> list:
    """The start of a window. What follows starts with START_OBJECT for the first thing, then START_SIBLING."""
    a, size = fdo.atom, lambda n: n.to_bytes(2, "big")
    return [a(windows.PRESET_GID, windows.window_id(key)), a(windows.START_OBJECT, bytes([windows.WINDOW]) + windows.text_bytes(title)),
            a(windows.ORIENTATION, FREE), a(WIDE, size(width)), a(HIGH, size(height)), a(FACE, bytes.fromhex(color)),
            a(windows.POSITION, windows.CENTER), a(DOWN, b"\0"), a(EXACT_SIZE, b"\1"), a(EXACT_PLACES, b"\1")]


def button(label: str, action: bytes, x: int, y: int, width: int, height: int, look: tuple = windows.BLUE_BUTTON) -> list:
    """``action``: the atoms to run on a click."""
    return [fdo.atom(windows.START_SIBLING, bytes([windows.BUTTON]) + windows.text_bytes(label)), *windows.colors(look), *place(x, y, width, height),
            fdo.atom(windows.SELECT_ACTION, action)]


def link(keyword: str, text: str) -> str:
    return f'<A HREF="aol://1722:{html.escape(keyword, quote=False)}">{html.escape(text, quote=False)}</A>'


def text(words: str, x: int, y: int, width: int, height: int, size: int = 8, first: bool = False) -> list:
    """Text with links, without scroll bars. What is behind it shows through.
    It ends in a space: AOL counts the empty area after a link at the very end as part of the link."""
    body = f'<HTML><FONT FACE="Arial" SIZE=2 PTSIZE={size} COLOR="#000000">{words}&nbsp;</FONT></HTML>'.encode("latin-1", "xmlcharrefreplace")
    return [fdo.atom(windows.START_OBJECT if first else windows.START_SIBLING, bytes([windows.VIEW])), fdo.atom(windows.MAKE_HTML), *place(x, y, width, height), fdo.atom(windows.HTML_DONE),
            *(fdo.atom(kind, b"\0") for kind in (ACROSS, DOWN, EDGE, FILLED)), fdo.atom(CLEAR, b"\1"),
            *(fdo.atom(windows.APPEND, body[i:i + windows.TEXT_CHUNK]) for i in range(0, len(body), windows.TEXT_CHUNK)), fdo.atom(windows.END_DATA)]


def box(color: str, words: str, x: int, y: int, width: int, height: int, size: int = 8) -> list:
    """Text on a colored box. Its place counts from the corner of the window too."""
    inside = text(words, x + 5, y + 5, width - 8, height - 8, size, first=True)
    return [fdo.atom(windows.START_SIBLING, bytes([GROUP])), fdo.atom(windows.ORIENTATION, FREE), *place(x, y, width, height, color),
            fdo.atom(EXACT_SIZE, b"\1"), fdo.atom(EXACT_PLACES, b"\1"), *inside, fdo.atom(windows.END_OBJECT)]


def shown(name: str, x: int, y: int, width: int, height: int, first: bool = False) -> list:
    return [fdo.atom(windows.START_OBJECT if first else windows.START_SIBLING, bytes([LABEL])), *place(x, y, width, height), fdo.atom(art.ART, art.picture(name))]


def fetched(names: list) -> list:
    """Pictures that are not shown, so that AOL already has them when a window needs them at once."""
    return [atom for name in names for atom in (fdo.atom(windows.START_SIBLING, bytes([LABEL])), *place(0, 0, 1, 1), fdo.atom(HIDDEN, b"\1"), fdo.atom(art.ART, art.picture(name)))]


def picture_button(name: str, tip: str, keyword: str, x: int, y: int, width: int, height: int, color: str) -> list:
    request = windows.OPEN_PAGE + windows.number(keyword).to_bytes(2, "big")
    return [fdo.atom(windows.START_SIBLING, bytes([windows.BUTTON])), *place(x, y, width, height, color), fdo.atom(STYLE, PICTURE_ONLY),
            fdo.atom(TIP, windows.text_bytes(tip)), fdo.atom(art.ART, art.picture(name)),
            fdo.atom(windows.SELECT_ACTION, fdo.atom(fdo.START_WAIT) + fdo.atom(windows.SEND_TOKEN_ARG, request))]
