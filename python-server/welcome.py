"""The Welcome window, laid out like the one of AOL 7.0 in October 2001 (a screenshot of it exists): a blue bar with four
buttons, a band on top, a large story with a picture, smaller ones below, two boxes on the right and a band at the bottom.

The pictures are ours (pictures/draw.py) and everything leads somewhere on this server. The text comes from
content/welcome.txt: its first line is the title, and what is above {headlines} is the large story. {buttons: ...} is
the bottom band.
"""
import datetime
import html
import struct
import zlib
from functools import lru_cache
from pathlib import Path

import fdo
import pages
import sites
import windows

PICTURES = Path(__file__).with_name("pictures")
WIDTH, HEIGHT = 594, 425
SIDE = 106
BLUE, PALE, LILAC, BAND, WHITE = "006699", "ccffff", "ccccff", "99ccff", "ffffff"  # all of them exist on screens with 256 colors
BUTTONS = (("mail", "mail"), ("boards", "boards"), ("calendar", "calendar"), ("chat", "chat"))  # picture, keyword
PLACES = (("Go to Internet", "internet"), ("Parental Controls", "parentalcontrols"), ("Stock Quotes", "quotes"), ("My Horoscope", "horoscopes"),
          ("Maps & Directions", "maps"), ("Mail Controls", "mailcontrols"), ("Member Directory", "memberdirectory"), ("My AOL", "myaol"), ("Preferences", "preferences"))
MOST_PLACES, MOST_STORIES, MOST_SOON, MOST_LINKS = 6, 4, 3, 6
FREE = b"\x5b"  # orientation: what is inside has its own place, in pixels
GROUP, LABEL = 0, 7
MAKE_HTML, HTML_DONE = (25, 0), (25, 15)
WIDE, HIGH, LEFT, TOP, FACE, INK = (16, 78), (16, 79), (16, 80), (16, 81), (16, 82), (16, 83)
ACROSS, DOWN, EDGE = (16, 0), (16, 3), (16, 4)  # scroll bars and a border
FILLED, CLEAR = (16, 37), (16, 39)  # whether text has a background of its own
ART, STYLE, TIP = (16, 14), (16, 88), (16, 193)
EXACT_SIZE, EXACT_PLACES = (16, 77), (16, 94)  # of a window: without these, AOL puts everything one below the other
PICTURE_ONLY = b"\x09"
GIF = 5
ART_SIZE, ART_DATA, ART_END = (27, 9), (27, 5), (27, 13)
PIECE = 600


def _packed(gif: bytes) -> bytes:
    """A GIF with the header AOL keeps in front of every picture."""
    width, height = struct.unpack("<HH", gif[6:10])
    return struct.pack("<HHHIIBBHHHIIIHHH", 1, 1, 1, len(gif) + 36, 1, GIF, 2, width, height, 0, len(gif), 36, 0, 0, 0xFD80, 0) + gif


@lru_cache
def _pictures() -> dict:
    """{name: (number, data)}. The number is made from the data, because AOL keeps every picture it has seen."""
    packed = {path.stem: _packed(path.read_bytes()) for path in sorted(PICTURES.glob("*.gif"))}
    return {name: (b"\1" + (0x700000 | zlib.crc32(data) & 0xFFFFF).to_bytes(3, "big"), data) for name, data in packed.items()}


def picture(name: str) -> bytes:
    """Its number. A file that is missing gets one the server has nothing for, and AOL leaves that place empty."""
    return _pictures().get(name, (b"\1\x70\0\0", b""))[0]


def art(number: bytes) -> list:
    """The atoms of an answer that carry a picture, or [] if it is not one of ours."""
    data = next((data for found, data in _pictures().values() if found == number), b"")
    if not data:
        return []
    width, height = struct.unpack_from("<HH", data, 16)
    return [fdo.atom(ART_SIZE, struct.pack(">HH", width, height)),
            *(fdo.atom(ART_DATA, data[i:i + PIECE]) for i in range(0, len(data), PIECE)), fdo.atom(ART_END)]


def keywords() -> list:
    """What the buttons lead to."""
    return [keyword for _, keyword in BUTTONS]


def _place(x: int, y: int, width: int, height: int, color: str = "") -> list:
    number = lambda n: n.to_bytes(1 if n < 128 else 2, "big")
    return [*(fdo.atom(kind, number(n)) for kind, n in ((LEFT, x), (TOP, y), (WIDE, width), (HIGH, height))),
            *([fdo.atom(FACE, bytes.fromhex(color))] if color else [])]


def _link(keyword: str, text: str) -> str:
    return f'<A HREF="aol://1722:{html.escape(keyword)}">{html.escape(text)}</A>'


def _text(words: str, x: int, y: int, width: int, height: int, size: int = 8) -> list:
    """Text with links, without scroll bars. What is behind it shows through.
    It ends in a space: AOL counts the empty area after a link at the very end as part of the link."""
    body = f'<HTML><FONT FACE="Arial" SIZE=2 PTSIZE={size} COLOR="#000000">{words}&nbsp;</FONT></HTML>'.encode("latin-1", "xmlcharrefreplace")
    return [fdo.atom(windows.START_SIBLING, bytes([windows.VIEW])), fdo.atom(MAKE_HTML), *_place(x, y, width, height), fdo.atom(HTML_DONE),
            *(fdo.atom(kind, b"\0") for kind in (ACROSS, DOWN, EDGE, FILLED)), fdo.atom(CLEAR, b"\1"),
            *(fdo.atom(windows.APPEND, body[i:i + windows.TEXT_CHUNK]) for i in range(0, len(body), windows.TEXT_CHUNK)), fdo.atom(windows.END_DATA)]


def _box(color: str, words: str, x: int, y: int, width: int, height: int, size: int = 8) -> list:
    """Text on a colored box. Its place counts from the corner of the window too."""
    text = _text(words, x + 5, y + 5, width - 8, height - 8, size)
    text[0] = fdo.atom(windows.START_OBJECT, bytes([windows.VIEW]))
    return [fdo.atom(windows.START_SIBLING, bytes([GROUP])), fdo.atom(windows.ORIENTATION, FREE), *_place(x, y, width, height, color),
            fdo.atom(EXACT_SIZE, b"\1"), fdo.atom(EXACT_PLACES, b"\1"), *text, fdo.atom(windows.END_OBJECT)]


def _shown(name: str, x: int, y: int, width: int, height: int, first: bool = False) -> list:
    return [fdo.atom(windows.START_OBJECT if first else windows.START_SIBLING, bytes([LABEL])), *_place(x, y, width, height), fdo.atom(ART, picture(name))]


def _button(name: str, tip: str, keyword: str, x: int, y: int, width: int, height: int) -> list:
    request = windows.OPEN_PAGE + windows.number(keyword).to_bytes(2, "big")
    return [fdo.atom(windows.START_SIBLING, bytes([windows.BUTTON])), *_place(x, y, width, height, BLUE), fdo.atom(STYLE, PICTURE_ONLY),
            fdo.atom(TIP, windows.text_bytes(tip)), fdo.atom(ART, picture(name)),
            fdo.atom(windows.SELECT_ACTION, fdo.atom(fdo.START_WAIT) + fdo.atom(windows.SEND_TOKEN_ARG, request))]


def window(name: str, works, mail: bool, soon: list, boards: int, chat: bool = True, response_id: bytes = b"") -> bytes:
    """``works`` tells whether a keyword leads somewhere, ``soon`` is from the calendar, ``boards`` the number of new messages."""
    _, title, story = pages.load("welcome", name)
    raw = (pages.FOLDER / "welcome.txt").read_text(encoding="utf-8")
    story = pages.re.sub(r"\{buttons:[^}]*\}", "", raw.partition("\n")[2]).partition("{headlines}")
    lead = [html.escape(line.replace("{name}", name).strip()) for line in story[0].strip().splitlines()]
    after = " ".join(html.escape(line.replace("{name}", name).strip()) for line in story[2].strip().splitlines())
    if lead and lead[-1].endswith(":"):  # "AOL News:", the head of the list
        lead.pop()
    stories = "<BR>".join(f"&#149; {_link(k, pages.title_of(k))}" for k in pages.stories()[:MOST_STORIES]) if story[1] else ""
    today = datetime.date.today()
    dates = "<BR>".join(f"<B>{html.escape(when)}:</B> {html.escape(what[:40])}" for when, what in soon[:MOST_SOON]) or "Nothing in your calendar."
    places = "<BR>".join(f"&#149; {_link(k, text)}" for text, k in [p for p in PLACES if works(p[1])][:MOST_PLACES])
    band = " &nbsp;&nbsp; ".join(f"&#149; <B>{_link(k, pages.label(k))}</B>" for k in pages.chosen(raw)[:MOST_LINKS])

    a = fdo.atom
    atoms = [a(windows.RESPONSE_ID, response_id)] if response_id else []
    atoms += [a(windows.PRESET_GID, windows.window_id("welcome")), a(windows.START_OBJECT, bytes([windows.WINDOW]) + windows.text_bytes(title)),
              a(windows.ORIENTATION, FREE), a(WIDE, WIDTH.to_bytes(2, "big")), a(HIGH, HEIGHT.to_bytes(2, "big")), a(FACE, bytes.fromhex(WHITE)),
              a(windows.POSITION, windows.CENTER), a(DOWN, b"\0"), a(EXACT_SIZE, b"\1"), a(EXACT_PLACES, b"\1"), *_shown("emblem", 0, 0, SIDE, 86, first=True)]
    for i, (image, keyword) in enumerate(BUTTONS):
        new = keyword == "mail" and mail
        if keyword != "chat" or chat:
            atoms += _button("mailnew" if new else image, "You have new mail" if new else pages.label(keyword), keyword, 0, 92 + i * 66, SIDE, 62)
    atoms += [*_shown("banner", SIDE, 0, 394, 34),
              *_text(f"<B>{today:%b} {today.day}</B>", 506, 9, 84, 18),
              *_text(f'<FONT PTSIZE=14><B>{html.escape(title)}</B></FONT><BR><BR>{"<BR>".join(lead)}', 114, 46, 146, 144, size=9),
              *_shown("computer", 266, 50, 180, 134),
              *_shown("paper", 116, 204, 58, 58),
              *_text(f"<B>{_link('news', 'AOL News')}</B><BR>{stories}<BR><BR>{after}", 182, 200, 266, 154),
              *_box(PALE, f"<B>{today:%A}</B> &nbsp; {_link('calendar', 'Change')}<BR><BR>{dates}<BR><BR><B>New on the boards:</B> "
                     + (_link("boards", f"{boards} message{'s' * (boards != 1)}") if boards else "nothing new"), 454, 42, 134, 158),
              *_box(LILAC, f"<B>My Places</B> &nbsp; {_link('keywords', 'More')}<BR><BR>{places}", 454, 204, 134, 142),
              *_text("<B>AOL Keyword: Welcome</B>", 400, 347, 192, 18),
              *_shown("corner", 0, 369, SIDE, 56),
              *_box(BAND, band, SIDE, 369, WIDTH - SIDE, 56, size=9)]
    return fdo.stream(*atoms, a(windows.END_OBJECT), a(windows.UPDATE), a(fdo.WAIT_OFF))
