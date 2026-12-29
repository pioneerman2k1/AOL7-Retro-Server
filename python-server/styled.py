"""Lines of a chat room with fonts and colors.

AOL's field gives what was typed as HTML, and its window shows HTML. What strangers write must not reach the window
as it is: it could hold links, pictures or forms. So a line is taken apart into its words and a few styles, and new HTML
is made from those. In private rooms the relay does the same (setup-tool/styled98.c), because the server cannot.

A packed line is what a relay locks: the words, a zero, then the styles. Relays from before there were styles show the words.
"""
import html
import re

MOST_TEXT, MOST_STYLES, SIZE = 200, 9, 256
STYLES_AT = MOST_TEXT + 1  # their number, then for each: where it starts, look, font, red, green, blue
BOLD, ITALIC, UNDERLINE, SIZE_BIT, LARGEST = 1, 2, 4, 3, 5  # the look: three bits, then the size, 0 to 5
FONTS = ("Arial", "Arial Black", "Comic Sans MS", "Courier New", "Georgia", "Impact", "Tahoma", "Times New Roman", "Trebuchet MS", "Verdana")
USUAL = 2  # the size that is stored as 0
TAGS = ((BOLD, "B"), (ITALIC, "I"), (UNDERLINE, "U"))
LONGEST = 320  # bytes of HTML in a line: AOL shows 340, but at 380 its chat stops, and at 1,870 it crashes
LEFT_OUT = ("html", "head", "body", "title", "a", "img", "hr", "div", "span", "center", "script", "style")  # others stay as typed, such as <grin>
DEEPEST = 20  # fonts inside fonts
PLAIN = (0, 0, 0)  # look, font (0 is the first of FONTS, 2 the second), color
TOKEN = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9]*)([^>]*)>|<[!/?][^>]*>|&(#\d{1,3}|[A-Za-z]{2,5});|([^<&]+|[<&])", re.S | re.A)
GIVEN = re.compile(r"""([A-Za-z]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.A)
NAMED = {"lt": "<", "gt": ">", "amp": "&", "quot": '"', "nbsp": " "}


def parse(markup: str) -> tuple:
    """(words, [(where it starts, look, font, color)]) of what AOL's field sent."""
    words, styles, fonts, looks = [], [], [PLAIN], {BOLD: 0, ITALIC: 0, UNDERLINE: 0}

    def write(text):
        for c in text:
            c = " " if c < " " or "\x7f" <= c <= "\xa0" else c
            if len(words) == MOST_TEXT or c == " " and (not words or words[-1] == " "):
                continue
            size, font, color = fonts[-1]
            style = (sum(bit for bit, open_ in looks.items() if open_) | size << SIZE_BIT, font, color)
            if c != " " and style != (styles[-1][1:] if styles else PLAIN) and len(styles) < MOST_STYLES:
                styles.append((len(words), *style))
            words.append(c)

    for found in TOKEN.finditer(markup):
        close, tag, rest, entity, text = found.groups()
        tag = (tag or "").lower()
        if text:
            write(text)
        elif entity:
            number = int(entity[1:]) if entity[0] == "#" else 0
            write(chr(number) if 31 < number < 256 else NAMED.get(entity.lower(), found[0] if not number else " "))
        elif tag in ("b", "i", "u"):
            bit = {"b": BOLD, "i": ITALIC, "u": UNDERLINE}[tag]
            looks[bit] = max(0, looks[bit] + (-1 if close else 1))
        elif tag == "font" and close:
            if len(fonts) > 1:
                fonts.pop()
        elif tag == "font":
            size, font, color = fonts[-1]
            for name, *value in GIVEN.findall(rest):
                name, value = name.lower(), "".join(value)
                if name == "size" and value.isdecimal():
                    size = min(max(int(value[:3]), 1), LARGEST)
                elif name == "face":
                    font = next((i for i, known in enumerate(FONTS, 1) if known.lower() == value.lower()), 0)
                elif name == "color" and re.fullmatch(r"#[0-9A-Fa-f]{6}", value):
                    color = int(value[1:], 16)
            if len(fonts) == DEEPEST:
                fonts.pop()
            fonts.append((0 if size == USUAL else size, font if font > 1 else 0, color))  # what AOL shows anyway is no style
        elif tag in ("br", "p"):
            write(" ")
        elif tag and tag not in LEFT_OUT:
            write(found[0])
    while words and words[-1] == " ":
        words.pop()
    return "".join(words), styles


def _build(words: str, styles: list) -> str:
    """Only says what changes from one part to the next, to be short. It ends as it began, or AOL writes the next name in the last style."""
    out, before, at = [], PLAIN, 0
    for start, *style in [*styles, (len(words), *PLAIN)]:
        out.append(html.escape(words[at:start], quote=False))
        (old, old_font, old_color), (look, font, color) = before, style
        size, old_size = (min(n >> SIZE_BIT, LARGEST) for n in (look, old))
        out += [f"</{tag}>" for bit, tag in TAGS if old & ~look & bit]
        given = (f' FACE="{FONTS[max(font, 1) - 1]}"' * (font != old_font) + f" SIZE={size or USUAL}" * (size != old_size)
                 + f' COLOR="#{color:06x}"' * (color != old_color))
        out += [f"<FONT{given}>"] * bool(given) + [f"<{tag}>" for bit, tag in TAGS if look & ~old & bit]
        before, at = style, start
    return "".join(out) + " " * bool(styles)


def markup(words: str, styles: list) -> str:
    """HTML for the window, with nothing in it but the words and these styles. AOL breaks down over long lines,
    so if it gets too long, the last styles are left out, and then the last words."""
    styles = list(styles)
    while len(made := _build(words, styles)) > LONGEST and styles:
        styles.pop()
    while len(made) > LONGEST:
        words = words[:-1]
        made = _build(words, [])
    return made


def pack(words: str, styles: list) -> bytes:
    raw = words.encode("latin-1", "replace")[:MOST_TEXT].ljust(STYLES_AT, b"\0") + bytes([len(styles)])
    return (raw + b"".join(bytes([start, look, font]) + color.to_bytes(3, "big") for start, look, font, color in styles)).ljust(SIZE, b"\0")


def unpack(raw: bytes) -> tuple:
    """Raises nothing: whatever does not make sense is left out."""
    words = "".join(c if " " <= c <= "~" or c > "\xa0" else " " for c in raw[:MOST_TEXT].split(b"\0")[0].decode("latin-1"))
    styles, last = [], -1
    for i in range(min(raw[STYLES_AT], MOST_STYLES)):
        start, look, font, *color = raw[STYLES_AT + 1 + 6 * i:STYLES_AT + 7 + 6 * i]
        if not last < start < len(words):
            break
        styles.append((last := start, look & 63 if look >> SIZE_BIT & 7 != USUAL else look & 7, font if 1 < font <= len(FONTS) else 0, int.from_bytes(bytes(color), "big")))
    return words, styles
