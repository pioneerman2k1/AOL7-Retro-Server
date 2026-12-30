"""Draw the pictures of the Welcome window. They are our own: nothing in them comes from AOL.

    python pictures/draw.py        needs Pillow; the server itself does not

It draws everything twice. Pictures with words on them come out different the second time, with those of GERMAN, and are
kept in pictures/de.

Everything is drawn four times as large and then made smaller, for smooth edges. AOL keeps a picture under a number made
from its contents (see welcome.py), so a changed picture is fetched again.
"""
import io
import math
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE, BIG = Path(__file__).parent, 4
sys.path.insert(0, str(HERE.parent))
from services import PARTS  # noqa: E402: where the parts of the larger windows are

PANEL, PALE, YELLOW, WHITE, DARK = "#006699", "#cfe4f7", "#ffd23c", "#ffffff", "#12305c"
CREAM = "#fffbf0"
PLAIN = str.maketrans("äöüÄÖÜ", "aouAOU")
OUT = {"folder": HERE, "words": {}}  # where pictures go, and what to write in place of the English words
# words: in German, or (in German, size), where the usual size would not fit. The font has no sharp s, so use words without
GERMAN = {
    "You're online": "Sie sind online", "Mail Center": "Postamt", "You've Got Mail": "Sie haben Post", "Message Boards": "Foren", "My Calendar": "Mein Kalender",
    "People & Chat": "Leute & Chat", "Kids Only": "Für Kinder", "Help": "Hilfe", "HELP": ("HILFE", 10.5), "Welcome to AOL": "Willkommen bei AOL",
    "ON THIS": "AUF DIESEM", "Newsletters": "Newsletter", "AOL Keyword: Newsletter": "AOL-Stichwort: Newsletter",
    "SEND A PAGE": "PAGER-NACHRICHT", "Paging companies": "Pager-Anbieter",
    # Parental Controls
    "Parental Controls": "Kindersicherung", "FOR YOUR FAMILY": "FÜR IHRE FAMILIE",
    "Create Screen Names": ("AOL-Namen anlegen", 13), "Give each family member a": "Jedem in der Familie", "screen name with its own": "einen eigenen Namen", "password.": "mit Passwort.",
    "Set Parental Controls": ("Sicherung einstellen", 13), "See what the limits for": "Die Grenzen für Kids", "Kids and Teen are, and": "und Teen, und wer sie", "who can set them.": "einstellen kann.",
    "Getting Started &": "Erste Schritte und", "Common Questions": "häufige Fragen", "Recommend or": "Web-Seiten empfehlen", "Report Web Sites": "oder melden",
    "Explore AOL": "Mehr zur Sicherheit", "Neighborhood Watch": "bei AOL",
    # Sign On A Friend
    "Send a friend AOL today!": "Schicken Sie Freunden AOL!", "Sign on a friend to AOL, and you can": ("Bringen Sie Freunde zu AOL, und", 14), "MAKE AN EASY": ("BEKOMMEN SIE", 25),
    "Send free AOL": "Schicken Sie", "software to a": "Freunden heute", "friend today...": "AOL kostenlos...", "...and you": "...und Sie", "can get $50!": "bekommen $50!",
    "Full Offer Details": "Alle Einzelheiten", "Order Status": ("Stand der Bestellung", 11), "To:": "An:", "MY FRIEND": "MEINE FREUNDE", "123 Main Street": "Hauptweg 1", "Anytown, USA": "Irgendwo",
    "CLICK HERE TO": "HIER KLICKEN UND", "REFER YOUR FRIEND!": "FREUNDE WERBEN!",
    # Mail Center
    "Read Mail": "eMail lesen", "Write Mail": ("eMail schreiben", 11.5), "Address Book": "Adressbuch", "Send A Greeting": ("Karte schicken", 11.5), "E-Mail Invitation": ("Einladung per eMail", 11.5),
    "Newsletter": "Newsletter", "Member Directory": ("Mitgliederverzeichnis", 10.5), "Add Fun to E-Mail": "Mehr Freude mit eMail", "Learn smileys and shorthand": ("Smileys und Kürzel lernen", 12), "Greetings!": "Alles Gute!",
    # Chat Room Listings and the chat room
    "Created by People Connection": "Räume des Servers", "Created by AOL Members": "Räume von Mitgliedern", "Chat Room Listings": "Chat-Räume", "Main": ("Räume", 11.5), "Search": ("Suchen", 11.5),
    "Double-click to": "Doppelklick wählt", "choose a category:": "eine Kategorie:", "Double-click to enter a room:": "Doppelklick öffnet einen Raum:",
    "Category": "Kategorie", "People": "Leute", "Rooms": "Räume", "Go Chat": ("Hingehen", 11.5), "Who's Chatting": "Wer chattet?", "More": "Mehr",
    "Start Your Own Chat": "Eigenen Chat eröffnen", "Enter or Start Private Chat": "Privater Chat",
    "Chat Options": ("Chat-Optionen", 10.5), "Send": ("Senden", 11), "People Here": "Anwesend", "Ignore": ("Ignorieren", 10), "Eject": ("Entfernen", 10), "Member": "",
    # Radio@AOL
    "stop": "Stopp", "play": "Start", "volume": "Lautstärke", "More than 75 stations": "Mehr als 75 Sender", "October 2001": "Oktober 2001"}


class Picture:
    def __init__(self, width, height, color):
        self.size = width, height
        self.image = Image.new("RGB", (width * BIG, height * BIG), color)
        self.draw = ImageDraw.Draw(self.image)

    def shape(self, kind, *points, **more):
        points = [p * BIG for p in points]
        more = {k: int(v * BIG) if k in ("width", "radius") else v for k, v in more.items()}
        getattr(self.draw, kind)(points, **more)

    def text(self, x, y, words, size, color, anchor="mm", bold=0.0):
        words, size = said(words, size)
        font, plain = ImageFont.load_default(size * BIG), words.translate(PLAIN)
        self.draw.text((x * BIG, y * BIG), plain, color, font, anchor, stroke_width=int(bold * BIG), stroke_fill=color)
        left = x * BIG - font.getlength(plain) * {"l": 0, "m": .5, "r": 1}[anchor[0]]
        up, down = font.getmetrics()
        for i, letter in enumerate(words):
            if letter != plain[i]:  # the font has no umlauts: put the dots on
                box = font.getbbox(plain[i], anchor="ls")
                middle, dot = left + font.getlength(plain[:i]) + (box[0] + box[2]) / 2, size * BIG * .065 + bold * BIG * .4
                top = y * BIG + (up - down) / 2 + box[1] - dot * 1.9
                for side in (-1, 1):
                    at = middle + side * size * BIG * .13
                    self.draw.ellipse((at - dot, top - dot, at + dot, top + dot), color)

    def save(self, name):
        small = self.image.resize(self.size, Image.LANCZOS)
        keep(small, name)


def said(words, size):
    """What to write in place of these words, and in which size."""
    found = OUT["words"].get(words, words)
    return found if isinstance(found, tuple) else (found, size)


def keep(image, name):
    """Save it, unless it is the same as the English one."""
    data = io.BytesIO()
    image.quantize(64, dither=Image.Dither.NONE).save(data, "GIF", optimize=True)
    usual = HERE / f"{name}.gif"
    if OUT["folder"] == HERE or data.getvalue() != usual.read_bytes():
        (OUT["folder"] / f"{name}.gif").write_bytes(data.getvalue())


def cut(p, window, *only):
    """Save the parts of a whole window."""
    whole = p.image.resize(p.size, Image.LANCZOS)
    if window != "chatroom":  # there it would lose the red of two small signs
        whole = whole.quantize(200, dither=Image.Dither.NONE).convert("RGB")
    for part, (x, y, width, height, *_) in PARTS[window].items():
        if not only or part in only:
            keep(whole.crop((x, y, x + width, y + height)), f"{window}_{part}")


def globe(p, x, y, r, sea="#3f8fd0", lines=WHITE):
    p.shape("ellipse", x - r, y - r, x + r, y + r, fill=sea, outline=lines, width=1.2)
    p.shape("ellipse", x - r * .45, y - r, x + r * .45, y + r, outline=lines, width=1)
    p.shape("line", x - r, y, x + r, y, fill=lines, width=1)
    for up in (-.5, .5):
        p.shape("line", x - r * .86, y + r * up, x + r * .86, y + r * up, fill=lines, width=1)


def emblem():
    p = Picture(106, 86, PANEL)
    globe(p, 53, 32, 23)
    p.shape("arc", 18, 14, 88, 50, start=20, end=200, fill=YELLOW, width=3)
    p.shape("ellipse", 80, 19, 87, 26, fill=YELLOW)
    p.text(53, 71, "You're online", 12, WHITE, bold=.25)
    p.save("emblem")


def button(name, words, icon):
    p = Picture(106, 62, PANEL)
    icon(p)
    p.text(53, 49, words, 11.5, WHITE, bold=.3)
    p.save(name)


def mail(p, new=False):
    p.shape("rounded_rectangle", 34, 8, 72, 34, radius=2, fill=WHITE, outline=DARK, width=1)
    p.shape("line", 35, 10, 53, 23, 71, 10, fill=DARK, width=1.4)
    if new:
        p.shape("ellipse", 64, 2, 78, 16, fill="#e03a2f", outline=WHITE, width=1)
        p.text(71, 9, "!", 11, WHITE, bold=.4)


def boards(p):
    p.shape("rounded_rectangle", 32, 5, 74, 36, radius=2, fill="#b9803f", outline="#7a4f1f", width=2)
    p.shape("rectangle", 37, 10, 50, 20, fill=YELLOW)
    p.shape("rectangle", 54, 9, 69, 22, fill=WHITE)
    p.shape("rectangle", 40, 23, 56, 32, fill="#a9dcf5")
    for x, y in ((43, 10), (61, 9), (48, 23)):
        p.shape("ellipse", x - 1.5, y - 1.5, x + 1.5, y + 1.5, fill="#e03a2f")
    for y in (13, 16, 19):
        p.shape("line", 57, y, 66, y, fill="#8a98a8", width=1)


def calendar(p):
    p.shape("rounded_rectangle", 36, 6, 70, 37, radius=2, fill=WHITE, outline=DARK, width=1)
    p.shape("rectangle", 37, 7, 69, 14, fill="#e03a2f")
    for row in range(3):
        for column in range(5):
            x, y = 40 + column * 5.6, 17 + row * 6.4
            p.shape("rectangle", x, y, x + 3.8, y + 4.4, fill=YELLOW if (row, column) == (1, 3) else "#9cc3e6")


def chat(p):
    p.shape("rounded_rectangle", 28, 6, 60, 25, radius=7, fill=YELLOW)
    p.shape("polygon", 36, 23, 45, 23, 35, 32, fill=YELLOW)
    p.shape("rounded_rectangle", 48, 16, 79, 34, radius=7, fill=WHITE)
    p.shape("polygon", 64, 32, 73, 32, 74, 40, fill=WHITE)
    for x in (56, 63.5, 71):
        p.shape("ellipse", x - 1.7, 23.3, x + 1.7, 26.7, fill=DARK)


def head_picture(name, paint):
    """A picture for the head of a window, 50 by 40."""
    p = Picture(50, 40, CREAM)
    paint(p)
    p.save(f"h_{name}")


def bubbles(p):
    p.shape("rounded_rectangle", 3, 4, 33, 22, radius=7, fill=YELLOW, outline=DARK, width=1)
    p.shape("rounded_rectangle", 17, 15, 47, 33, radius=7, fill=PANEL, outline=DARK, width=1)
    p.shape("polygon", 34, 32, 42, 32, 43, 38, fill=PANEL)
    for x in (25, 32, 39):
        p.shape("ellipse", x - 1.7, 22.3, x + 1.7, 25.7, fill=WHITE)


def lock(p):
    p.shape("arc", 15, 3, 35, 29, start=180, end=360, fill=DARK, width=4)
    p.shape("rounded_rectangle", 10, 17, 40, 37, radius=3, fill=YELLOW, outline=DARK, width=1)
    p.shape("ellipse", 22, 21, 28, 27, fill=DARK)
    p.shape("polygon", 24, 25, 26, 25, 28, 33, 22, 33, fill=DARK)


def people(p):
    for x, color in ((33, "#7db8ee"), (17, PANEL)):
        p.shape("ellipse", x - 6, 4, x + 6, 16, fill=color, outline=DARK, width=1)
        p.shape("rounded_rectangle", x - 11, 18, x + 11, 44, radius=9, fill=color, outline=DARK, width=1)


def news(p):
    p.shape("polygon", 12, 5, 44, 2, 46, 35, 14, 37, fill="#b9c3cf")
    p.shape("rectangle", 8, 4, 41, 36, fill=WHITE, outline=DARK, width=1)
    p.text(24.5, 10, "NEWS", 10, DARK, bold=.5)
    p.shape("rectangle", 11, 17, 22, 27, fill=PANEL)
    for y in (18, 22, 26, 30, 33):
        p.shape("line", 25 if y < 29 else 11, y, 38, y, fill="#8a98a8", width=1.2)


def star(p, x=25):
    points = []
    for i in range(10):
        r, angle = (18, 7.5)[i % 2], math.radians(i * 36 - 90)
        points += [x + r * math.cos(angle), 21 + r * math.sin(angle)]
    p.shape("polygon", *points, fill=YELLOW, outline=DARK, width=1)


def question(p, x=25, edge=DARK):
    p.shape("ellipse", x - 17, 3, x + 17, 37, fill=PANEL, outline=edge, width=1)
    p.text(x, 20, "?", 28, WHITE, bold=.8)


def banner():
    p = Picture(394, 34, WHITE)
    for step, color in enumerate(("#6666cc", "#9999cc", "#99ccff", "#ccccff", "#ccffff")):  # colors that 256-color screens have
        p.shape("ellipse", -300, -170 - step * 14, 262 + step * 28, 204 + step * 14, fill=None, outline=color, width=30)
    p.shape("ellipse", -300, -150, 246, 184, fill="#6666cc")
    p.text(9, 17, "Welcome to AOL", 24, "#ffffff", "lm", bold=.5)
    p.save("banner")


def computer():
    """The large picture: a computer that is online, in front of a window at dusk."""
    p = Picture(180, 134, "#243a73")
    for y, color in enumerate(("#2b3f80", "#4a4f96", "#7b5ea0", "#b06d9c", "#dd8488", "#f3a771", "#f9c968")):
        p.shape("rectangle", 0, y * 14, 180, y * 14 + 14, fill=color)
    p.shape("ellipse", 128, 66, 158, 96, fill="#fff0b0")
    for x, w, h in ((0, 17, 38), (17, 14, 25), (31, 18, 46), (118, 16, 21), (134, 13, 34), (147, 17, 17), (164, 16, 41)):
        p.shape("rectangle", x, 100 - h, x + w, 100, fill="#1d2750")
        for i in range(int(h // 9)):
            p.shape("rectangle", x + 4, 104 - h + i * 9, x + 7, 107 - h + i * 9, fill=YELLOW if (x + i) % 3 else "#33407a")
    p.shape("rectangle", 0, 100, 180, 134, fill="#9a6235")
    p.shape("line", 0, 101, 180, 101, fill="#c58a55", width=2)
    p.shape("polygon", 72, 100, 112, 100, 120, 110, 64, 110, fill="#c9c2ad")
    p.shape("rounded_rectangle", 50, 30, 134, 101, radius=6, fill="#e6dfca", outline="#a59d85", width=1)
    p.shape("rounded_rectangle", 58, 38, 126, 88, radius=4, fill="#0d4f8c", outline="#8d866f", width=1.5)
    globe(p, 92, 63, 19)
    p.shape("ellipse", 121, 92, 125, 96, fill="#48d05a")
    p.shape("polygon", 46, 114, 138, 114, 146, 128, 38, 128, fill="#ded6bf", outline="#a59d85")
    for row in range(3):
        for i in range(12):
            x = 49 - row * 1.8 + i * (7 + row * .3)
            p.shape("rectangle", x, 116 + row * 4, x + 5, 118.4 + row * 4, fill="#f7f3e6")
    p.save("computer")


def paper():
    p = Picture(58, 58, "#dfe9f5")
    p.shape("polygon", 12, 10, 48, 6, 52, 48, 16, 52, fill="#b9c3cf")
    p.shape("rectangle", 8, 8, 46, 50, fill=WHITE, outline="#7b8794", width=1)
    p.text(27, 15, "NEWS", 11, DARK, bold=.5)
    p.shape("rectangle", 12, 23, 26, 35, fill="#5f9bd0")
    for y in range(24, 47, 4):
        p.shape("line", 30 if y < 37 else 12, y, 42, y, fill="#8a98a8", width=1.2)
    p.save("paper")


def corner():
    """The lower left corner: the name of the bottom band."""
    p = Picture(106, 56, "#1c2f63")
    p.text(53, 20, "ON THIS", 14, WHITE, bold=.4)
    p.text(53, 38, "SERVER", 18, "#7db8ee", bold=.6)
    p.save("corner")


def newsletters():
    """Head and foot of Newsletters: violet on fine cream lines."""
    violet, line = "#33167a", CREAM
    p = Picture(550, 68, WHITE)
    for y in range(0, 60, 2):
        p.shape("rectangle", 0, y, 550, y + 1, fill=line)
    p.shape("polygon", 0, 0, *(v for i in range(41) for v in (322 - i * 2, 7 + 24.5 - 24.5 * math.cos(i * math.pi / 40))), 0, 56, fill=violet)
    p.shape("rectangle", 0, 0, 550, 7, fill=violet)
    p.text(6, 27, "AOL", 18, WHITE, "lm", bold=.9)
    p.text(49, 26, "Newsletters", 34, WHITE, "lm", bold=.9)
    p.save("newsletters")
    p = Picture(550, 54, WHITE)
    for y in range(0, 54, 2):
        p.shape("rectangle", 0, y, 550, y + 1, fill=line)
    p.shape("polygon", 372, 54, 380, 44, 386, 39, 550, 39, 550, 54, fill=violet)
    p.text(546, 47, "AOL Keyword: Newsletter", 10.5, WHITE, "rm", bold=.2)
    p.save("newsletterfoot")


def sendpage():
    p = Picture(280, 146, WHITE)
    p.shape("ellipse", -14, 9, 318, 146, fill="#dcecec", outline="#a9d0d0", width=1)
    p.shape("ellipse", 10, 17, 330, 142, fill=WHITE)
    p.text(27, 28, "AOL", 21, "#000000", "lm", bold=.9)
    p.text(80, 28, "SEND A PAGE", 21, "#c23c12", "lm")
    p.shape("rectangle", 31, 117, 39, 125, fill="#6b1a1a")
    p.shape("rectangle", 28, 114, 36, 122, fill="#2f9a94")
    p.text(50, 120, "Paging companies", 14, "#0b86b8", "lm", bold=.5)
    whole = p.image
    for name, x, y, width, height in (("sendpage", 0, 0, 280, 46), ("sendpageside", 0, 46, 24, 62), ("sendpagelow", 0, 108, 280, 38)):  # text cannot be on a picture
        p.size, p.image = (width, height), whole.crop((x * BIG, y * BIG, (x + width) * BIG, (y + height) * BIG))
        p.save(name)


NAVY, SEA, DEEP = "#12305c", "#0099cc", "#006699"


def family(p, x, y, k=1.0):
    """A grown-up and a child who waves."""
    p.shape("rounded_rectangle", x, y + 26 * k, x + 38 * k, y + 60 * k, radius=15 * k, fill="#c4f0b4", outline="#000000", width=2.2 * k)
    p.shape("ellipse", x + 8 * k, y, x + 31 * k, y + 23 * k, fill=WHITE, outline="#000000", width=2.2 * k)
    p.shape("line", x + 62 * k, y + 32 * k, x + 76 * k, y + 13 * k, fill="#000000", width=8 * k)
    p.shape("line", x + 62 * k, y + 32 * k, x + 75 * k, y + 14.5 * k, fill=SKY, width=4 * k)
    p.shape("rounded_rectangle", x + 40 * k, y + 30 * k, x + 66 * k, y + 60 * k, radius=9 * k, fill=SKY, outline="#000000", width=2.2 * k)
    p.shape("ellipse", x + 45 * k, y + 12 * k, x + 61 * k, y + 28 * k, fill="#ffe9a0", outline="#000000", width=2 * k)


SKY = "#99ccff"


def parental():
    p = Picture(550, 321, SEA)
    p.shape("polygon", 310, 0, 480, 0, 455, 23, 340, 23, fill="#00cccc")
    p.shape("ellipse", -48, -56, 362, 236, fill=DEEP)
    p.shape("ellipse", -34, -42, 348, 221, fill=WHITE)
    family(p, 14, 6, .62)
    p.shape("rectangle", 0, 44, 90, 60, fill=WHITE)
    p.shape("line", 13, 44, 57, 44, fill="#000000", width=1.6)
    p.text(66, 36, "Parental Controls", 23, "#003366", "lm", bold=.7)
    for i, letter in enumerate(said("FOR YOUR FAMILY", 0)[0]):
        p.text(18 + i * 19, 59, letter, 9, "#003366", bold=.3)
    p.shape("rounded_rectangle", 486, 4, 528, 22, radius=2, fill="#0080b8", outline="#7fd4f0", width=1)
    p.text(507, 13, "HELP", 11.5, WHITE, bold=.3)
    p.shape("rectangle", 323, 40, 552, 182, fill="#000000")
    p.shape("rectangle", 326, 43, 552, 179, fill=SKY)
    family(p, 336, 50, .72)
    p.text(398, 78, "Parental Controls", 17, "#003366", "lm", bold=.5)
    for x, head, lines in ((13, "Create Screen Names", ("Give each family member a", "screen name with its own", "password.")),
                           (180, "Set Parental Controls", ("See what the limits for", "Kids and Teen are, and", "who can set them."))):
        p.shape("polygon", x, 244, x + 10, 250, x, 256, fill="#ccffcc", outline="#000000", width=1)
        p.text(x + 14, 250, head, 14, "#ccffcc", "lm", bold=.5)
        for i, line in enumerate(lines):
            p.text(x + 14, 267 + i * 13, line, 11.5, WHITE, "lm", bold=.15)
    for y, lines in ((213, ("Getting Started &", "Common Questions")), (249, ("Recommend or", "Report Web Sites")), (285, ("Explore AOL", "Neighborhood Watch"))):
        p.shape("polygon", 388, y - 3, 392, y, 388, y + 3, fill="#003366")
        for i, line in enumerate(lines):
            p.text(399, y + i * 13, line, 12, WHITE, "lm", bold=.2)
    cut(p, "parental")


def friend():
    blue, yellow, red = "#0033cc", "#ffff00", "#e00000"
    p = Picture(550, 320, WHITE)
    p.shape("rectangle", 0, 0, 128, 320, fill=blue)
    p.shape("rounded_rectangle", 186, 50, 492, 80, radius=11, fill="#ffffcc", outline="#003399", width=1.5)
    p.text(339, 71, "Send a friend AOL today!", 11.5, "#000000")
    p.shape("rounded_rectangle", 39, 9, 520, 62, radius=26, fill="#003399")
    p.shape("rounded_rectangle", 37, 6, 517, 59, radius=26, fill=yellow, outline="#003399", width=1.5)
    p.text(215, 18, "Sign on a friend to AOL, and you can", 14.5, red, bold=.3)
    p.text(262, 41, "MAKE AN EASY", 26, red, bold=1.4)
    p.text(431, 33, "$50", 43, "#006677", bold=2.6)
    p.text(430, 32, "$50", 43, "#80ffff", bold=1)
    for y, words in ((76, "Send free AOL"), (92, "software to a"), (108, "friend today..."), (176, "...and you"), (194, "can get $50!")):
        p.text(8, y, words, 14, WHITE, "lm", bold=.3)
    p.shape("polygon", 16, 136, 102, 120, 110, 152, 24, 168, fill=WHITE, outline="#000000")
    p.shape("polygon", 90, 125, 101, 123, 104, 135, 93, 137, fill="#6699ff", outline="#003399")
    for i in range(3):
        p.shape("line", 50, 147 + i * 4, 76, 142 + i * 4, fill="#667788", width=1)
    p.shape("polygon", 24, 214, 62, 206, 98, 213, 98, 246, 60, 240, 24, 250, fill="#009933", outline="#003311", width=1.5)
    p.text(61, 227, "$50", 20, "#003311", bold=.8)
    p.shape("rounded_rectangle", 12, 234, 32, 254, radius=7, fill="#f0c49a", outline="#7a4f2f", width=1)
    for y, words in ((280, "Full Offer Details"), (300, "Order Status")):
        p.text(56, y, words, 11.5, WHITE)
        shown, size = said(words, 11.5)
        half = p.draw.textlength(shown, ImageFont.load_default(size * BIG)) / BIG / 2
        p.shape("line", 56 - half, y + 6, 56 + half, y + 6, fill=WHITE, width=1)
    p.shape("arc", 442, 68, 506, 128, start=-10, end=95, fill="#ee0000", width=15)
    p.shape("polygon", 432, 118, 474, 98, 474, 141, fill="#ee0000", outline="#880000", width=1)
    p.shape("rectangle", 143, 154, 466, 290, fill=WHITE, outline="#888888", width=1)
    for i in range(4):
        p.shape("line", 388, 168 + i * 5, 422, 166 + i * 5, fill="#999999", width=1)
    p.shape("rectangle", 419, 162, 456, 200, fill=WHITE, outline="#888888", width=1)
    p.shape("rectangle", 423, 166, 452, 196, fill="#0033cc")
    globe(p, 437.5, 181, 11)
    p.shape("ellipse", 196, 190, 222, 216, fill="#80ccff")
    p.text(209, 203, "To:", 13, "#003366", bold=.5)
    for i, words in enumerate(("MY FRIEND", "123 Main Street", "Anytown, USA")):
        p.text(237, 203 + i * 15, words, 12.5, "#000000", "lm", bold=.35)
    p.shape("rounded_rectangle", 255, 254, 457, 300, radius=22, fill="#003399")
    p.shape("rounded_rectangle", 253, 252, 455, 297, radius=22, fill=yellow, outline="#003399", width=1.5)
    p.text(354, 265, "CLICK HERE TO", 15, red, bold=.4)
    p.text(354, 284, "REFER YOUR FRIEND!", 15, red, bold=.4)
    cut(p, "friend")


def mailcenter():
    ice, steel = "#ccffff", "#3399cc"
    for name in ("Mail Centre", "Mail Center"):
        p = Picture(606, 420, ice)
        p.shape("rectangle", 0, 0, 276, 420, fill=WHITE)
        p.shape("polygon", 0, 40, 200, 0, 280, 0, 264, 72, 0, 72, fill="#e2eaf1")
        p.shape("polygon", 262, 74, 274, 8, 280, 0, 290, 0, 290, 78, fill="#99ccff")
        p.shape("line", 0, 72, 266, 72, fill=steel, width=1.5)
        p.text(12, 18, "AOL", 17, NAVY, "lm", bold=.9)
        p.text(19, 47, name, 37, NAVY, "lm", bold=1.1)
        p.shape("rounded_rectangle", 240, 72, 284, 328, radius=12, fill=WHITE, outline=steel, width=2)
        p.shape("rectangle", 0, 74, 262, 326, fill=WHITE)
        if name == "Mail Centre":
            cut(p, "mailcenter", "headca")
    for i, words in enumerate(("Read Mail", "Write Mail", "Address Book", "Send A Greeting", "E-Mail Invitation", "Newsletter", "Member Directory")):
        y, right = 81 + i * 34, 118 - max(0, i - 3) * 2
        for step, color in enumerate(("#ffffff", "#e6f1f7", "#c3dcea", "#93bfd8", "#5f9cc0")):
            p.shape("polygon", 0, y + step * 5.6, right - step, y + step * 5.6, right - step - 1, y + step * 5.6 + 6, 0, y + step * 5.6 + 6, fill=color)
        p.shape("line", 0, y + 28, right - 5, y + 28, right, y, 0, y, fill=steel, width=1.2)
        p.text(6, y + 13, words, 12.5, NAVY, "lm", bold=.3)
    p.shape("rounded_rectangle", 92, 84, 116, 103, radius=4, fill="#7d86c4", outline=NAVY, width=1.2)
    p.shape("line", 110, 90, 110, 80, 115, 80, fill="#c8502a", width=2)
    p.shape("rectangle", 96, 120, 116, 134, fill="#fff3c4", outline=NAVY, width=1)
    p.shape("line", 105, 131, 119, 116, fill=NAVY, width=2)
    p.shape("rounded_rectangle", 99, 150, 116, 173, radius=2, fill="#d8ecf8", outline=NAVY, width=1.2)
    for y in (155, 161, 167):
        p.shape("rectangle", 102, y - 1.5, 105, y + 1.5, fill="#f0a030")
        p.shape("line", 107, y, 113, y, fill=NAVY, width=1)
    p.shape("rectangle", 0, 324, 288, 346, fill="#336699")
    p.shape("line", 0, 325, 276, 325, fill=NAVY, width=2)
    p.shape("rectangle", 0, 346, 288, 420, fill="#33ccff")
    p.shape("rectangle", 0, 346, 288, 350, fill="#99ccff")
    p.text(14, 366, "Add Fun to E-Mail", 15, WHITE, "lm", bold=.5)
    p.text(14, 388, "Learn smileys and shorthand", 12, NAVY, "lm", bold=.1)
    p.shape("polygon", 206, 384, 256, 368, 268, 398, 218, 414, fill=WHITE, outline=NAVY, width=1.5)
    p.shape("line", 206, 384, 241, 394, 256, 368, fill=NAVY, width=1.5)
    for x, y in ((200, 372), (264, 360), (276, 382)):
        p.shape("line", x - 5, y, x + 5, y, fill=YELLOW, width=2)
        p.shape("line", x, y - 5, x, y + 5, fill=YELLOW, width=2)
    p.shape("rectangle", 292, 13, 390, 161, fill="#8ea6c4", outline="#000000", width=1)
    p.shape("polygon", 293, 40, 389, 16, 389, 14, 293, 14, fill="#b9c8dc")
    p.text(341, 72, "@", 74, "#d9e3ee", bold=1.5)
    p.shape("rectangle", 303, 116, 331, 137, fill="#fff3c4", outline=NAVY, width=1.5)
    p.shape("line", 303, 117, 317, 129, 331, 117, fill=NAVY, width=1.5)
    p.shape("rounded_rectangle", 345, 112, 362, 135, radius=2, fill=WHITE, outline=NAVY, width=1.5)
    p.shape("ellipse", 370, 114, 386, 130, fill=YELLOW, outline=NAVY, width=1.5)
    p.shape("arc", 548, 178, 582, 220, start=180, end=360, fill=NAVY, width=6)
    p.shape("rounded_rectangle", 541, 200, 589, 236, radius=4, fill=YELLOW, outline=NAVY, width=1.5)
    p.shape("ellipse", 560, 208, 570, 218, fill=NAVY)
    p.shape("polygon", 563, 215, 567, 215, 570, 229, 560, 229, fill=NAVY)
    p.text(296, 258, "Greetings!", 15, "#000000", "lm", bold=.4)
    p.shape("rectangle", 295, 270, 390, 334, fill="#f4a6b4", outline="#000000", width=1)
    p.shape("rectangle", 303, 278, 382, 326, fill="#fff6ee")
    p.shape("ellipse", 326, 285, 343, 302, fill="#d8344a")
    p.shape("ellipse", 341, 285, 358, 302, fill="#d8344a")
    p.shape("polygon", 327, 297, 357, 297, 342, 318, fill="#d8344a")
    cut(p, "mailcenter", *(part for part in PARTS["mailcenter"] if part != "headca"))


def chatlist():
    pale, body, blue, dark, edge = "#ffffff", "#ccffff", "#6699cc", "#003366", "#3399cc"
    def pill(x, y, width, words, color="#99ccff", line=edge, ink=dark):
        p.shape("rounded_rectangle", x, y, x + width, y + 19, radius=4, fill=color, outline=line, width=1.3)
        p.text(x + width / 2, y + 9.5, words, 12, ink, bold=.3)

    for on, parts in ((1, ("tab1on", "tab2off")), (2, ("tab1off", "tab2on"))):
        p = Picture(602, 418, body)
        for x, width, words, active in ((10, 199, "Created by People Connection", on == 1), (210, 194, "Created by AOL Members", on == 2)):
            p.shape("rounded_rectangle", x, 124, x + width, 160, radius=7, fill="#99ccff" if active else "#0099cc", outline=edge, width=1.2)
            p.text(x + width / 2, 137, words, 12, dark if active else WHITE, bold=.35)
            if active:
                p.shape("rectangle", x + 1, 144, x + width - 1, 150, fill="#99ccff")
        if on == 2:
            cut(p, "chatlist", *parts)
        else:
            cut(p, "chatlist", *parts)
            first = p
    p = first
    p.shape("rectangle", 0, 0, 602, 56, fill=pale)
    p.shape("rectangle", 0, 28, 602, 56, fill="#ccffff")
    p.shape("line", 0, 56, 602, 56, fill=edge, width=1.3)
    p.text(11, 28, "AOL", 25, "#2a86b4", "lm", bold=1.3)
    p.text(68, 28, "Chat Room Listings", 25, dark, "lm", bold=.8)
    pill(480, 6, 53, "Main")
    pill(543, 6, 53, "Help")
    green = "#9be070", "#2f8a2f", "#0f4d1a"
    pill(158, 87, 52, "Search", *green)
    p.shape("rectangle", 10, 149, 411, 396, fill=blue)
    p.shape("line", 10.5, 149, 10.5, 395.5, 410.5, 395.5, 410.5, 149, fill=edge, width=1.2)
    for x, digit, lines in ((30, "1", ("Double-click to", "choose a category:")), (181, "2", ("Double-click to enter a room:",))):
        p.shape("ellipse", x - 10, 157, x + 10, 177, fill="#ccffff")
        p.text(x, 167, digit, 14, dark, bold=.7)
        for i, line in enumerate(lines):
            p.text(x + 16, 167 + (i * 11 - 5.5 if len(lines) > 1 else 0), line, 11.5, dark, "lm", bold=.3)
    for x, width, words in ((16, 144, ((4, "Category"),)), (166, 239, ((4, "People"), (52, "Rooms")))):
        p.shape("rectangle", x, 184, x + width, 203, fill="#99ccff", outline="#336699", width=1)
        for right, word in words:
            p.text(x + right, 194, word, 11.5, dark, "lm", bold=.2)
    pill(167, 370, 60, "Go Chat", *green)
    pill(236, 370, 106, "Who's Chatting")
    pill(352, 370, 52, "More", "#99ccff", "#6699cc", "#6699cc")
    p.shape("rounded_rectangle", 424, 150, 596, 213, radius=5, fill="#6699cc")
    p.shape("rounded_rectangle", 421.5, 147.5, 593, 210, radius=5, fill="#ffffff", outline=edge, width=1)
    for y, words in ((169, "Start Your Own Chat"), (190, "Enter or Start Private Chat")):
        p.shape("rectangle", 431, y - 3, 437, y + 3, fill="#a9dcf0", outline=dark, width=1)
        p.text(444, y, words, 11.5, dark, "lm", bold=.3)
    p.shape("rectangle", 431, 332, 491, 392, fill="#7db8ee", outline="#000000", width=1)
    p.shape("ellipse", 437, 338, 485, 386, fill=YELLOW, outline=DARK, width=1.5)
    p.shape("rounded_rectangle", 442, 353, 460, 364, radius=4, fill=DARK)
    p.shape("rounded_rectangle", 462, 353, 480, 364, radius=4, fill=DARK)
    p.shape("line", 438, 355, 484, 355, fill=DARK, width=2)
    p.shape("arc", 449, 358, 473, 379, start=20, end=160, fill=DARK, width=2)
    cut(p, "chatlist", *(part for part in PARTS["chatlist"] if not part.startswith("tab")))


def chatroom():
    face, pale, blue, edge, ink = "#ccffff", "#c9e9f4", "#76c1e8", "#3f86a8", "#12405c"
    p = Picture(664, 345, face)
    for x, y, width, words in ((488, 5, 107, "Chat Options"), (613, 5, 44, "Help"), (422, 292, 49, "Send")):
        p.shape("rounded_rectangle", x, y, x + width, y + 19.5, radius=4, fill=blue, outline=edge, width=1.4)
        p.shape("rounded_rectangle", x + 2, y + 2, x + width - 2, y + 10, radius=2.5, fill=pale)
        p.text(x + width / 2 - 10 * (words == "Chat Options"), y + 10, words, 11.5, ink, bold=.35)
    p.shape("polygon", 570, 12, 582, 12, 576, 18.5, fill=ink)
    tab = "#78b9d9"
    p.shape("rounded_rectangle", 478.7, 52, 592, 90, radius=7, fill=tab, outline="#2c6c8c", width=1.4)
    p.shape("rectangle", 478, 74, 660, 79, fill=tab)
    p.shape("line", 591, 73.5, 660, 73.5, fill="#2c6c8c", width=1.4)
    p.text(533, 64, "People Here", 12, "#0b2f45", bold=.45)

    def person(x, y, color):
        p.shape("pieslice", x - 9, y + 5, x + 9, y + 23, start=180, end=360, fill=color, outline="#1c1c1c", width=1.3)
        p.shape("ellipse", x - 5, y - 5, x + 5, y + 6, fill=WHITE, outline="#1c1c1c", width=1.3)

    p.shape("rounded_rectangle", 541, 271, 565, 288, radius=2, fill=WHITE, outline="#1c1c1c", width=1.3)
    p.shape("pieslice", 543.5, 279.5, 553.5, 290, start=180, end=360, fill="#d9a441")
    p.shape("ellipse", 546, 273.5, 551, 279.5, fill="#d9a441")
    for y in (275.5, 279.5, 283.5):
        p.shape("line", 556, y, 562, y, fill="#3f9fd0", width=1.3)
    for x, color, words in ((600, "#e39a2d", "Ignore"), (506, "#6f9fc8", "Eject")):
        person(x - 1, 275, color)
        p.image.paste(face, tuple(int(v * BIG) for v in (x - 12, 288.5, x + 12, 300)))
        p.shape("ellipse", x + 3.5, 268.5, x + 13.5, 278.5, fill="#cc0000")
        for way in (-1, 1):
            p.shape("line", x + 6.7, 273.5 - 1.9 * way, x + 10.3, 273.5 + 1.9 * way, fill=WHITE, width=1.3)
        p.text(x, 297, words, 11, ink, bold=.3)
        p.text(x, 308, "Member", 11, ink, bold=.3)
    p.text(553, 297, "Buddy", 11, ink, bold=.3)
    p.text(553, 308, "Info", 11, ink, bold=.3)
    cut(p, "chatroom")


def radio():
    navy, blue, green = "#000066", "#336699", "#66cccc"
    p = Picture(550, 322, blue)
    p.shape("rectangle", 0, 0, 550, 33, fill=navy)
    p.text(5, 17, "Radio", 25, WHITE, "lm", bold=.2)
    p.text(84, 17, "@", 21, "#e8622a", bold=.6)
    p.text(97, 17, "AOL", 25, WHITE, "lm", bold=1.3)
    p.text(521, 17, "HELP", 11, WHITE, bold=.3)
    p.shape("rectangle", 436, 40, 546, 140, fill=green)
    p.shape("line", 505, 72, 524, 46, fill="#30343c", width=2)
    p.shape("rounded_rectangle", 450, 70, 532, 124, radius=6, fill="#c8412c", outline="#30343c", width=1.5)
    p.shape("ellipse", 456, 78, 494, 116, fill="#30343c")
    p.shape("ellipse", 465, 87, 485, 107, fill="#8a93a0")
    p.shape("rectangle", 500, 78, 526, 92, fill="#fff3c4", outline="#30343c", width=1)
    p.shape("line", 511, 79, 511, 91, fill="#c8412c", width=1.5)
    for x in (506, 520):
        p.shape("ellipse", x - 5, 100, x + 5, 110, fill="#fff3c4", outline="#30343c", width=1)
    p.shape("rectangle", 0, 240, 176, 322, fill="#006699")
    p.shape("line", 0, 240, 176, 240, fill="#4f9dcc", width=1.5)
    p.shape("ellipse", 14, 256, 44, 286, fill="#0f4a78", outline="#7fbbe0", width=1)
    p.shape("rectangle", 24, 266, 34, 276, fill=WHITE)
    p.shape("ellipse", 56, 253, 92, 289, fill="#0f4a78", outline="#7fbbe0", width=1)
    p.shape("polygon", 69, 262, 82, 271, 69, 280, fill=WHITE)
    p.shape("polygon", 108, 276, 162, 276, 162, 264, fill="#7fbbe0")
    for x, words in ((29, "stop"), (74, "play"), (135, "volume")):
        p.text(x, 300, words, 11, WHITE, bold=.1)
    p.shape("rectangle", 300, 240, 550, 322, fill=green)
    p.shape("rectangle", 306, 247, 544, 315, fill=navy)
    for r in (12, 21, 30):
        p.shape("arc", 338 - r, 281 - r, 338 + r, 281 + r, start=-50, end=50, fill="#e8622a", width=3)
        p.shape("arc", 338 - r, 281 - r, 338 + r, 281 + r, start=130, end=230, fill="#e8622a", width=3)
    p.shape("ellipse", 333, 276, 343, 286, fill=WHITE)
    p.text(380, 273, "More than 75 stations", 14, WHITE, "lm", bold=.3)
    p.text(380, 291, "October 2001", 12.5, "#9cc3e6", "lm", bold=.1)
    cut(p, "radio")


def everything():
    emblem()
    for name, words, icon in (("mail", "Mail Center", mail), ("mailnew", "You've Got Mail", lambda p: mail(p, True)),
                              ("boards", "Message Boards", boards), ("calendar", "My Calendar", calendar), ("chat", "People & Chat", chat),
                              ("kids", "Kids Only", lambda p: star(p, 53)), ("help", "Help", lambda p: question(p, 53, WHITE))):
        button(name, words, icon)
    for name, paint in (("chat", bubbles), ("lock", lock), ("people", people), ("news", news), ("live", star), ("help", question)):
        head_picture(name, paint)
    banner()
    computer()
    paper()
    corner()
    newsletters()
    sendpage()
    parental()
    friend()
    mailcenter()
    chatlist()
    chatroom()
    radio()


if __name__ == "__main__":
    everything()
    OUT.update(folder=HERE / "de", words=GERMAN)
    OUT["folder"].mkdir(exist_ok=True)
    everything()
