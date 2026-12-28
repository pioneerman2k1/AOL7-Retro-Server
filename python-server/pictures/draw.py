"""Draw the pictures of the Welcome window. They are our own: nothing in them comes from AOL.

    python pictures/draw.py        needs Pillow; the server itself does not

Everything is drawn four times as large and then made smaller, for smooth edges. AOL keeps a picture under a number made
from its contents (see welcome.py), so a changed picture is fetched again.
"""
import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE, BIG = Path(__file__).parent, 4
PANEL, PALE, YELLOW, WHITE, DARK = "#006699", "#cfe4f7", "#ffd23c", "#ffffff", "#12305c"
CREAM = "#fffbf0"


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
        self.draw.text((x * BIG, y * BIG), words, color, ImageFont.load_default(size * BIG), anchor, stroke_width=int(bold * BIG), stroke_fill=color)

    def save(self, name):
        small = self.image.resize(self.size, Image.LANCZOS)
        small.quantize(64, dither=Image.Dither.NONE).save(HERE / f"{name}.gif", optimize=True)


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


if __name__ == "__main__":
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
