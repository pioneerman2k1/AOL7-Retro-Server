"""The Welcome window, laid out like the one of AOL 7.0 in October 2001 (a screenshot of it exists): a blue bar with four
buttons, a band on top, a large story with a picture, smaller ones below, two boxes on the right and a band at the bottom.

The pictures are ours (pictures/draw.py) and everything leads somewhere on this server. The text comes from
content/welcome.txt: its first line is the title, and what is above {headlines} is the large story. {buttons: ...} is
the bottom band.
"""
import datetime
import html

import fdo
import language
import layout
import pages
import services
import sites
import windows
from language import several, tr

WIDTH, HEIGHT = 594, 425
SIDE = 106
BLUE, PALE, LILAC, BAND, WHITE = "006699", "ccffff", "ccccff", "99ccff", "ffffff"  # all of them exist on screens with 256 colors
BUTTONS = (("mail", "mail"), ("boards", "boards"), ("calendar", "calendar"), ("chat", "chat"))  # picture, keyword
KIDS_BUTTONS = (("mail", "mail"), ("calendar", "calendar"), ("kids", "kids"), ("help", "help"))
PLACES = (("Go to Internet", "internet"), ("Parental Controls", "parentalcontrols"), ("Stock Quotes", "quotes"), ("My Horoscope", "horoscopes"),
          ("Maps & Directions", "maps"), ("Mail Controls", "mailcontrols"), ("Member Directory", "memberdirectory"), ("My AOL", "myaol"), ("Preferences", "preferences"))
KIDS_PLACES = (("Kids Only", "kids"), ("Learning", "learning"))
MOST_PLACES, MOST_STORIES, MOST_SOON, MOST_LINKS = 6, 4, 3, 6


def keywords() -> list:
    """What the buttons lead to."""
    return [keyword for _, keyword in (*BUTTONS, *KIDS_BUTTONS)]


def window(name: str, works, mail: bool, soon: list, boards: int, kids: bool = False, response_id: bytes = b"") -> bytes:
    """``works`` tells whether a keyword leads somewhere, ``soon`` is from the calendar, ``boards`` the number of new messages."""
    page = "welcomekids" if kids and "welcomekids" in pages.keywords() else "welcome"
    _, title, story = pages.load(page, name)
    raw = pages.read(page)
    story = pages.re.sub(r"\{buttons:[^}]*\}", "", raw.partition("\n")[2]).partition("{headlines}")
    lead = [html.escape(line.replace("{name}", name).strip(), quote=False) for line in story[0].strip().splitlines()]
    after = " ".join(html.escape(line.replace("{name}", name).strip(), quote=False) for line in story[2].strip().splitlines())
    if lead and lead[-1].endswith(":"):  # "AOL News:", the head of the list
        lead.pop()
    stories = "<BR>".join(f"&#149; {layout.link(k, pages.title_of(k))}" for k in pages.stories()[:MOST_STORIES]) if story[1] else ""
    today = datetime.date.today()
    dates = "<BR>".join(f"<B>{html.escape(when, quote=False)}:</B> {html.escape(what[:40], quote=False)}" for when, what in soon[:MOST_SOON]) or tr("Nothing in your calendar.")
    places = "<BR>".join(f"&#149; {layout.link(k, tr(text))}" for text, k in [p for p in (*KIDS_PLACES * kids, *PLACES) if works(p[1])][:MOST_PLACES])
    band = " &nbsp;&nbsp; ".join(f"&#149; <B>{layout.link(k, pages.label(k))}</B>" for k in [k for k in pages.chosen(raw) if works(k)][:MOST_LINKS])
    talk = f"<BR><BR><B>{tr('New on the boards:')}</B> " + (layout.link("boards", several(boards, "{n} message", "{n} messages")) if boards else tr("nothing new"))

    a = fdo.atom
    atoms = [a(windows.RESPONSE_ID, response_id)] if response_id else []
    atoms += [*layout.window("welcome", title, WIDTH, HEIGHT, WHITE), *layout.shown("emblem", 0, 0, SIDE, 86, first=True)]
    for i, (image, keyword) in enumerate(KIDS_BUTTONS if kids else BUTTONS):
        new = keyword == "mail" and mail
        if keyword != "kids" or works(keyword):
            atoms += layout.picture_button("mailnew" if new else image, tr("You have new mail") if new else tr("Kids Only") if keyword == "kids" else pages.label(keyword), keyword, 0, 92 + i * 66, SIDE, 62, BLUE)
    atoms += [*layout.shown("banner", SIDE, 0, 394, 34),
              *layout.text(f"<B>{today.day}.{today.month}.</B>" if language.now() else f"<B>{today:%b} {today.day}</B>", 506, 9, 84, 18),
              *layout.text(f'<FONT PTSIZE=14><B>{html.escape(title, quote=False)}</B></FONT><BR><BR>{"<BR>".join(lead)}', 114, 46, 146, 144, size=9),
              *layout.shown("computer", 266, 50, 180, 134),
              *layout.shown("paper", 116, 204, 58, 58),
              *layout.text(f"<B>{layout.link('news', tr('AOL News'))}</B><BR>{stories}<BR><BR>{after}", 182, 200, 266, 154),
              *layout.box(PALE, f"<B>{language.weekday(today)}</B> &nbsp; {layout.link('calendar', tr('Change'))}<BR><BR>{dates}{'' if kids else talk}", 454, 42, 134, 158),
              *layout.box(LILAC, f"<B>{tr('My Places')}</B> &nbsp; {layout.link('kids' if kids else 'keywords', tr('More'))}<BR><BR>{places}", 454, 204, 134, 142),
              *layout.text(f"<B>{tr('AOL Keyword: Welcome')}</B>", 400, 347, 192, 18),
              *layout.shown("corner", 0, 369, SIDE, 56),
              *layout.box(BAND, band, SIDE, 369, WIDTH - SIDE, 56, size=9)]
    if not kids:  # people and lines that come while AOL still fetches the pictures of a chat window are lost, with an error
        atoms += layout.fetched([f"chatroom_{part}" for part in services.PARTS["chatroom"]])
    return fdo.stream(*atoms, a(windows.END_OBJECT), a(windows.UPDATE), a(fdo.WAIT_OFF))
