"""Windows of AOL services, laid out as recordings of AOL 7.0 itself show them (NOTES.md says which). The pictures are ours.
Buttons lead to what this server has. What is gone leads to "not available yet". Do not add what no source shows: see pages.MISSING."""
import html
from collections import namedtuple

import fdo
import language
import layout
import windows
from language import tr

WHITE, SKY, ICE, GREEN, RADIO, PANEL = "ffffff", "99ccff", "ccffff", "66cccc", "336699", "ccffff"  # screens with 256 colors have these
NO_PAGING = "pagingcompany"  # leads to "not available yet"
COMPANIES = ("PAGENET Canada", "Clearnet", "Rogers")  # those of AOL Canada: no source shows any others
STATIONS = ("Alt. & Hard Rock", "Celebrity Spins", "Classic Rock & Oldies", "Classical", "Country & Folk", "Dance & Electronica",
            "Inspirational", "Jazz & Blues", "Latin")  # those that can be read in the recording: there were more
# The pictures are cut out of one drawing for each window, because AOL cannot show text on a picture. Part: x, y, width, height,
# and for a button its keyword and name.
PARTS = {
    "parental": {
        "top": (0, 0, 480, 40), "help": (480, 0, 70, 40, "help", "Help"), "mid": (0, 40, 323, 30), "left": (0, 70, 12, 102), "right": (301, 70, 22, 102),
        "logo": (323, 40, 227, 60), "logoleft": (323, 100, 5, 82), "logolow": (328, 178, 222, 4), "low": (0, 172, 323, 68), "gap": (323, 182, 39, 58), "gap2": (362, 182, 188, 22),
        "create": (0, 240, 176, 81, "screennames", "Create Screen Names"), "set": (176, 240, 186, 81, "setparentalcontrols", "Set Parental Controls"),
        "start": (362, 204, 188, 40, "help", "Getting Started & Common Questions"), "report": (362, 244, 188, 36, "reportsites", "Recommend or Report Web Sites"),
        "watch": (362, 280, 188, 41, "neighborhoodwatch", "Explore AOL Neighborhood Watch")},
    "friend": {
        "banner": (0, 0, 550, 64), "pill": (128, 64, 422, 18), "side": (0, 64, 128, 206), "offer": (0, 270, 128, 22, "referafriend", "Full Offer Details"),
        "status": (0, 292, 128, 28, "orderstatus", "Order Status"), "arrow": (430, 84, 94, 62), "edge": (143, 154, 324, 4), "cardleft": (143, 158, 5, 20),
        "stamp": (380, 158, 87, 50), "to": (143, 178, 237, 30), "card": (143, 208, 324, 44), "go": (143, 252, 324, 48, "referafriend", "Click here to refer your friend")},
    "mailcenter": {
        "head": (0, 0, 288, 78), "headca": (0, 0, 288, 78), "read": (0, 78, 124, 34, "mail", "Read Mail"), "write": (0, 112, 124, 34, "writemail", "Write Mail"),
        "book": (0, 146, 124, 34, "addressbook", "Address Book"), "greet": (0, 180, 124, 34, "greetings", "Send A Greeting"),
        "invite": (0, 214, 124, 34, "evite", "E-Mail Invitation"), "letter": (0, 248, 124, 34, "newsletters", "Newsletter"),
        "people": (0, 282, 124, 36, "memberdirectory", "Member Directory"), "edge": (274, 78, 14, 240), "band": (0, 318, 288, 28),
        "extras": (0, 346, 288, 74, "lolonline", "Smileys and shorthand"), "tips": (288, 0, 108, 170), "lock": (524, 170, 82, 76), "card": (288, 246, 110, 96)},
    "chatlist": {
        "head": (0, 0, 476, 58), "main": (476, 0, 62, 58, "chat", "Main"), "help": (538, 0, 64, 58, "help", "Help"), "search": (157, 86, 56, 22),
        "tab1on": (10, 123, 200, 26), "tab1off": (10, 123, 200, 26), "tab2on": (210, 123, 201, 26), "tab2off": (210, 123, 201, 26), "steps": (10, 149, 401, 54),
        "left": (10, 203, 6, 193), "gap": (160, 203, 6, 193), "right": (405, 203, 6, 193), "low": (16, 380, 144, 16), "go": (166, 364, 66, 32), "who": (232, 364, 114, 32),
        "more": (346, 364, 59, 32), "own": (421, 147, 176, 34), "private": (421, 181, 176, 34), "face": (431, 332, 60, 60)},
    "chatroom": {
        "options": (488, 4, 108, 22, "chatoptions", "Chat Options"), "help": (612, 4, 46, 22, "help", "Help"), "tab": (478, 51, 182, 28), "send": (421, 291, 51, 22),
        "info": (531, 268, 44, 48), "ignore": (575, 268, 50, 48), "eject": (481, 268, 50, 48)},
    "radio": {
        "head": (0, 0, 494, 34), "help": (494, 0, 56, 34, "help", "Help"), "set": (436, 40, 110, 100), "play": (0, 240, 176, 82, "radiostations", "Play"), "quiet": (300, 240, 250, 82)},
}

About = namedtuple("About", "name works limit mail canada", defaults=("MyScreenName", lambda keyword: True, "", False, False))  # what windows know about a member


def targets() -> list:
    """Everything a button here can lead to."""
    return list(dict.fromkeys([NO_PAGING, "radiosites", *(part[4] for parts in PARTS.values() for part in parts.values() if len(part) > 4)]))


def shown(window: str, part: str, first: bool = False, action: bytes = b"") -> list:
    """A part of the drawing: a button if it leads somewhere, or does what ``action`` says."""
    x, y, width, height, *leads = PARTS[window][part]
    if not leads and not action:
        return layout.shown(f"{window}_{part}", x, y, width, height, first)
    made = layout.picture_button(f"{window}_{part}", tr(leads[1]) if leads else "", leads[0] if leads else "", x, y, width, height, WHITE)
    return [*made[:-1], fdo.atom(windows.SELECT_ACTION, action)] if action else made


def _all(window: str, *leave_out) -> list:
    return [atom for i, part in enumerate(p for p in PARTS[window] if p not in leave_out) for atom in shown(window, part, first=not i)]


def _done(atoms: list, response_id: bytes) -> bytes:
    start = [fdo.atom(windows.RESPONSE_ID, response_id)] if response_id else []
    return fdo.stream(*start, *atoms, fdo.atom(windows.END_OBJECT), fdo.atom(windows.UPDATE), fdo.atom(fdo.WAIT_OFF))


def _links(works):
    """A link, or only its words if this member cannot open it."""
    return lambda keyword, words: layout.link(keyword, words) if works(keyword) else html.escape(words, quote=False)


def newsletters(response_id: bytes = b"", about: About = About()) -> bytes:
    none = f"<B>{tr('Sorry, there are currently no newsletters available')}</B>"
    return _done([*layout.window("newsletters", tr("Newsletters"), 550, 326, WHITE), *layout.shown("newsletters", 0, 0, 550, 68, first=True),
                  *layout.text(none, 18, 88, 250, 40), *layout.text(none, 311, 74, 200, 40),
                  *layout.shown("newsletterfoot", 0, 272, 550, 54)], response_id)


def _list(lines: list, x: int, y: int, width: int, height: int) -> list:
    return [fdo.atom(windows.START_SIBLING, bytes([windows.LIST])), *layout.place(x, y, width, height), *windows.choices(lines, 30, 4)[2:]]


def _open(keyword: str) -> bytes:
    return windows.OPEN_PAGE + windows.number(keyword).to_bytes(2, "big")


def send_page(response_id: bytes = b"", about: About = About()) -> bytes:
    return _done([*layout.window("sendpage", tr("Send Page"), 280, 250, WHITE), *layout.shown("sendpage", 0, 0, 280, 46, first=True), *layout.shown("sendpageside", 0, 46, 24, 62), *layout.shown("sendpagelow", 0, 108, 280, 38),
                  *layout.text(tr("Do you want to page someone? Choose the paging company below to send a text message online."), 26, 48, 240, 56),
                  *_list([(name, _open(NO_PAGING)) for name in COMPANIES], 28, 151, 225, 66),
                  *layout.text(f"<B>{tr('Keyword: Send Page')}</B>", 130, 226, 148, 18)], response_id)


def parental_controls(response_id: bytes = b"", about: About = About()) -> bytes:
    words = (f"{tr('For a family that shares AOL:')}<BR><BR>&#149; <B>{tr('Create Screen Names')}</B>: {tr('a name for each child.')}<BR>"
             f"&#149; <B>{tr('Set Parental Controls')}</B>: {tr('the limits for Kids and Teen, which the owner of this server sets.')}")
    now = tr("This screen name is set to {limit}.", limit=f"<B>{about.limit.capitalize()}</B>") if about.limit else tr("This screen name has no limits.")
    return _done([*layout.window("parentalcontrols", tr("AOL Parental Controls"), 550, 321, WHITE), *_all("parental"),
                  *layout.text(words, 14, 72, 284, 98), *layout.box(SKY, now, 328, 100, 222, 78, size=9)], response_id)


def sign_on_a_friend(response_id: bytes = b"", about: About = About()) -> bytes:
    words = '<FONT COLOR="#0000cc">' + tr("That was AOL's offer, with a kit in the mail. This server pays nothing, but your friend can join you here for {free}. The button below tells what they need.",
                                           free=f'</FONT><FONT COLOR="#cc0000">{tr("free")}</FONT><FONT COLOR="#0000cc">') + "</FONT>"
    return _done([*layout.window("signonafriend", tr("Sign On A Friend!"), 550, 320, WHITE), *_all("friend"), *layout.text(words, 145, 88, 280, 62, size=9),
                  *layout.text(f"<B>{tr('From: {name}', name=html.escape(about.name, quote=False))}</B>", 149, 159, 228, 18),
                  *layout.text(f'<FONT COLOR="#0000cc">{tr("Keyword: Friend")}</FONT>', *((428, 302, 120, 17) if language.now() else (450, 302, 98, 17)))], response_id)


def mail_center(response_id: bytes = b"", about: About = About()) -> bytes:
    link, center = _links(about.works), "Mail Centre" if about.canada else tr("Mail Center")
    head = lambda words, color="#996600": f'<FONT COLOR="{color}"><B>{words}</B></FONT><BR>'
    sides = (head(tr("Get a Newsletter")) + "&#149; " + link("newsletters", tr("AOL newsletters")) + "<BR><BR>" + head(tr("Find a Friend Online")) + "&#149; " + link("whitepages", tr("Use the white pages"))
             + "<BR><BR>" + head(tr("Manage Your Mail")) + "&#149; " + link("mailcontrols", tr("Mail Controls")) + "<BR>&#149; " + link("preferences", tr("Preferences"))
             + "<BR><BR>" + head(tr("Connect with Others"), "#000000") + "&#149; " + tr("Find {members}", members=link("memberdirectory", tr("AOL members")))
             + "<BR>&#149; " + tr("Send an {im}", im=link("im", tr("instant message"))))
    tips = (f"<FONT PTSIZE=14>{tr('AOL Mail Tips')}</FONT><BR><BR>&#149; " + tr("{help} has the basics", help=link("help", tr("Help"))) + f"<BR>&#149; {tr('Unsend works until a member opens your mail')}<BR>"
            f"&#149; {tr('Never write your password in a mail')}<BR>&#149; " + tr("Know your {smileys}", smileys=link("lolonline", tr("smileys"))))
    private = f"<B>{tr('Your Mail Stays Private')}</B><BR>{tr('Members who start AOL with Start AOL send locked mail.')} " + link("privatemail", tr("Find out more")) + "."
    card = tr("Send someone you like an {card}.", card=link("greetings", tr("online card")))
    box = f"<B>{tr('Your Mailbox')}</B><BR><BR>" + (f"{link('mail', tr('You have new mail'))}." if about.mail else tr("You have no new mail."))
    return _done([*layout.window("mailcenter", f"AOL {center}", 606, 420, WHITE), *_all("mailcenter", "head" if about.canada else "headca"),
                  *layout.text(sides, 130, 86, 144, 230), *layout.box(ICE, tips, 396, 0, 210, 170), *layout.box(ICE, private, 288, 170, 236, 76),
                  *layout.box(ICE, card, 288, 342, 110, 78), *layout.box(ICE, box, 398, 246, 208, 150, size=9),
                  *layout.box(ICE, tr("AOL Keyword: {keyword}", keyword=center), 398, 396, 208, 24)], response_id)


def radio(response_id: bytes = b"", about: About = About()) -> bytes:
    link = _links(about.works)
    more = [("radioaol", tr("About Radio@AOL")), *([("music", tr("Music"))] if about.works("music") else [])]
    return _done([*layout.window("radio", "Radio@AOL", 550, 322, RADIO), *_all("radio"),
                  *_list([(name, _open("radiosites")) for name in STATIONS], 6, 42, 166, 192),
                  *layout.box(WHITE, f"<B>{tr('Radio@AOL is off the air')}</B><BR>{tr('AOL no longer sends its stations, so there is nothing to play.')}", 178, 42, 252, 72),
                  *layout.box(WHITE, tr("Double-click a kind of music to see web sites about music and radio, as they were in 2001.") + "<BR><BR>" + tr("These are some of the kinds of stations AOL had in October 2001."), 178, 118, 252, 116),
                  *layout.box(GREEN, "<BR>".join(link(k, words) for k, words in more), 436, 140, 110, 94),
                  *layout.box(GREEN, link("radiosites", tr("Music web sites")) + "<BR><BR>" + link("aollive", "AOL Live"), 178, 240, 122, 82)], response_id)


WINDOWS = {"newsletters": newsletters, "sendpage": send_page, "parentalcontrols": parental_controls, "signonafriend": sign_on_a_friend, "mailcenter": mail_center, "radio": radio}
KEYWORDS = {"newsletters": "newsletters", "newsletter": "newsletters", "sendpage": "sendpage", "sendapage": "sendpage",
            "messagetopager": "sendpage", "pager": "sendpage", "parentalcontrols": "parentalcontrols", "signonafriend": "signonafriend",
            "mailcenter": "mailcenter", "mailcentre": "mailcenter", "radio": "radio"}
