"""Keyword pages, read from content/<keyword>.txt: a title line, then the text.

Files are read on every request, so edits show up without a restart. {name}, {keywords} and
{headlines} (the titles of the stories that news.txt has buttons for) are filled in. A line
{buttons: one, two} chooses the pages or web sites that get a button. [words|keyword] and [words|http://address] are links,
and *words* are bold.
"""
import html
import re
from pathlib import Path

import german
import language
import sites
import windows
from language import tr

FOLDER = Path(__file__).with_name("content")
MAX_BUTTONS = 5
MAX_LABEL = 10  # pages with longer keywords get no button of their own accord
UNLISTED = ("setparentalcontrols", "setparentalcontrolskids", "setparentalcontrolsteen", "referafriend", "welcomekids")  # shown in place of another page
ALIASES = {"friend": "signonafriend", "live": "aollive", "liveevents": "aollive", "groups": "boards", "teens": "seventeen", "teen": "seventeen",
           "reminder": "calendar", "reminders": "calendar", "giftreminder": "calendar", "bill": "billing", "tos": "conditions", "rules": "conditions", "guide": "guides",
           "blockmail": "mailcontrols", "ftp": "tucows", "wedding": "theknot",
           "lol": "lolonline", "shorthand": "lolonline", "roll": "dice", "rolldice": "dice",
           "members": "memberdirectory", "peopledirectory": "memberdirectory", "membersearch": "memberdirectory", "findachat": "chat", "chatsearch": "chat",
           "board": "boards", "messageboard": "boards", "messageboards": "boards", "bulletinboard": "boards", "bulletinboards": "boards",
           # what AOL's own hot keys and favorite places ask for
           "new": "news", "whatsnew": "news", "giftshop": "shopping", "peoplefinder": "whitepages", "scoreboard": "sports", "traveldeals": "travel",
            "aolshop": "shopping", "aolsearch": "search", "researchandlearn": "research", "yell": "yellowpages",
           "classifieds": "craigslist", "currencyconverter": "quotes", "shares": "quotes", "mortgage": "money", "savings": "money", "russell": "horoscopes",
           "cinema": "moviefone", "buildawebpage": "hometown", "computingtips": "computers", "recipies": "recipes", "holidaybargains": "lastminute", "flights": "expedia",
           # German: what that build's favorite places and hot keys ask for, and the names of its menu entries
           "wetter": "weather", "urlaub": "travel", "reise": "travel", "reisen": "travel", "homebanking": "money", "banking": "money", "finanzen": "money", "boerse": "quotes",
           "downloads": "download", "dateisuche": "download", "boulevard": "celebrity", "kleinanzeigen": "craigslist", "nachschlagen": "reference", "nachrichten": "headlines",
           "chatkalender": "aollive", "programm": "aollive", "foyer": "chatnow", "community": "chat", "singles": "personals", "foren": "boards", "kino": "moviefone", "musik": "music", "horoskop": "horoscopes",
           "neu": "news", "homepage": "hometown", "freunde": "signonafriend", "post": "mailcenter", "postamt": "mailcenter", "abrechnung": "billing",
           "hilfe": "help", "service": "help", "faq": "help", "sicherheit": "neighborhoodwatch", "uebersicht": "internet", "kalender": "calendar", "spiele": "games", "suche": "search",
           "einkaufen": "shopping", "kindersicherung": "parentalcontrols", "telegramm": "im", "praeferenzen": "preferences", "adressbuch": "addressbook", "meinebuddies": "buddylist"}  # other keywords for the same thing
ELSEWHERE = {"chat": "Chat Rooms", "chatnow": "Chat Now", "boards": "Boards", "calendar": "Calendar", "mailcontrols": "Mail Controls", "profile": "My Profile", "myaol": "My AOL", "mail": "Mail", "memberdirectory": "Directory", "parentalcontrols": "Parental Controls"}  # buttons can lead to these, which are not pages
# Windows AOL asks for by number when a button or menu entry is clicked: title and keyword.
# A page called content/<keyword>.txt takes the place of the "not available" window.
FORMS = {
    # US build
    "2c9318": ("Mail Center", "mailcenter"), "2c9364": ("Greetings", "greetings"), "2c9344": ("Newsletters", "newsletters"), "2c931d": ("Chat Now", "chatnow"),
    "2c931e": ("Find a Chat", "chat"), "2c931f": ("Start Your Own Chat", "chat"), "2c9320": ("Live Events", "aollive"),
    "29cb31": ("Member Profile", "memberprofile"), "2c9326": ("Member Directory", "memberdirectory"), "2c9321": ("Message to Pager", "sendpage"),
    "2c9325": ("Create a Home Page", "hometown"), "2c9324": ("Groups", "boards"), "2c9323": ("Sign on a Friend", "signonafriend"), "2c9327": ("Personals", "personals"),
    "2c9328": ("White Pages", "whitepages"), "2c9329": ("Yellow Pages", "yellowpages"), "2c930a": ("You've Got Pictures", "pictures"),
    "2c9331": ("Calendar", "calendar"), "2c936b": ("Car Buying", "auto"), "2ccf7a": ("Download Center", "download"), "2c932f": ("Government Guide", "whitehouse"),
    "2c9330": ("Homework Help", "homework"), "2c9333": ("Maps", "maps"), "2c9336": ("Medical References", "webmd"), "2c9337": ("Movie Showtimes", "moviefone"),
    "2c9335": ("Recipe Finder", "recipes"), "2c936c": ("Sports Scores", "sports"), "2c9338": ("Stock Portfolios", "quotes"), "2c9334": ("Stock Quotes", "quotes"),
    "2c932e": ("Travel", "travel"), "2c936d": ("TV Listings", "tvguide"), "2c933e": ("Parental Controls", "parentalcontrols"), "2da4db": ("My AOL", "myaol"),
    "2c930b": ("Dictionary", "dictionary"), "2c930d": ("Print Central", "hp"), "2c930e": ("Printer Supplies", "epson"), "2ce3eb": ("Printing Services", "kinkos"),
    "2c9317": ("What's New", "news"), "2c930c": ("Thesaurus", "thesaurus"), "2c9340": ("Quick Checkout", ""), "2da4dd": ("AOL Devices", "anywhere"),
    "2c931c": ("Chat", "chat"), "2c932a": ("Shopping", "shopping"), "2c9367": ("Internet", "internet"),
    "2da4da": ("Radio", "radio"), "28b8b7": ("Quotes", "quotes"), "2c9366": ("Invitations", "evite"),
    # UK build
    "2ce3ab": ("Chat", "chat"), "2da7bf": ("Shopping", "shopping"), "2cbf68": ("Shopping", "shopping"),
    "2cfa20": ("Web", "internet"), "2ce3a9": ("Web", "internet"), "2da7ba": ("Your Money", "quotes"),
    "2da82e": ("Parental Controls", "parentalcontrols"), "2879cb": ("Parental Controls", "parentalcontrols"),
    "2ce2b9": ("My AOL", "myaol"), "2c67ce": ("Chat", "chat"), "2ca64c": ("Help With Keywords", "help"),
    "2cbf69": ("AOL Help", "help"), "2ceada": ("What's New", "news"), "2bf96b": ("Thesaurus", "thesaurus"), "2bb4b3": ("Dictionary", "dictionary"),
    "2d1b3b": ("Email Extras", "greetings"), "2d1b3c": ("Communications Centre", "chat"), "2c4a17": ("AOL Live", "aollive"),
    "2d233c": ("Groups", "boards"), "2bc03c": ("Conditions of Service", "conditions"), "2d72fc": ("Guides and Hosts", "guides"), "2cbec2": ("People Directory", "memberdirectory"),
    "2da78f": ("Banking", "money"), "2ce3c4": ("Travel Booking", "travel"), "2cbf6a": ("Classifieds", "craigslist"), "2da792": ("Gift Reminder", "calendar"),
    "2cbf6d": ("Greetings", "greetings"), "2ce3bf": ("Horoscopes", "horoscopes"), "2ce3c1": ("Maps", "maps"), "2cfef6": ("Member Interest Profiles", "memberdirectory"),
    "2da790": ("Reference Library", "reference"), "2da791": ("Shares", "quotes"), "2d1de3": ("TV Listings", "tvguide"), "2cf999": ("Parental Controls", "parentalcontrols"),
    "2d0fb8": ("All About the Internet", "internet"), "2c4eb1": ("Build Your Web Page", "hometown"), "2da794": ("Search", "search"),
    "2da793": ("Help With the Internet", "help"), "2cf5dc": ("Hometown", "hometown"), "2cf5be": ("Calendar", "calendar"), "29ce27": ("Calendar", "calendar"), "2cc2d0": ("Channels", "internet"),
    # Canadian build
    "2cc25b": ("Mail Centre", "mailcentre"), "2cc25c": ("Mail Controls", "mailcontrols"), "2cc25d": ("Greetings", "greetings"), "2cc253": ("Chat", "chat"),
    "2cc248": ("Chat Now", "chatnow"), "2cc24d": ("Find a Chat", "chat"), "2cc24e": ("Start Your Own Chat", "chat"), "2cc24f": ("Live Events", "aollive"),
    "2cc250": ("Message to Pager", "sendpage"), "2c9c66": ("Create a Home Page", "hometown"), "2c9c67": ("Groups", "boards"), "2cc251": ("Sign on a Friend", "signonafriend"),
    "2c9c6b": ("Member Directory", "memberdirectory"), "2c9c6c": ("Personals", "personals"), "2cba4a": ("People Finder", "whitepages"),
    "2cb9d1": ("Shopping", "shopping"), "2cc252": ("Business Finder", "yellowpages"), "2cb7db": ("Calendar", "calendar"), "2c9c71": ("Car Buying", "auto"),
    "2cb817": ("Classifieds", "craigslist"), "2cba45": ("Dictionary", "dictionary"), "2cba46": ("Horoscopes", "horoscopes"), "2cba47": ("Maps", "maps"),
    "2c9c88": ("Medical References", "webmd"), "2cb863": ("Movie Showtimes", "moviefone"), "2c9c8a": ("Personals", "personals"),
    "2cb492": ("Recipes", "recipes"), "2c9c8c": ("Scoreboards", "sports"), "2cba49": ("Stock Portfolios", "quotes"), "2c9c8e": ("Stock Quotes", "quotes"),
    "2c9c8f": ("Travel", "travel"), "2cb88c": ("TV Listings", "tvguide"), "2cfa5b": ("You've Got Pictures", "pictures"), "2cb48b": ("AOL Help", "help"),
    "2cfa23": ("Parental Controls", "parentalcontrols"), "2cfa26": ("Screen Names", "screennames"), "2cfa27": ("Passwords", "screennames"),
    "2cc257": ("My AOL", "myaol"), "2cfa25": ("My Profile", "profile"), "2cfa2a": ("Billing", "billing"), "2cc259": ("Quick Checkout", ""), "2db23e": ("AOL Devices", "anywhere"),
    "2cf921": ("Preferences", "preferences"), "2d4d6e": ("Online Clock", "onlineclock"),
    "2cb9d3": ("Internet", "internet"), "2cb9d7": ("Newsgroups", "newsgroups"), "2cb9db": ("FTP", "tucows"), "2cfa4f": ("Dictionary", "dictionary"), "2cfa50": ("Thesaurus", "thesaurus"),
    # German build
    "2cf6ad": ("Chat", "chat"), "286506": ("Search", "search"), "29c826": ("Internet", "internet"), "2db991": ("AOL Help", "help"),
    "2d2253": ("AOL Help", "help"), "2d224f": ("AOL Help", "help"), "2ccb02": ("AOL Help", "help"), "2d2731": ("AOL Help", "help"), "2ccad5": ("AOL Help", "help"),
    "2d1e94": ("AOL Help", "help"), "2d9f12": ("Contact", "help"), "2d9f11": ("New Members", "help"), "2d098f": ("Online Clock", "onlineclock"),
    "2d0990": ("Status", ""), "2d0991": ("AOL Guides", "guides"),
    "2ccabc": ("Today", "news"), "2cd704": ("Channels", "internet"), "2ccb15": ("What's New", "news"), "2d0992": ("Internet", "internet"),
    "2d0996": ("Create a Home Page", "hometown"), "2ccac1": ("Member Perks", ""),
    "2ccaff": ("Search", "search"), "2d2330": ("Search", "search"), "2d2594": ("Search", "search"), "2ccb12": ("Member Directory", "memberdirectory"),
    "2ccb0b": ("Email Addresses", "whitepages"), "2ccb8f": ("Member Directory", "memberdirectory"), "2ccbb0": ("Member Profile", "memberprofile"),
    "2ccadd": ("Calendar", "calendar"), "2d256e": ("Passwords", "screennames"), "2d256d": ("Screen Names", "screennames"), "2d256f": ("My Profile", "profile"),
    "2ccad7": ("Parental Controls", "parentalcontrols"), "2d256a": ("Mail Center", "mailcenter"), "2d13ec": ("Message to Pager", "sendpage"), "2d13eb": ("Fax & Voice", ""),
    "2d13f6": ("Chat", "chat"), "2d13f7": ("Find a Chat", "chat"), "2d13f8": ("Live Events", "aollive"), "2d13fa": ("AOL Live", "aollive"),
    "2d273d": ("Groups", "boards"), "2da853": ("Message Boards", "boards"), "2d1b58": ("Banking", "money"), "2dabb4": ("Shopping", "shopping"), "2ccae8": ("Finance", "money"), "2d12dc": ("Deleted Mail", ""),
    # several
    "2c9312": ("Parental Controls", "parentalcontrols"), "2c9310": ("AOL Help", "help"), "2c9313": ("Help With Keywords", "help"),
    "2c933d": ("My Profile", "profile"), "2c9342": ("Screen Names", "screennames"), "2c9343": ("Passwords", "screennames"),
    "2c931a": ("Mail Controls", "mailcontrols"), "2c9369": ("Newsgroups", "newsgroups"), "2c936a": ("FTP", "tucows"), "2c936f": ("Personals", "personals"), "2c9314": ("Billing", "billing"),
}
# The US and Canadian builds' own favorite places, aol://1391: and this number.
PLACES = {
    "44-53347": ("Using Favorite Places", "help"), "44-53348": ("AAdvantage", "aadvantage"), "44-53349": ("AOL Visa", "visa"), "44-53350": ("Insider Savings", ""),
    "44-53351": ("Long Distance", "att"), "44-53352": ("Member Rewards", "rewards"), "44-53353": ("Sign on a Friend", "signonafriend"), "44-53354": ("Address Book", "addressbook"),
    "44-53355": ("Buddy List", "buddylist"), "44-53357": ("Chat", "chat"), "44-53358": ("Groups", "boards"), "44-53359": ("Instant Messages", "im"),
    "44-53360": ("People Directory", "memberdirectory"), "44-53361": ("White Pages", "whitepages"), "45-42207": ("AOL@School", "learning"),
    "44-53362": ("Hometown", "hometown"), "44-53363": ("Find a Chat", "chat"), "44-53364": ("Horoscopes", "horoscopes"), "44-53365": ("Portfolios", "quotes"),
    "44-53366": ("Movies", "moviefone"), "44-53367": ("Music", "music"), "44-53369": ("National Weather", "weather"), "44-53370": ("Private Chat", "chat"),
    "44-53371": ("Sports Scores", "sports"), "44-53372": ("Stock Quotes", "quotes"), "44-53373": ("TV Listings", "tvguide"), "44-53374": ("US News", "usnews"),
    "44-53375": ("Computing Help", "computers"), "44-53377": ("Billing", "billing"), "44-53378": ("Mail Controls", "mailcontrols"), "44-53379": ("New Member Welcome", "welcome"),
    "44-53380": ("Parental Controls", "parentalcontrols"), "44-53381": ("Passwords", "screennames"), "44-53382": ("Quick Start", "help"),
    "44-53383": ("Screen Names", "screennames"),
    # the Canadian build came from a bank, and has its links in a menu and two buttons
    "45-51525": ("Royal Bank/AOL Partnership Area", "royalbank"), "45-51538": ("Online Banking", "money"), "45-51533": ("Online Banking", "money"),
    "45-51545": ("Online Trading", "quotes"), "45-51547": ("Starting Your Professional Career", "monster"), "45-51548": ("Travel Essentials", "travel"),
    "45-51551": ("Buying a Car", "auto"), "45-51555": ("Getting Married", "theknot"), "45-51558": ("Buying a Home", "mls"), "45-51559": ("Retirement", "money"),
    "45-51561": ("Estate Planning", "nolo"),
}
# Keywords for AOL services whose pages could not be found. Do not guess what they looked like.
MISSING = {"pagingcompany": "Paging", "reportsites": "Recommend or Report Web Sites", "orderstatus": "Order Status", "radiostations": "Radio@AOL", "quickcheckout": "Quick Checkout",
           "insidersavings": "Insider Savings", "perks": "Member Perks", "memberperks": "Member Perks",
           # of the German build
           "galerie": "Mitglieder-Galerie", "brieffreunde": "Brieffreunde", "citytreff": "City Treff", "flirtworld": "Flirtworld", "raetsel": "Rätsel", "panorama": "Panorama",
           "promitest": "Promitest", "iq": "IQ-Tester", "kwizz": "Kwizz", "skat": "Skat"}
# Menu entries and buttons for windows AOL has itself: the Buddy List (US, UK, Canada, Germany), writing an instant message (US, Germany),
# and the mailbox (Germany: new, read and sent mail).
# The German AOL opens new mail itself before it asks. Opening it again would leave its other two tabs empty.
# The keywords are those of server.OWN_WINDOWS.
OWN_FORMS = {"2c9322": "buddylist", "2cf1d8": "buddylist", "2cfa2b": "buddylist", "2ceeae": "im",
             "2d13f1": "buddylist", "2dc193": "im", "2cedb4": "", "2d12c1": "oldmail", "2d12c2": "sentmail"}


def read(key: str) -> str:
    """The text of a page, in the language of this member's AOL if content has a folder with it."""
    own = FOLDER / language.now() / f"{key}.txt"
    return (own if language.now() and own.exists() else FOLDER / f"{key}.txt").read_text(encoding="utf-8")


def keywords() -> list:
    return sorted(path.stem for path in FOLDER.glob("*.txt"))


def listing(works=lambda target: True) -> str:
    """The keywords that are not web sites, one per line, as far as they work for this member. The chat rooms have no page."""
    left_out = (*UNLISTED, *stories())
    return "\n".join(f"  {k}" for k in sorted(german.KEYWORDS.get(k, k) if language.now() else k for k in {*(k for k in keywords() if k not in left_out), "boards", "calendar", "chat", "chat now", "member directory", "mail", "mail center", "mail controls", "notify aol", "parental controls", "radio", "sign on a friend", "buddy list", "im", "keywords", "myaol", "profile", "web"} if works(k)))


def chosen(text: str) -> list:
    """The pages and web sites named in a {buttons: ...} line."""
    found = re.search(r"\{buttons:([^}]*)\}", text)
    known = keywords() if found else ()
    return [k for k in map(sites.key, found[1].split(",")) if k in known or k in ELSEWHERE or k in sites.directory.load().sites][:MAX_BUTTONS] if found else []


def title_of(key: str) -> str:
    return read(key).partition("\n")[0].strip()


def targets() -> list:
    """Everything a button can lead to."""
    return list(dict.fromkeys(keywords() + [k for name in keywords() for k in chosen(read(name))]))


def label(key: str) -> str:
    if key in ELSEWHERE:
        return tr(ELSEWHERE[key])
    if key not in keywords():
        return sites.directory.load().sites[key].title
    title, short = title_of(key), tr(key.capitalize())
    return short if key in title.lower() or short != key.capitalize() else title  # "News" for "AOL News"


def stories() -> list:
    return chosen(read("news")) if "news" in keywords() else []


def headlines() -> str:
    return "\n".join(f"  \u2022 [{title_of(k)}|{k}]" for k in stories())


def as_html(text: str, works=lambda target: True) -> str:
    """The text of a page for AOL: [words|keyword] and [words|http://address] are links, *words* are bold. ``works``
    tells whether this member can open a target: other addresses are left out, and other keywords are only words."""
    def link(found):
        words, target = found[1], found[2].strip()
        if target.startswith("http://"):
            return f'<A HREF="{target}">{words}</A>' if works(target) else "\0"
        return f'<A HREF="aol://1722:{target}">{words}</A>' if works(target) else words
    text = html.escape(text, quote=False).replace("\u2022", "&#149;")
    text = re.sub(r"\[([^\]|\n]+)\|([^\]\n]+)\]", link, text)
    text = re.sub(r" *(&#149; *)?\0", "\0", text)
    text = re.sub(r"^(\*[^*\n]+\*\n)?(\0+(\n|\Z))+(?=\n|\Z)", "", text, flags=re.M)  # lines with nothing left, and the head above them
    text = re.sub(r"^\0+\n", "", text, flags=re.M).replace("\0", "").rstrip()
    text = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<B>\1</B>", text)
    lines = [re.sub(r"^ +", lambda m: "&nbsp;" * len(m[0]), line) for line in text.split("\n")]
    return '<HTML><FONT FACE="Arial" SIZE=2 PTSIZE=9 COLOR="#000000">' + "<BR>".join(lines) + "&nbsp;</FONT></HTML>"


def load(keyword: str, name: str, works=lambda target: True):
    """Return (key, title, text) or None. Case and spaces in the keyword do not matter."""
    key = sites.key(keyword)
    if key not in keywords():
        return None
    title, _, text = read(key).partition("\n")
    fill = lambda s: s.strip().replace("{keywords}", listing(works)).replace("{headlines}", headlines()).replace("{name}", name)
    return key, fill(title), fill(text)


def open_page(keyword: str, name: str, response_id: bytes = b"", works=lambda target: True) -> list:
    """Return the atom streams that open a page, or a 'not found' window. ``works``: see as_html."""
    found = load(keyword, name, works)
    if not found:
        shown, near = keyword.strip()[:40], sites.directory.load().near(keyword, keywords())
        found = ("notfound", tr("Keyword Not Found"),
                 tr('There is no page for "{keyword}" on this server.', keyword=shown) + "\n\n"
                 + (tr("Did you mean: {keywords}?", keywords=", ".join(near)) + "\n\n" if near else "")
                 + tr("Keyword: keywords shows all web sites. These work as well:") + "\n" + listing(works))
    key, title, text = found
    wanted = chosen(text)
    text = re.sub(r"\n*\{buttons:[^}]*\}", "", text)
    news = stories()
    buttons = [(text, k) for text, k in ([(label(k), k) for k in ("help", "about") if k in keywords()] if key == "news" else [(label(k), k) for k in wanted]
               or [(label(k), k) for k in keywords() if k not in (key, *news) and len(k) <= MAX_LABEL][:MAX_BUTTONS]) if works(k)]
    return [windows.close(key), windows.page(key, title, text, buttons, response_id, windows.CORNER if key == "slingo" else windows.CENTER, html=as_html(text, works))]


def open_form(form: str, name: str, response_id: bytes = b"") -> list:
    """Answer a click on one of AOL's own buttons: with the page for it, if there is one."""
    title, keyword = FORMS.get(form, ("", ""))
    return open_page(keyword, name, response_id) if keyword in keywords() else not_available(title, response_id)


def not_available(title: str = "", response_id: bytes = b"") -> list:
    what, title = f'"{tr(title)}"' if title else tr("This part of AOL"), tr(title or "Not Available")
    buttons = [(label(k), k) for k in ("help", "news", "about") if k in keywords()]
    text = tr("{what} is not available yet on this server.", what=what)
    return [windows.close("notavailable"), windows.page("notavailable", title, text, buttons, response_id)]
