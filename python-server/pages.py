"""Keyword pages, read from content/<keyword>.txt: a title line, then the text.

Files are read on every request, so edits show up without a restart. {name}, {keywords} and
{headlines} (the titles of the stories that news.txt has buttons for) are filled in. A line
{buttons: one, two} chooses the pages or web sites that get a button.
"""
import re
from pathlib import Path

import sites
import windows

FOLDER = Path(__file__).with_name("content")
MAX_BUTTONS = 5
MAX_LABEL = 10  # longer keywords get no button of their own accord
UNLISTED = ("parentalcontrolskids", "parentalcontrolsteen")  # shown in place of another page
ALIASES = {"lol": "lolonline", "shorthand": "lolonline", "roll": "dice", "rolldice": "dice"}  # other keywords for pages
ELSEWHERE = {"chat": "Chat Rooms", "chatnow": "Chat Now"}  # buttons can lead to these, which are not pages
# Windows AOL asks for by number when a button or menu entry is clicked: title and keyword.
# A page called content/<keyword>.txt takes the place of the "not available" window.
FORMS = {
    # US build
    "2c931c": ("Chat", "chat"), "2c932a": ("Shopping", "shopping"), "2c9367": ("Internet", "internet"),
    "2da4da": ("Radio", "radio"), "28b8b7": ("Quotes", "quotes"), "2c9366": ("Invitations", "invitations"),
    # UK build
    "2ce3ab": ("Chat", "chat"), "2da7bf": ("Shopping", "shopping"), "2cbf68": ("Shopping", "shopping"),
    "2cfa20": ("Web", "internet"), "2ce3a9": ("Web", "internet"), "2da7ba": ("Your Money", "quotes"),
    "2da82e": ("Parental Controls", "parentalcontrols"), "2879cb": ("Parental Controls", "parentalcontrols"),
    "2ce2b9": ("My AOL", "myaol"), "2c67ce": ("Chat", "chat"), "2ca64c": ("Help With Keywords", "help"),
    "2cbf69": ("AOL Help", "help"),
    # both
    "2c9310": ("AOL Help", "help"), "2c9313": ("Help With Keywords", "help"),
    "2c933d": ("My Profile", "profile"), "2c9342": ("Screen Names", "screennames"), "2c9343": ("Passwords", "screennames"),
}
BUDDY_FORMS = {"2c9322": 7, "2ceeae": 16}  # US build: show the Buddy List, write an instant message


def keywords() -> list:
    return sorted(path.stem for path in FOLDER.glob("*.txt"))


def listing() -> str:
    """The keywords that are not web sites, one per line. The chat rooms have no page."""
    return "\n".join(f"  {k}" for k in sorted({*(k for k in keywords() if k not in (*UNLISTED, *stories())), "chat", "chat now", "mail", "buddy list", "im", "keywords", "myaol", "profile", "web"}))


def chosen(text: str) -> list:
    """The pages and web sites named in a {buttons: ...} line."""
    found = re.search(r"\{buttons:([^}]*)\}", text)
    return [k for k in map(sites.key, found[1].split(",")) if k in keywords() or k in ELSEWHERE or k in sites.directory.load().sites][:MAX_BUTTONS] if found else []


def title_of(key: str) -> str:
    return (FOLDER / f"{key}.txt").read_text(encoding="utf-8").partition("\n")[0].strip()


def targets() -> list:
    """Everything a button can lead to."""
    return list(dict.fromkeys(keywords() + [k for name in keywords() for k in chosen((FOLDER / f"{name}.txt").read_text(encoding="utf-8"))]))


def label(key: str) -> str:
    if key in ELSEWHERE:
        return ELSEWHERE[key]
    if key not in keywords():
        return sites.directory.load().sites[key].title
    return key.capitalize() if len(key) <= MAX_LABEL else title_of(key)


def stories() -> list:
    return chosen((FOLDER / "news.txt").read_text(encoding="utf-8")) if "news" in keywords() else []


def headlines() -> str:
    return "\n".join("  " + title_of(k) for k in stories())


def load(keyword: str, name: str):
    """Return (key, title, text) or None. Case and spaces in the keyword do not matter."""
    key = sites.key(keyword)
    if key not in keywords():
        return None
    title, _, text = (FOLDER / f"{key}.txt").read_text(encoding="utf-8").partition("\n")
    fill = lambda s: s.strip().replace("{keywords}", listing()).replace("{headlines}", headlines()).replace("{name}", name)
    return key, fill(title), fill(text)


def open_page(keyword: str, name: str, response_id: bytes = b"") -> list:
    """Return the atom streams that open a page, or a 'not found' window."""
    found = load(keyword, name)
    if not found:
        shown, near = keyword.strip()[:40], sites.directory.load().near(keyword, keywords())
        found = ("notfound", "Keyword Not Found",
                 f'There is no page for "{shown}" on this server.\n\n'
                 + (f"Did you mean: {', '.join(near)}?\n\n" if near else "")
                 + "Keyword: keywords shows all web sites. These work as well:\n" + listing())
    key, title, text = found
    wanted = chosen(text)
    text = re.sub(r"\n*\{buttons:[^}]*\}", "", text)
    news = stories()
    buttons = ([(title_of(k), k) for k in wanted] if key == "news" else [(label(k), k) for k in wanted]
               or [(k.capitalize(), k) for k in keywords() if k not in (key, *news) and len(k) <= MAX_LABEL][:MAX_BUTTONS])
    return [windows.close(key), windows.page(key, title, text, buttons, response_id, windows.CORNER if key == "slingo" else windows.CENTER)]


def open_form(form: str, name: str, response_id: bytes = b"") -> list:
    """Answer a click on one of AOL's own buttons: with the page for it, if there is one."""
    title, keyword = FORMS.get(form, ("Not Available", ""))
    if keyword in keywords():
        return open_page(keyword, name, response_id)
    what = f'"{title}"' if form in FORMS else "This part of AOL"
    buttons = [(k.capitalize(), k) for k in keywords() if k not in stories() and len(k) <= MAX_LABEL][:MAX_BUTTONS]
    text = f"{what} is not available on this server."
    return [windows.close("notavailable"), windows.page("notavailable", title, text, buttons, response_id)]
