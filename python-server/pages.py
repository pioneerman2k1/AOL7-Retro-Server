"""Keyword pages, read from content/<keyword>.txt: a title line, then the text.

Files are read on every request, so edits show up without a restart. {name} and
{keywords} are filled in.
"""
import re
from pathlib import Path

import windows

FOLDER = Path(__file__).with_name("content")
MAX_BUTTONS = 5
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
}
BUDDY_FORMS = {"2c9322": 7, "2ceeae": 16}  # US build: show the Buddy List, write an instant message


def keywords() -> list:
    return sorted(path.stem for path in FOLDER.glob("*.txt"))


def listing() -> str:
    """Every keyword that does something, one per line. The chat rooms have no page."""
    return "\n".join(f"  {k}" for k in sorted({*keywords(), "chat"}))


def load(keyword: str, name: str):
    """Return (key, title, text) or None. Case and spaces in the keyword do not matter."""
    key = re.sub(r"[^a-z0-9]", "", keyword.lower())
    if key not in keywords():
        return None
    title, _, text = (FOLDER / f"{key}.txt").read_text(encoding="utf-8").partition("\n")
    fill = lambda s: s.strip().replace("{keywords}", listing()).replace("{name}", name)
    return key, fill(title), fill(text)


def open_page(keyword: str, name: str, response_id: bytes = b"") -> list:
    """Return the atom streams that open a page, or a 'not found' window."""
    found = load(keyword, name)
    if not found:
        shown = keyword.strip()[:40]
        found = ("notfound", "Keyword Not Found",
                 f'There is no page for "{shown}" on this server.\n\nTry one of these:\n'
                 + listing())
    key, title, text = found
    buttons = [(k.capitalize(), k) for k in keywords() if k != key][:MAX_BUTTONS]
    return [windows.close(key), windows.page(key, title, text, buttons, response_id)]


def open_form(form: str, name: str, response_id: bytes = b"") -> list:
    """Answer a click on one of AOL's own buttons: with the page for it, if there is one."""
    title, keyword = FORMS.get(form, ("Not Available", ""))
    if keyword in keywords():
        return open_page(keyword, name, response_id)
    what = f'"{title}"' if form in FORMS else "This part of AOL"
    buttons = [(k.capitalize(), k) for k in keywords()][:MAX_BUTTONS]
    text = f"{what} is not available on this server."
    return [windows.close("notavailable"), windows.page("notavailable", title, text, buttons, response_id)]
