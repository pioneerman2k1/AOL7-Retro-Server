"""Keyword pages, read from content/<keyword>.txt: a title line, then the text.

Files are read on every request, so edits show up without a restart. {name} and
{keywords} are filled in.
"""
import re
from pathlib import Path

import windows

FOLDER = Path(__file__).with_name("content")
MAX_BUTTONS = 5


def keywords() -> list:
    return sorted(path.stem for path in FOLDER.glob("*.txt"))


def load(keyword: str, name: str):
    """Return (key, title, text) or None. Case and spaces in the keyword do not matter."""
    key = re.sub(r"[^a-z0-9]", "", keyword.lower())
    if key not in keywords():
        return None
    title, _, text = (FOLDER / f"{key}.txt").read_text(encoding="utf-8").partition("\n")
    listing = "\n".join(f"  {k}" for k in keywords())
    fill = lambda s: s.strip().replace("{keywords}", listing).replace("{name}", name)
    return key, fill(title), fill(text)


def open_page(keyword: str, name: str, response_id: bytes = b"") -> list:
    """Return the atom streams that open a page, or a 'not found' window."""
    found = load(keyword, name)
    if not found:
        shown = keyword.strip()[:40]
        found = ("notfound", "Keyword Not Found",
                 f'There is no page for "{shown}" on this server.\n\nTry one of these:\n'
                 + "\n".join(f"  {k}" for k in keywords()))
    key, title, text = found
    buttons = [(k.capitalize(), k) for k in keywords() if k != key][:MAX_BUTTONS]
    return [windows.close(key), windows.page(key, title, text, buttons, response_id)]
