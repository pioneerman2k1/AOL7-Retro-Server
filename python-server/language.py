"""The language of what the server shows: English, or German for the German AOL 7.0.

``tr("Hello, {name}", name="Joe")`` looks the words up in german.py, by the English text, and fills them in. What is not
there stays English. The language belongs to the thread, because the text for a member is made in the thread of that
member's connection: see ``speaking``. Longer texts are files: content/de and pictures/de.
"""
import datetime
import re
import threading
from contextlib import contextmanager
from functools import lru_cache

import german

ENGLISH, GERMAN = "", "de"
_thread = threading.local()


def now() -> str:
    return getattr(_thread, "language", ENGLISH)


def use(language: str):
    _thread.language = language


@contextmanager
def speaking(language: str):
    """For text that is for somebody else, or made in a thread of its own."""
    before = now()
    use(language)
    try:
        yield
    finally:
        use(before)


def tr(text: str, **fill) -> str:
    found = german.WORDS.get(text, text) if now() == GERMAN else text
    return found.format(**fill) if fill else found


def several(n: int, one: str, more: str, **fill) -> str:
    """``one`` or ``more``, with {n} filled in."""
    return tr(one if n == 1 else more, n=n, **fill)


def told(text: str) -> str:
    """A sentence that is already filled in: why something was refused, here or by the relay on the member's PC."""
    if now() == GERMAN and text not in german.WORDS:
        for pattern, names, words in _patterns():
            if found := pattern.fullmatch(text):
                return words.format(**dict(zip(names, found.groups())))
    return tr(text)


@lru_cache
def _patterns() -> list:
    """(pattern of the English sentence, what it has places for, German), those with the most words of their own first."""
    filled = [(re.split(r"\{\w+\}", english), re.findall(r"\{(\w+)\}", english), words) for english, words in german.WORDS.items() if "{" in english]
    filled.sort(key=lambda item: -sum(map(len, item[0])))
    return [(re.compile("(.+)".join(map(re.escape, parts)), re.S), names, words) for parts, names, words in filled]


def month(day) -> str:
    return german.MONTHS[day.month - 1] if now() == GERMAN else f"{day:%B}"


def weekday(day) -> str:
    return german.DAYS[day.weekday()] if now() == GERMAN else f"{day:%A}"


def date(day, short: bool = False) -> str:
    """October 16, 2001, or Oct 16, 2001 if ``short``."""
    if now() == GERMAN:
        return f"{day.day}.{day.month}.{day.year}" if short else f"{day.day}. {month(day)} {day.year}"
    return f"{day:%b} {day.day}, {day.year}" if short else f"{day:%B} {day.day}, {day.year}"


def moment(when: int, short: bool = False) -> str:
    """A date and time in seconds, as this server's clock shows it."""
    day = datetime.datetime.fromtimestamp(when)
    return tr("{day} at {time} (server time)", day=date(day, short), time=f"{day.hour}:{day.minute:02}")
