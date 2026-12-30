import ast
import datetime
import re
import struct
import threading
import types
import unittest
from pathlib import Path

import art
import chat
import fdo
import german
import language
import names
import p3
import pages
import services
import sites
import welcome
import windows
from language import told, tr
from server import Link
from test_server import OneMember, client, frames, said, sign_on

HERE = Path(__file__).parent
CODE = [ast.parse(path.read_text(encoding="utf-8")) for path in HERE.glob("*.py") if not path.name.startswith("test_") and path.name not in ("language.py", "german.py")]
REFUSALS = ("Refused", "Problem", "_no_file", "_not_sent", "error_page")


def looked_up() -> set:
    """Every text the code asks for."""
    found = set()
    for call in (n for tree in CODE for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") in ("tr", "several")):
        for part in call.args:
            found |= {n.value for n in ([part.body, part.orelse] if isinstance(part, ast.IfExp) else [part]) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    return found


def link_for(entries):
    """A connection that has to find out the language, and the answers of an AOL with these entries in its list."""
    link, tx, out = Link(members=OneMember()), 16, []
    link.speaks = None
    sent = link.feed(sign_on("Tester", "right1"))
    while entries is not None and link.speaks is None:
        tx += 1
        entry, entries = entries[0], entries[1:]
        out.append(sent)
        sent = link.feed(client(tx, p3.DATA, names.ANSWER + b"\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, entry.encode("latin-1")))))
    return link, said(f.payload for f in frames(sent))


class LanguageTests(unittest.TestCase):
    def test_everything_has_german_words(self):
        texts = looked_up() | {p[5] for parts in services.PARTS.values() for p in parts.values() if len(p) > 5} | {b[0] for b in chat.FONT_BUTTONS}
        texts |= {text for text, _ in (*welcome.PLACES, *welcome.KIDS_PLACES)} | set(pages.ELSEWHERE.values()) | {c.title for c in sites.directory.load().channels}
        self.assertGreater(len(texts), 250)
        self.assertEqual(texts - set(german.WORDS), {"My AOL"})  # its name in the German AOL too

    def test_german_words_fit(self):
        places = lambda text: sorted(set(re.findall(r"\{\w+\}", text)))
        for english, words in german.WORDS.items():
            self.assertEqual(places(english), places(words), english)
            words.encode("latin-1")
        for keyword, words in german.KEYWORDS.items():
            self.assertEqual(sites.key(keyword), pages.ALIASES[sites.key(words)])

    def test_refusals_are_known(self):
        """They are written in English where they happen, with numbers and names filled in."""
        found = 0
        with language.speaking(language.GERMAN):
            for call in (n for tree in CODE for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) in REFUSALS and n.args):
                for part in [call.args[0].body, call.args[0].orelse] if isinstance(call.args[0], ast.IfExp) else call.args[:1]:
                    if isinstance(part, ast.JoinedStr):
                        text = "".join(n.value if isinstance(n, ast.Constant) else "42" for n in part.values)
                    elif isinstance(part, ast.Constant) and isinstance(part.value, str):
                        text = part.value
                    else:
                        continue
                    found += 1
                    self.assertNotEqual(told(text), text)
            self.assertEqual(told("Not sent. There is no member here called Joe, Jim."), "Nicht abgeschickt. Hier gibt es kein Mitglied namens Joe, Jim.")
            self.assertEqual(told("something else"), "something else")
        self.assertGreater(found, 40)

    def test_pages_match(self):
        """The German pages have the same links, buttons and places as the English ones."""
        for path in (HERE / "content").glob("*.txt"):
            english, words = path.read_text(encoding="utf-8"), (path.parent / "de" / path.name).read_text(encoding="utf-8")
            for pattern in (r"\{[^}]*\}", r"\|([^\]\n]+)\]"):
                self.assertEqual(re.findall(pattern, english), re.findall(pattern, words), path.name)
            words.replace("\u2022", "").encode("latin-1")
        self.assertEqual({p.name for p in (HERE / "content" / "de").iterdir()}, {p.name for p in (HERE / "content").glob("*.txt")})

    def test_pictures_match(self):
        size = lambda path: struct.unpack("<HH", path.read_bytes()[6:10])
        own = list((HERE / "pictures" / "de").glob("*.gif"))
        self.assertGreater(len(own), 40)
        for path in own:
            self.assertEqual(size(path), size(path.parent.parent / path.name), path.name)
        usual = art.picture("mail")
        with language.speaking(language.GERMAN):
            self.assertNotEqual(art.picture("mail"), usual)
            self.assertEqual(art.picture("computer"), art.pictures()["computer"][0])  # without words
            self.assertTrue(art.answer(art.picture("mail")))
        self.assertTrue(art.answer(usual))

    def test_dates(self):
        day = datetime.date(2001, 10, 16)
        self.assertEqual((language.date(day), language.date(day, True), language.weekday(day)), ("October 16, 2001", "Oct 16, 2001", "Tuesday"))
        with language.speaking(language.GERMAN):
            self.assertEqual((language.date(day), language.date(day, True), language.weekday(day)), ("16. Oktober 2001", "16.10.2001", "Dienstag"))
        self.assertEqual(tr("Help"), "Help")

    def test_each_thread_has_its_own(self):
        heard = []
        with language.speaking(language.GERMAN):
            thread = threading.Thread(target=lambda: heard.append(tr("Help")))
            thread.start()
            thread.join()
            heard.append(tr("Help"))
        self.assertEqual(heard, ["Help", "Hilfe"])


class RecognizedTests(unittest.TestCase):
    def test_german(self):
        link, shown = link_for(["Tester", "Other", "Neues Mitglied"])
        self.assertEqual((link.speaks, link.name, link.me.language), ("de", "Tester", "de"))
        self.assertIn("Willkommen, Tester!", shown.decode("latin-1"))
        self.assertIn(b"Kindersicherung", shown)
        link.end()

    def test_full_list(self):
        link, _ = link_for([f"Name{i}" for i in range(names.MOST)] + ["Bereits Mitglied"])
        self.assertEqual(link.speaks, "de")
        link.end()

    def test_others(self):
        for entries in (["New User"], ["Tester", "New User"], [""], [f"Name{i}" for i in range(names.MOST + 1)]):
            link, shown = link_for(entries)
            self.assertEqual((link.speaks, link.name), ("", "Tester"))
            self.assertIn(b"Welcome, Tester!", shown)
            link.end()

    def test_no_answer(self):
        link, _ = link_for(None)
        self.assertIsNone(link.name)
        link._too_late()
        self.assertIn(b"Welcome, Tester!", said(f.payload for f in frames(link.flush())))
        self.assertEqual(link.speaks, "")
        link.end()

    def test_form_is_german(self):
        link = Link(members=OneMember())
        link.speaks = None
        link.feed(sign_on("Neues Mitglied", ""))
        shown = said(f.payload for f in frames(link.feed(client(17, p3.DATA, names.ANSWER + b"\0\0" + fdo.stream(fdo.atom(fdo.DE_DATA, b"Neues Mitglied"))))))
        self.assertIn("Bitte geben Sie Ihren AOL-Namen", shown.decode("latin-1"))
        self.assertIsNone(link.name)

    def test_others_are_told_in_their_language(self):
        link, _ = link_for(["New User"])
        guest = types.SimpleNamespace(heard=[])
        link.post.join("Greta", guest.heard.append, language.GERMAN)
        link.members.load = lambda: {"greta": {"name": "Greta"}, "tester": {"name": "Tester"}}
        fields = ((b"\6", b"Greta"), (b"\2", b"Hi"), (b"\5", b"Den"))
        link.feed(client(17 + 1, p3.DATA, chat.INVITE + b"\0\0" + fdo.stream(*(fdo.atom(*pair) for tag, text in fields for pair in (
            (windows.CONTEXT_TAG, tag), (fdo.DE_DATA, text))), fdo.atom(fdo.END))))
        self.assertTrue(guest.heard)
        self.assertIn("Einladung zum Buddy-Chat", said(guest.heard).decode("latin-1"))
        link.end()


if __name__ == "__main__":
    unittest.main()
