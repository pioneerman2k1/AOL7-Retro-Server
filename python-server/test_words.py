"""Tests what aol7patch.exe says in German (setup-tool/words.c)."""
import re
import unittest
from pathlib import Path

import language

TOOL = Path(__file__).with_name("setup-tool")
SOURCES = "aol7patch", "dialup", "servers", "icons", "relay98", "secure", "mail98", "im98", "buddies98", "styled98"
STRING = r'"(?:[^"\\\n]|\\.)*"'
ESCAPES = {r"\r": "\r", r"\n": "\n", r"\"": '"', r"\\": "\\"}
SIZE_ONLY = "<B>[Not encrypted]</B> "


def texts(source: str) -> list:
    """The texts in C source, with those that follow each other joined."""
    source = re.sub(rf"({STRING})|/\*.*?\*/|//[^\n]*", lambda m: m[1] or " ", source, flags=re.S)
    source = re.sub(r'#include.*|"\s*\n?\s*"', lambda m: "" if m[0].startswith('"') else " ", source)
    return [re.sub(r'\\[rn"\\]', lambda m: ESCAPES[m[0]], text[1:-1]) for text in re.findall(STRING, source)]


def table() -> dict:
    found = texts((TOOL / "words.c").read_text(encoding="utf-8").split("WORDS[] = {")[1].split("\n};")[0])
    return dict(zip(found[::2], found[1::2], strict=True))


class WordsTests(unittest.TestCase):
    def test_every_text_is_there(self):
        said = {text for name in SOURCES for text in texts((TOOL / f"{name}.c").read_text(encoding="utf-8"))}
        said |= {text for text in texts((TOOL / "aol7patch.rc").read_text()) if " " in text and "/" not in text}
        for text in said:
            if not re.search(r"[a-z]{2,} [a-z]", text) or text in table():
                continue
            with self.subTest(text):  # what else has words: AOL's scripts, and what the server translates or others see
                with language.speaking(language.GERMAN):
                    known = language.told(text.replace("%s", "Ann")) != text.replace("%s", "Ann")
                self.assertTrue(known or text.startswith(("#", r"\0", "TITLE", "Step 2", "Schritt 3", "Connected at", "I am away")), text)
        for text in table():
            self.assertIn(text, said)

    def test_formats(self):
        for english, words in table().items():
            with self.subTest(english):
                self.assertEqual(re.findall(r"%[-\d]*.", words), re.findall(r"%[-\d]*.", english))
                words.encode("latin-1")  # what is not in it cannot be shown
                self.assertLess(len(words), 900)  # wsprintf stops at 1024
                for end in (len(english) - len(english.lstrip("\r\n")), len(words) - len(words.lstrip("\r\n"))):
                    self.assertIn(end, (0, 4))
                self.assertEqual(english.count("<BR>"), words.count("<BR>"))
                self.assertEqual(english[-1] == " ", words[-1] == " " or english == SIZE_ONLY)

    def test_sizes(self):
        words = table()
        self.assertEqual(len(words[SIZE_ONLY]), len(SIZE_ONLY))
        for text in words:
            if "This room is" in text or text.startswith(("[This line", "[A line")):
                self.assertLess(len(words[text]), 200)
        self.assertLess(len(words["(Locked with another key)"]), 80)
        self.assertLess(len(words["(cannot be opened)"]), 40)

    def test_keys_in_the_window(self):
        labels = [text for text in texts((TOOL / "aol7patch.rc").read_text()) if "&" in text]
        for keys in ([text[text.index("&") + 1].lower() for text in labels], [table()[t][table()[t].index("&") + 1].lower() for t in labels]):
            self.assertEqual(len(set(keys)), len(keys))


if __name__ == "__main__":
    unittest.main()
