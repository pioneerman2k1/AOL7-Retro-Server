import ctypes
import os
import random
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from styled import BOLD, FONTS, ITALIC, LARGEST, LONGEST, MOST_STYLES, MOST_TEXT, SIZE, markup, pack, parse, unpack

CLANG = shutil.which("clang") or shutil.which("clang", path=r"C:\Program Files\LLVM\bin")
TOOL = Path(__file__).with_name("setup-tool")
PARTS = ["<", ">", "&", '"', "'", "<B>", "</B>", "<u>", "</U>", "<I x=1>", "<FONT ", "</FONT>", "COLOR=", '"#00ff00"', "FACE=", "Arial", "'Comic Sans MS'", "SIZE=", "4", "0099", " ",
         "x", "&lt;", "&amp;", "&nbsp;", "&#60;", "&#0;", "&#300;", "&who;", "<A HREF=", "<grin>", "</x &lt;>", "<BR>", "</", "<!", "\1", "\xa0", "\xe9", "="]
SAFE = re.compile(r'(?:[^<&]|&(?:lt|gt|amp);|</?[BIU]>|<FONT(?: FACE="[A-Za-z ]+")?(?: SIZE=[1-5])?(?: COLOR="#[0-9a-f]{6}")?>)*')


class StyledTests(unittest.TestCase):
    def test_styles_are_kept(self):
        words, styles = parse('<HTML><BODY BGCOLOR="#ffffff"><FONT COLOR="#ff0000" SIZE=2 PTSIZE=10 FACE="Comic Sans MS">Hi <B>you</B></FONT> all</BODY></HTML>')
        self.assertEqual(words, "Hi you all")
        comic = FONTS.index("Comic Sans MS") + 1
        self.assertEqual(styles, [(0, 0, comic, 0xFF0000), (3, BOLD, comic, 0xFF0000), (7, 0, 0, 0)])
        self.assertEqual(parse(markup(words, styles)), (words, styles))
        self.assertEqual(unpack(pack(words, styles)), (words, styles))
        self.assertEqual(len(pack(words, styles)), SIZE)

    def test_plain_lines(self):
        for line in ("hello", "1 < 2 & 3 > 2", "caf\u00e9", ""):
            self.assertEqual(unpack(pack(line, [])), (line, []))
            self.assertEqual(parse(markup(line, [])), (line, []))
        self.assertEqual(pack("hello", [])[:6], b"hello\0")  # what older relays read
        self.assertEqual(parse("  a \r\n b<BR>c&nbsp; "), ("a b c", []))

    def test_nothing_else_gets_through(self):
        for bad in ('<A HREF="http://x">x</A>', '<IMG SRC="http://x">x', '<SCRIPT>x</SCRIPT>', '<FONT COLOR="#ff0000" ONCLICK="y">x</FONT>',
                    '<FONT FACE="A&quot;><A HREF=1>">x', "<FONT SIZE=999 COLOR=red>x", "<!-- <B> -->x", "&lt;A HREF=1&gt;x"):
            self.assertRegex(markup(*parse(bad)), f"^{SAFE.pattern}$", msg=bad)
        self.assertLessEqual(parse("<FONT SIZE=999>x")[1][0][1] >> 3, LARGEST)

    def test_what_people_write(self):
        for text in ("<grin>", "I <3 you", "a <b", "<g> </g>", "x > y"):
            self.assertEqual(parse(text), (text, []))
            self.assertEqual(markup(*parse(text)), text.replace("<", "&lt;").replace(">", "&gt;"))
        self.assertEqual(parse('<HTML><FONT  SIZE=2 PTSIZE=10 FAMILY="SANSSERIF" FACE="Arial" LANG="0">hi</FONT></HTML>'), ("hi", []))  # what AOL shows anyway

    def test_markup(self):
        self.assertEqual(markup(*parse('a<B>b<FONT COLOR="#ff0000" SIZE=4>c<I></B>d</I></FONT>')),
                         'a<B>b<FONT SIZE=4 COLOR="#ff0000">c</B><I>d</I><FONT SIZE=2 COLOR="#000000"> ')
        full = markup(*parse('<B><I><U><FONT FACE="Times New Roman" SIZE=5 COLOR="#ff0000">' + "x" * MOST_TEXT))
        self.assertEqual((full.count("x"), full[:62]), (MOST_TEXT, '<FONT FACE="Times New Roman" SIZE=5 COLOR="#ff0000"><B><I><U>x'))
        self.assertEqual(len(markup("&" * MOST_TEXT, [(0, BOLD, 0, 0)])), LONGEST)

    def test_limits(self):
        words, styles = parse("".join(f"<B>{c}</B>{c}" for c in "abcdefghijklmnopqrstuvwxyz" * 10))
        self.assertEqual((len(words), len(styles)), (MOST_TEXT, MOST_STYLES))
        self.assertEqual(unpack(pack(words, styles)), (words, styles))
        self.assertEqual(parse("</B></FONT></I><I>x</I></I>y")[1], [(0, ITALIC, 0, 0), (1, 0, 0, 0)])

    def test_noise(self):
        noise = random.Random(1)
        for _ in range(3000):
            words, styles = parse("".join(noise.choices(PARTS, k=30)))
            self.assertRegex(markup(words, styles), f"^{SAFE.pattern}$")
            self.assertEqual(unpack(pack(words, styles)), (words, styles))
            self.assertRegex(markup(*unpack(noise.randbytes(SIZE))), f"^{SAFE.pattern}$")

    @unittest.skipUnless(os.name == "nt" and CLANG, "needs Windows and clang")
    def test_relay_does_the_same(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        library = Path(folder) / "styled.dll"
        subprocess.run([CLANG, "-shared", "-O1", "-Wall", "-Werror", "-o", library, TOOL / "styled98.c", "-luser32",
                        "-Xlinker", "/export:styled_pack", "-Xlinker", "/export:styled_html"], check=True, capture_output=True)
        tool = ctypes.CDLL(str(library))
        self.addCleanup(ctypes.windll.kernel32.FreeLibrary, ctypes.c_void_p(tool._handle))
        line, text = ctypes.create_string_buffer(b"\xaa" * (SIZE + 1), SIZE + 1), ctypes.create_string_buffer(2600)
        noise = random.Random(2)
        fixed = ["", "hello", "<FONT " * 30 + ">x", "<FONT SIZE=3>" * 30 + "x" + "</FONT>" * 25 + "y", "&" * 300, "<" * 300,
                 "".join(f'<B><I><U><FONT FACE="Times New Roman" SIZE=5 COLOR="#{i:06x}">{"&" * 25}</FONT>' for i in range(20))]
        for given in fixed + ["".join(noise.choices(PARTS, k=60)) for _ in range(20000)]:
            packed = pack(*parse(given))
            self.assertEqual(tool.styled_pack(given.encode("latin-1"), line), len(parse(given)[0]), msg=given)
            self.assertEqual(line.raw, packed + b"\xaa", msg=given)
            raw = packed if noise.random() < .5 else bytes(noise.choices(range(256), k=SIZE)) if noise.random() < .5 else \
                packed[:201] + bytes(noise.choices(range(12), k=SIZE - 201))
            size = tool.styled_html(raw, text)
            self.assertLessEqual(size, LONGEST)
            self.assertEqual(text.raw[:size + 1], markup(*unpack(raw)).encode("latin-1") + b"\0")


if __name__ == "__main__":
    unittest.main()
