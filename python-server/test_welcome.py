import re
import struct
import unittest

import art
import chat
import fdo
import language
import pages
import services
import server
import sites
import welcome
import windows
from test_server import client, frames, signed_on
import p3


def shown(**more):
    given = {"name": "Test User", "works": lambda keyword: True, "mail": False, "soon": [], "boards": 0, **more}
    return welcome.window(**given)


class WelcomeTest(unittest.TestCase):
    def test_every_button_has_a_page_number(self):
        for kids in (False, True):
            sent = [fdo.decode(d)[1][1][2:] for k, d in fdo.decode(shown(kids=kids)) if k == windows.SELECT_ACTION]
            self.assertEqual(len(sent), 4)
            for number in sent:
                self.assertIn(int.from_bytes(number, "big"), [windows.number(k) for k in [*pages.targets(), *welcome.keywords()]])

    def test_every_picture_can_be_sent(self):
        windows_of = lambda: [shown(), shown(mail=True), shown(kids=True), *(windows.page(key, "x", "x") for key in windows.PICTURES), *(made(b"", services.About(canada=canada)) for made in services.WINDOWS.values() for canada in (False, True)),
                 *(chat.list_window([], kind=kind) for kind in (chat.SERVERS, chat.MEMBERS)), chat.room_window("x", 1, True)]
        asked = set()
        for speaks in (language.ENGLISH, language.GERMAN):
            with language.speaking(speaks):
                asked |= {data for window in windows_of() for kind, data in fdo.decode(window) if kind == art.ART}
        asked -= {bytes.fromhex(picture) for _, picture, _ in chat.FONT_BUTTONS}  # those are in AOL itself
        self.assertEqual(asked, {number for number, _ in art.pictures().values()})
        self.assertEqual(len(asked), len(art.pictures()))
        for name, (number, _) in art.pictures().items():
            atoms = art.answer(number)
            data = b"".join(part for atom in atoms for kind, part in fdo.decode(atom) if kind == art.ART_DATA)
            gif = (art.PICTURES / f"{name}.gif").read_bytes()
            self.assertEqual(data[40:], gif)
            self.assertEqual(struct.unpack_from("<I", data, 6)[0], len(data) - 4)
            self.assertEqual(struct.unpack_from("<I", data, 22)[0], len(gif))
        self.assertEqual(art.answer(b"\1\0\0\1"), [])
        self.assertEqual(art.answer(art.picture("no such file")), [])

    def test_server_sends_pictures_and_refuses_unknown_ones(self):
        a = fdo.atom
        ask = lambda n, number: a((0, 60), bytes([0, 0, 0, n])) + a((27, 2), number)
        body = a((27, 0)) + ask(1, art.picture("mail")) + ask(2, b"\1\0\0\1") + a((27, 4))
        kinds = {1: [], 2: []}
        for stream in windows.art_answers(fdo.decode(body), art.answer):
            atoms = fdo.decode(stream)
            request = next(data for kind, data in atoms if kind == windows.ART_REQUEST)
            kinds[request[-1]] += [kind for kind, _ in atoms if kind[0] == 27]
        self.assertEqual((kinds[1][0], kinds[1][-1], kinds[2]), (art.ART_SIZE, art.ART_END, [windows.NO_SIZE, windows.NO_ART]))
        self.assertTrue(frames(signed_on().feed(client(17, p3.DATA, b"fh\0\0" + body))))

    def test_everything_leads_somewhere(self):
        found = sites.directory.load()
        links = re.findall(r'aol://1722:([^"]*)"', b"".join(d for k, d in fdo.decode(shown()) if k == windows.APPEND).decode("latin-1"))
        self.assertGreater(len(links), 10)
        for keyword in links + welcome.keywords():
            self.assertTrue(keyword in (*server.OWN_PAGES, *server.OWN_WINDOWS, *pages.keywords(), *pages.ELSEWHERE) or keyword in found.names or keyword in found.sites, keyword)

    def test_what_a_member_sees(self):
        self.assertNotIn(b"aol://1722:quotes", shown(works=lambda keyword: keyword != "quotes"))
        self.assertIn(b"&lt;b&gt;", shown(soon=[("Today", "<b>")]))
        self.assertIn(b"3 messages", shown(boards=3))
        self.assertIn(b"1 message<", shown(boards=1))
        self.assertNotIn(art.picture("chat"), shown(kids=True))


if __name__ == "__main__":
    unittest.main()
