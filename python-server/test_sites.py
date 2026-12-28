import tempfile
import unittest
from pathlib import Path

import accounts
import chat
import fdo
import myaol
import oscar
import pages
import mail
import sites
import web
import welcome
import windows
from test_server import frames, signed_on
from test_web import get


def body(answer):
    return answer.partition(b"\r\n\r\n")[2].decode()


class KeywordTests(unittest.TestCase):
    def setUp(self):
        self.found = sites.Directory().load()

    def test_every_line_of_the_list_is_read_and_no_keyword_is_there_twice(self):
        lines = [l for l in sites.FILE.read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]
        entries = [s for c in self.found.channels for s in c.sites]
        self.assertEqual(len(lines), len(entries) + len(self.found.channels))
        words = [sites.key(w) for s in entries for w in s.keywords] + list(self.found.names)
        self.assertEqual(sorted(w for w in words if words.count(w) > 1), [])
        self.assertTrue(all(words))

    def test_ways_to_type_a_keyword(self):
        for typed in ("nick", "Nick", " N I C K ", "AOL Keyword: Nick", "keyword nick"):
            self.assertEqual(self.found.sites[sites.key(typed)].address, "http://www.nick.com", typed)
        self.assertEqual(sites.key("keyword"), "keyword")
        self.assertIn("nickelodeon", self.found.near("nickelodean"))

    def test_changes_are_seen_without_a_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder, "k.txt")
            directory = sites.Directory(file)
            self.assertEqual(directory.load().sites, {})
            file.write_text("[A: a]\nfoo = Foo | foo.example\n")
            self.assertEqual(directory.load().sites["foo"].address, "http://foo.example")
            file.write_text("nonsense\n[A: a]\nbar, baz = Bar | bar.example/x\n")
            self.assertEqual(sorted(directory.load().sites), ["bar", "baz"])

    def test_kids_list(self):
        self.assertTrue(self.found.for_kids("www.nick.com"))
        self.assertTrue(self.found.for_kids("games.nick.com"))
        self.assertFalse(self.found.for_kids("evilnick.com"))
        self.assertFalse(self.found.for_kids("www.ebay.com"))


class PageTests(unittest.TestCase):
    def setUp(self):
        self.post, self.hub = mail.Mail(), oscar.Hub()
        self.favorites = myaol.Favorites()

    def me(self, name="Test <User>", kids=False):
        return myaol.Me(name, kids, self.post, self.hub, self.favorites)

    def test_channels_open_even_with_the_web_off(self):
        for mode in (web.OFF, "2001", web.LIVE):
            page = body(web.Web(mode).answer(get(web.START + "kids"), self.me()))
            self.assertIn("http://www.nick.com", page)
            self.assertIn(web.about(mode).replace("'", "&#x27;"), page)
        self.assertIn("nickelodeon", body(web.Web().answer(get(web.START + "keywords"), self.me())))
        self.assertIn("turned off", body(web.Web().answer(get("http://www.nick.com/"), self.me())))

    def test_quotes_ask_for_a_symbol(self):
        page = web.Web("2001")
        self.assertIn("Get Quote", body(page.answer(get(web.START + "money"), self.me())))
        answer = page.answer(get(web.START + "money?s=ao%0d%0aX:l%3C"), self.me())
        self.assertIn(b"location: " + web.QUOTES.encode() + b"AOXL\r\n", answer)

    def test_kids_limit(self):
        saved, asked = web.Web("2001"), []
        saved._fetch = lambda method, url, headers, data: asked.append(url) or web.reply(200, "OK", {}, b"fine")
        for url, more, allowed in (("http://www.nick.com/", [], True), ("http://www.ebay.com/", [], False),
                                   ("http://pics.example/a.gif", ["Referer: http://www.nick.com/"], True),
                                   ("http://pics.example/a.html", ["Referer: http://www.nick.com/"], False),
                                   ("http://pics.example/a.gif", ["Referer: http://www.ebay.com/"], False)):
            answer = body(saved.answer(get(url, *more), self.me(kids=True)))
            self.assertEqual(answer == "fine", allowed, url)
        self.assertEqual(body(saved.answer(get("http://www.ebay.com/"), self.me())), "fine")
        self.assertIn("not on the list", body(web.Web(web.LIVE).answer(get("http://www.nick.com/"), self.me(kids=True))))

    def test_my_aol(self):
        page, me = web.Web("2001"), self.me()
        ask = lambda query, *more: body(page.answer(get(web.START + "myaol" + query, *more), me))
        self.assertIn("Test &lt;User&gt;", ask(""))
        self.assertIn("No new mail", ask(""))
        ask("?add=Nick", "Referer: http://bad.example/")
        self.assertEqual(self.favorites.get(me.name), [])
        self.assertIn("http://www.nick.com", ask("?add=Nick", "Referer: " + web.START + "myaol"))
        ask("?add=%3Cscript%3E", "Referer: " + web.START + "myaol")
        self.assertEqual(self.favorites.get(me.name), ["nick"])
        ask("?remove=nick", "Referer: " + web.START + "myaol")
        self.assertEqual(self.favorites.get(me.name), [])

    def test_profile(self):
        page, me = web.Web(web.OFF), self.me()
        ask = lambda query, *more: body(page.answer(get(web.START + "profile" + query, *more), me))
        ask("?text=bad", "Referer: http://bad.example/")
        self.assertEqual(self.hub.written(me.name), "")
        shown = ask("?text=I+like%0D%0A%3Cb%3E+caf%E9%00", "Referer: " + web.START + "profile")
        self.assertIn("I like\n&lt;b&gt; caf&#233;</textarea>", shown)
        self.assertEqual(self.hub.profile(me.name, "Bob"), "I like\n<b> caf\xe9")
        self.hub.items("Bob")[(0, 1)] = [me.name, oscar.DENY, b""]
        self.assertEqual(self.hub.profile(me.name, "Bob"), "")
        ask("?text=" + "x" * 900, "Referer: " + web.START + "profile")
        self.assertEqual(len(self.hub.written(me.name)), oscar.MOST_WRITTEN)
        ask("?text=", "Referer: " + web.START + "profile")
        self.assertEqual(self.hub.written(me.name), "")
        with tempfile.TemporaryDirectory() as folder:
            oscar.Hub(Path(folder, "b")).write("Test User", "hi")
            self.assertEqual(oscar.Hub(Path(folder, "b")).profile("testuser", "Bob"), "hi")

    def test_favorites_are_kept(self):
        with tempfile.TemporaryDirectory() as folder:
            myaol.Favorites(Path(folder, "f.json")).change("Test User", "mtv", True)
            self.assertEqual(myaol.Favorites(Path(folder, "f.json")).get("testuser"), ["mtv"])


class OpenTests(unittest.TestCase):
    def open(self, keyword, mode="2001", kids=False):
        link = signed_on()
        link.web, link.me.kids = web.Web(mode), kids
        return b"".join(f.payload for f in frames(link._open(keyword)))

    def test_what_a_keyword_opens(self):
        self.assertIn(web.open_browser("http://www.nick.com"), self.open("Nick"))
        self.assertIn(b"turned off", self.open("nick", web.OFF))
        self.assertIn(web.open_browser(web.START + "radio"), self.open("music", web.OFF))
        self.assertIn(b"Did you mean: nick", self.open("nickk"))
        self.assertIn(b"Chat rooms are turned off", self.open("chat", kids=True))
        self.assertIn(b"Lobby (0 people)", self.open("People Connection"))
        self.assertIn(windows.text_bytes("Lobby"), self.open("chat now"))
        self.assertIn(fdo.atom((17, 29), b"\x1d"), self.open("AOL Keyword: Mail"))
        self.assertIn(fdo.atom(fdo.BUDDY_ACTION, b"\7"), self.open("buddy list"))
        self.assertIn(web.open_browser(web.START + "profile"), self.open("profile", web.OFF))
        self.assertIn(b"signed on as Tester", self.open("screen names"))
        self.assertIn(web.open_browser("http://www.dictionary.com"), self.open("dictionaries"))
        for word in ("LOL", "lol online"):
            self.assertIn(b"away from the keyboard", self.open(word))
        self.assertIn(b"//roll-dice3-sides20", self.open("dice"))
        slingo = self.open("slingo")
        self.assertIn(fdo.atom(chat.USE_WINDOW), slingo)
        self.assertIn(b"slot machine", slingo)
        self.assertNotIn(fdo.atom(chat.USE_WINDOW), self.open("slingo", kids=True))
        self.assertIn(b"has no limits", self.open("Parental Controls"))
        self.assertIn(b"set to Kids", self.open("Parental Controls", kids=True))


    def test_button_for_a_site(self):
        link = signed_on()
        link.web = web.Web("2001")
        page = pages.open_page("slingo", "Test User")[1]
        self.assertIn(b"Slingo.com", page)
        pressed = fdo.stream(fdo.atom(fdo.DE_DATA, windows.number("slingocom").to_bytes(2, "big")))
        self.assertIn(web.open_browser("http://www.slingo.com"), link._button(pressed))



def shown(streams) -> str:
    """The words of a window: AOL gets them in pieces."""
    return b"".join(d for stream in streams for k, d in fdo.decode(stream) if k == windows.APPEND).decode("latin-1")


class ContentTests(unittest.TestCase):
    def test_links_in_pages(self):
        made = pages.as_html("[Cats & dogs|kids] [CNN|http://www.cnn.com/] *bold* *NSYNC\n  x")
        self.assertIn('<A HREF="aol://1722:kids">Cats &amp; dogs</A> <A HREF="http://www.cnn.com/">CNN</A> <B>bold</B> *NSYNC<BR>&nbsp;&nbsp;x', made)
        made = pages.as_html("One. [CNN|http://www.cnn.com/]\n\n*Chat*\n[Rooms|chat]\n\n*Sites*\n  \u2022 [CNN|http://www.cnn.com/]", lambda target: False)
        self.assertIn(">One.<BR><BR><B>Chat</B><BR>Rooms&nbsp;<", made)
        self.assertIn("<B>Oct. 22</B><BR><BR>Text&nbsp;<", pages.as_html("*Oct. 22*\n\nText\n\n[Read it|http://www.cnn.com/]", lambda target: False))

    def test_kids_are_offered_only_what_they_can_open(self):
        link = signed_on()
        link.web, link.me.kids = web.Web("2001"), True
        for target, works in (("kids", True), ("learning", True), ("news", True), ("calendar", True), ("nick", True), ("http://www.nick.com/", True), ("chat", False),
                              ("boards", False), ("quotes", False), ("ebay", False), ("internet", False), ("http://www.cnn.com/", False)):
            self.assertEqual(link._works(target), works, target)
        welcome_window = shown([welcome.window("Ann", link._works, False, [], 3, True)])
        self.assertNotIn("  chat", pages.load("help", "Ann", link._works)[2])
        for word, there in (("1722:chat", False), ("New on the boards", False), ("1722:quotes", False), ("1722:learning", True)):
            self.assertEqual(word in welcome_window, there, word)
        link.web = web.Web(web.LIVE)
        self.assertFalse(link._works("kids"))
        self.assertTrue(link._works("news"))
        link.me.kids = False
        for target in ("chat", "boards", "quotes", "http://www.cnn.com/"):
            self.assertTrue(link._works(target), target)
        link.web = web.Web(web.OFF)
        self.assertFalse(link._works("quotes"))
        for name in pages.keywords():
            for target in pages.re.findall(r"\[[^\]|\n]+\|([^\]\n]+)\]", pages.load(name, "Ann")[2]):
                self.assertTrue(target.startswith("http://") or signed_on()._known(target), f"{name}: {target}")

    def test_buttons_lead_to_pages(self):
        for name in pages.keywords():
            _, title, text = pages.load(name, "Test User")
            self.assertTrue(title and text, name)
            for button in pages.re.findall(r"\{buttons:([^}]*)\}", text):
                for k in map(sites.key, button.split(",")):
                    self.assertIn(k, [*pages.keywords(), *pages.ELSEWHERE, *sites.directory.load().sites], name)

    def test_news_has_buttons_with_titles_and_headlines_are_shown(self):
        for title in map(pages.title_of, pages.stories()):
            self.assertIn(title, shown(pages.open_page("news", "Test User")))
            self.assertIn(title, shown(pages.open_page("welcome", "Test User")))
        self.assertNotIn(b"{", b"".join(b"".join(pages.open_page(k, "Test User")) for k in pages.keywords()))

    def test_limit_of_an_account(self):
        with tempfile.TemporaryDirectory() as folder:
            members = accounts.Accounts(Path(folder, "a.json"))
            members.set("Small One", "secret1", new=True)
            members.limit("smallone", "kids")
            members.set("Small One", "secret2", new=False)  # a new password keeps it
            self.assertEqual(members.load()["smallone"]["limit"], "kids")
            members.limit("Small One", "")
            self.assertNotIn("limit", members.load()["smallone"])
            self.assertRaises(ValueError, members.limit, "Nobody", "kids")


if __name__ == "__main__":
    unittest.main()
