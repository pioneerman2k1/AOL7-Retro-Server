import re
import unittest
from urllib.parse import urlsplit

import landing
import fdo
import pages
import services
import sites
import web
import windows
from test_server import signed_on
from test_web import get


class LandingTests(unittest.TestCase):
    def test_pages_and_where_they_lead(self):
        known = {*landing.PAGES, *sites.directory.load().names, "", "myaol", "mailcontrols"}
        for name in landing.PAGES:
            got = web.Web().answer(get(web.START + name), None).decode("latin-1")
            self.assertTrue(got.startswith("HTTP/1.0 200"), name)
            self.assertEqual(got.split("\r\n\r\n", 1)[1].encode(), landing.page(name, web.START))
            for address in re.findall(r'(?:href="|href=\')([^"\']*)', got):
                self.assertTrue(address.startswith(web.START), address)
                self.assertIn(urlsplit(address).path.strip("/"), known, name)

    def test_nothing_is_asked_for(self):
        for name in landing.PAGES:
            page = landing.page(name, web.START).decode()
            self.assertLessEqual(set(re.findall(r'<input type="(\w+)"', page)), {"button"}, name)
            self.assertEqual(len(re.findall("<input ", page)), len(re.findall('<input type="', page)), name)
            self.assertIsNone(re.search(r"<textarea|<(input|select)[^>]* name=", page), name)

    def test_keywords(self):
        self.assertLessEqual(set(landing.KEYWORDS.values()), set(landing.PAGES))
        self.assertFalse(set(landing.KEYWORDS) & {*sites.directory.load().names, *sites.directory.load().sites, *pages.ALIASES, *pages.MISSING})

    def test_windows_of_services(self):
        self.assertEqual({"radio"}, set(services.KEYWORDS) & {*landing.KEYWORDS, *sites.directory.load().names, *sites.directory.load().sites, *pages.ALIASES, *pages.MISSING, *pages.keywords()})
        for keyword, words in (("Newsletter", b"currently no newsletters"), ("send page", b"Clearnet")):
            self.assertIn(words, signed_on()._open(keyword))
        request = next(d for k, d in fdo.decode(services.send_page()) if k == windows.SELECT_ACTION)
        number = fdo.decode(request)[-1][1][2:]
        self.assertIn(b"not available yet", signed_on()._button(fdo.stream(fdo.atom(fdo.DE_DATA, number))))


if __name__ == "__main__":
    unittest.main()
