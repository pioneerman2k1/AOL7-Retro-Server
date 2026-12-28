import re
import unittest
from urllib.parse import urlsplit

import landing
import pages
import sites
import web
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


if __name__ == "__main__":
    unittest.main()
