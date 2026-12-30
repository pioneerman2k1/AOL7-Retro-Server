import datetime
import unittest
from unittest import mock

import mail
import myaol
import oscar
import web
from test_web import get
from test_server import signed_on

BIRTHDAY = ["1984-02-29", "Birthday <b>", True]


class Today(datetime.date):
    @classmethod
    def today(cls):
        return cls(2001, 12, 24)


class PageTests(unittest.TestCase):
    def setUp(self):
        self.favorites, self.post = myaol.Favorites(), mail.Mail()
        self.me = myaol.Me("Ann", False, self.post, oscar.Hub(), self.favorites)
        patch = mock.patch("myaol.datetime.date", Today)
        patch.start()
        self.addCleanup(patch.stop)

    def open(self, page, own=True):
        request = get(web.START + page)
        if own:
            request = request.replace(b"\r\n", b"\r\nReferer: " + web.START.encode() + b"calendar\r\n", 1)
        return web.Web().answer(request, self.me).decode("latin-1")

    def test_the_calendar_on_disk_leads_here(self):
        ask = b"POST http://aolsvc.aolcalendar.aol.com/_cqr/Synchronize HTTP/1.0\r\nContent-Length: 1\r\n\r\nx"
        got = web.Web().answer(ask, self.me)
        self.assertIn(b"x-iamaze-pipe-status: ok\r\n", got)
        self.assertIn(b'location.href="http://start.test/calendar"', got)
        got = web.Web().answer(get("http://content.aolsvc.aolcalendar.aol.com/content/aol/pub/ideaList.adp"), self.me)
        self.assertTrue(got.startswith(b"HTTP/1.0 200"))

    def test_adding_and_removing_a_date(self):
        got = self.open("calendar?date=12%2F25%2F2001&text=Christmas+%26+cake&yearly=1&do=Add")
        self.assertIn("Added on December 25, 2001.", got)
        self.assertIn("Tomorrow: Christmas &amp; cake", got)
        self.assertEqual(self.favorites.dates("Ann"), [["2001-12-25", "Christmas & cake", True]])
        self.assertIn("Tomorrow: Christmas", self.open("myaol"))
        self.assertIn("Christmas", self.open("calendar?month=2005-12"))
        self.assertNotIn("Christmas &amp; cake</font></font></td>", self.open("calendar?month=2005-11"))
        link = got.split('href="calendar?do=remove')[1].split('"')[0].replace("&amp;", "&")
        self.assertIn("Christmas", self.open("calendar?do=remove" + link, own=False))  # another site cannot do this
        self.assertNotIn("Christmas", self.open("calendar?do=remove" + link))

    def test_what_is_typed_wrong(self):
        for query, why in (("date=soon&text=x", "Type a date"), ("date=02/30/2001&text=x", "Type a date"), ("date=01/01/9999&text=x", "Type a date"),
                           ("date=12/25/2001&text=+", "Type what")):
            self.assertIn(why, self.open(f"calendar?{query}&do=Add"))
        self.open("calendar?date=12/25/2001&text=x&do=Add", own=False)
        self.assertEqual(self.favorites.dates("Ann"), [])
        for month in ("1990-01", "2099-12", "0001-01", "nonsense", "2001-13"):
            self.assertIn("<title>Calendar</title>", self.open("calendar?month=" + month))
        with mock.patch("myaol.MOST_DATES", 1):
            for text in "ab":
                got = self.open(f"calendar?date=12/25/2001&text={text}&do=Add")
        self.assertIn("full", got)

    def test_which_days(self):
        day = datetime.date
        for when, there in ((day(1984, 2, 29), True), (day(1983, 2, 28), False), (day(2001, 2, 28), True), (day(2004, 2, 28), False), (day(2004, 2, 29), True)):
            self.assertEqual(myaol.falls_on(BIRTHDAY, when), there, when)
        self.assertFalse(myaol.falls_on(["2001-12-25", "x", False], day(2002, 12, 25)))
        self.favorites.change_date("Ann", BIRTHDAY, True)
        self.assertIn("Birthday &lt;b&gt;", self.open("calendar?month=2001-02"))

    def test_reminder_at_sign_on(self):
        link = signed_on()
        link.me = self.me
        self.assertEqual(link._reminder(), b"")
        self.favorites.change_date("Ann", ["2001-12-26", "Later", False], True)
        self.assertEqual(link._reminder(), b"")
        self.favorites.change_date("Ann", ["1999-12-24", "Call Bob", True], True)
        self.assertIn(b"Today: Call Bob", link._reminder())

    def test_mail_controls(self):
        self.assertIn("Nobody.", self.open("mailcontrols"))
        for who in ("Bob+Bee", "%40Example.com", "x%40example.org", "%40", "+"):
            got = self.open("mailcontrols?block=" + who)
        self.open("mailcontrols?block=Cat", own=False)
        self.assertEqual(self.post.refused("Ann"), ["@example.com", "bobbee", "x@example.org"])
        for sender, refused in (("BobBee", True), ("Cat", False), ("a@example.com", True), ("X@Example.org", True), ("y@example.org", False), ("example.com", False)):
            self.assertEqual(self.post.refuses("Ann", sender), refused, sender)
        self.assertIn("mailcontrols?allow=bobbee", got)
        self.open("mailcontrols?allow=bobbee")
        self.assertFalse(self.post.refuses("Ann", "Bob Bee"))

    def test_blocked_mail_is_not_sent(self):
        self.post.refuse("Ann", "Bob")
        members, draft = {"ann": "Ann", "bob": "Bob", "cat": "Cat"}, mail.Draft()
        draft.people[mail.TO] = ["Ann", "Cat"]
        with self.assertRaisesRegex(mail.Refused, "Ann does not accept mail from you"):
            self.post.send("Bob", draft, members)
        self.assertEqual(self.post.rows("Cat", "new"), [])
        self.post.send("Cat", draft, members)
        self.assertEqual(len(self.post.rows("Ann", "new")), 1)


if __name__ == "__main__":
    unittest.main()
