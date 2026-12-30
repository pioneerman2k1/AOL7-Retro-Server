import contextlib
import http.server
import io
import random
import re
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import fdo
import mail
import p3
import server
import tunnel
import ads
import web
from test_server import client, frames, signed_on
from test_tunnel import Caller
from tunnel import ACK, SYN, Network


def get(url, *more):
    return "\r\n".join([f"GET {url} HTTP/1.0", *more, "", ""]).encode()


class Site(http.server.BaseHTTPRequestHandler):
    """A small web site on this PC."""

    def do_GET(self):
        self.server.seen.append((self.path, dict(self.headers)))
        status, headers, body = self.server.pages.get(self.path, (404, {}, b"nothing"))
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"got " + body)

    def log_message(self, *args):
        pass


class FetchTests(unittest.TestCase):
    def setUp(self):
        self.site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        self.site.seen, self.site.pages = [], {}
        threading.Thread(target=self.site.serve_forever, daemon=True).start()
        self.addCleanup(self.site.server_close)
        self.addCleanup(self.site.shutdown)
        self.web = web.Web(web.LIVE)
        self.addCleanup(lambda: [link.close() for link in self.web.archive.idle])
        self.asked = []

        def connect(scheme, host, port, deadline):
            self.asked.append((scheme, host, port))
            if scheme == "https" and host != web.ARCHIVE:
                raise OSError("no https here")
            link = web.http.client.HTTPConnection(host, port, timeout=5)
            link.sock = web.socket.create_connection(self.site.server_address, 5)
            return link

        patch = mock.patch.object(web, "connect", connect)
        patch.start()
        self.addCleanup(patch.stop)

    def page(self, path, *more):
        head, _, body = self.web.answer(get("http://site.example" + path, *more)).partition(b"\r\n\r\n")
        return head.decode(), body

    def test_page_and_what_is_passed_on(self):
        self.site.pages["/a?b=c"] = 200, {"Content-Type": "text/plain", "X-Other": "1"}, b"hello"
        head, body = self.page("/a?b=c", "Cookie: x=1", "Proxy-Authorization: secret", "User-Agent: old")
        self.assertEqual(body, b"hello")
        self.assertIn("content-length: 5", head)
        self.assertNotIn("X-Other", head)
        sent = {k.lower(): v for k, v in self.site.seen[0][1].items()}
        self.assertEqual((sent["cookie"], sent["user-agent"], sent["host"]), ("x=1", "old", "site.example"))
        self.assertNotIn("proxy-authorization", sent)

    def test_https_is_tried_first_and_not_again_for_a_while(self):
        self.page("/")
        self.page("/")
        self.assertEqual([scheme for scheme, *_ in self.asked], ["https", "http", "http"])

    def test_links_and_cookies_work_without_https(self):
        self.site.pages["/"] = 200, {"Content-Type": "text/html", "Set-Cookie": "a=1; Secure; Path=/; SameSite=None"}, \
            b'<html><a href="https://site.example/x">'
        head, body = self.page("/")
        self.assertIn(b'"http://site.example/x"', body)
        self.assertIn("set-cookie: a=1; Path=/", head)
        self.assertNotIn("Secure", head)

    def test_redirects(self):
        self.site.pages["/old"] = 302, {"Location": "https://site.example/new"}, b""
        self.site.pages["/loop"] = 301, {"Location": "https://site.example/loop"}, b""
        self.assertIn("location: http://site.example/new", self.page("/old")[0])
        self.assertIn(b"in circles", self.page("/loop")[1])

    def test_form(self):
        raw = b"POST http://site.example/f HTTP/1.0\r\nContent-Length: 3\r\n\r\na=b"
        self.assertTrue(self.web.answer(raw).endswith(b"got a=b"))

    def test_too_large(self):
        self.site.pages["/"] = 200, {}, b"x" * 2000
        with mock.patch.object(web, "MAX_PAGE", 1000):
            self.assertIn(b"too large", self.page("/")[1])

    def test_saved_pages(self):
        self.web.mode = "1999"
        saved = "/web/19990701id_/http://site.example/"
        self.site.pages[saved] = 302, {"Location": "http://web.archive.org/web/19990423id_/http://site.example:80/"}, b""
        self.site.pages["/web/19990423id_/http://site.example:80/"] = 200, {"Content-Type": "text/html"}, b"1999!"
        self.assertEqual(self.page("/", "Cookie: private=1")[1], b"1999!")
        self.assertNotIn("private", str(self.site.seen))
        self.assertIn(b"no copy", self.page("/other")[1])

    def test_saved_pages_are_asked_for_once(self):
        self.web.mode = "2001"
        for name in "abc":
            self.site.pages[f"/web/20010701id_/http://site.example/{name}"] = 200, {"Content-Type": "text/html"}, name.encode() * 1000
        with mock.patch.object(web, "MAX_KEPT", 3000):
            for name in "aabcac":
                self.assertTrue(self.web.answer(get(f"http://site.example/{name}")).endswith(name.encode() * 1000))
        self.assertEqual([path[-1] for path, _ in self.site.seen], ["a", "b", "c", "a"])
        self.assertEqual(self.web.kept_size, sum(map(len, self.web.kept.values())))
        self.site.pages["/web/20010701id_/http://site.example/x"] = 429, {}, b"slow down"
        self.assertIn(b"is busy", self.web.answer(get("http://site.example/x")))
        self.assertNotIn("http://site.example/x", self.web.kept)

    def test_ads(self):
        self.web.mode = "2001"
        old = "http://m.doubleclick.net/viewad/1-468x60.gif"
        ad = "http://ad.doubleclick.net/%s/some.site/home;sz=468x60;ord=%s"
        site = "/web/%s0701id_/"
        self.site.pages[site % 2001 + ad % ("ad", 1)] = 200, {"Content-Type": "image/gif"}, b"GIF of the time"
        self.site.pages[site % 2001 + ad % ("ad", 2)] = 302, {"Location": "http://web.archive.org" + site % 2009 + ad % ("ad", 2)}, b""
        self.site.pages[site % 2009 + ad % ("ad", 2)] = 200, {"Content-Type": "image/gif"}, b"GIF much later"
        gone = "http://ad.example.org/lost.gif"
        self.site.pages[site % 2001 + ad % ("ad", 3)] = 302, {"Location": "http://web.archive.org" + site % 2001 + gone}, b""
        self.site.pages[site % 2001 + ad % ("ad", 5)] = 429, {}, b"slow down"

        def ask(url, member=None):
            head, _, body = self.web.answer(get(url), member).partition(b"\r\n\r\n")
            return head.decode(), body

        with mock.patch.object(ads, "originals", lambda: {"468x60": [old]}):
            self.assertEqual(ask(ad % ("ad", 1))[1], b"GIF of the time")
            for number in 2, 3, 4:  # too late, its picture is lost, never saved
                self.assertIn(f"302 Found\r\nlocation: {old}\r\n", ask(ad % ("ad", number))[0])
            self.assertIn(f'<img src="{old}"'.encode(), ask(ad % ("adi", 4))[1])
            self.assertIn(f"document.write('<img src=\"{old}\"".encode(), ask(ad % ("adj", 4))[1])
            for url in (ad % ("ad", 5), old, "http://ads.example.com/image.ng/size=90x20", "http://www.example.com/RealMedia/ads/adstream_nx.cgi/x"):
                self.assertEqual(ask(url)[1], ads.BLANK)
            self.assertIn(old.encode(), ask("http://ads.example.com/html/1/aol?target=_top&height=60&width=468")[1])
            self.assertNotIn(ad % ("ad", 5), self.web.kept)  # asked again later
            self.assertEqual(ask(ad % ("ad", 1), mock.Mock(kids=True))[1], ads.BLANK)
        for host in "ads.example.com", "ngads.example.com", "www.example.com":
            self.assertEqual(ask(f"http://{host}/js.ng/x")[1], b"")
        pop = "http://ads.example.com/html.ng/site=x&pgsec=popunder"
        self.site.pages[site % 2001 + pop] = 200, {"Content-Type": "text/html"}, b"<script>window.open()</script>"
        self.assertNotIn(b"script", ask(pop)[1])
        for url in ("http://ad.doubleclick.net/jump/some.site;ord=1?", "http://www.ad.nl/", "http://ads.com/", "http://adobe.example.com/"):
            self.assertIn(b"Page Not Available", ask(url)[1])

    def test_scripts_that_are_none(self):
        self.web.mode = "2001"
        for name, saved, given in (("a.js", b"var a = 1;", b"var a = 1;"), ("b.js", b"<!-- hide\nvar b;", b"<!-- hide\nvar b;"),
                                   ("c.js", b"\n<!DOCTYPE html><html>Sorry", b""), ("d.JS", b"# robots.txt", b"")):
            self.site.pages["/web/20010701id_/http://site.example/" + name] = 200, {}, saved
            self.assertEqual(self.web.answer(get("http://site.example/" + name)).partition(b"\r\n\r\n")[2], given)
        answer = self.web.answer(get("http://site.example/lost.js"))
        self.assertTrue(answer.startswith(b"HTTP/1.0 200") and answer.endswith(b"\r\n\r\n"), answer)

    def test_ads_that_are_scripts(self):
        self.web.mode = "2001"
        html = "http://ads.example.com/html/1/aol?width=468&height=60&htmlpre=document.write%28&ctype=application/x-javascript"
        for address in html, "http://ads.example.com/file/ads.js":
            for saved in None, b"<html>404 Not Found</html>":
                if saved:
                    self.web.kept.clear()
                    self.site.pages["/web/20010701id_/" + address] = 200, {}, saved
                head, _, body = self.web.answer(get(address)).partition(b"\r\n\r\n")
                self.assertIn(b"content-type: application/x-javascript", head)
                self.assertTrue(body.startswith(b"document.write('<img") if address is html else body == b"", body)

    def test_an_ad_script_that_was_only_a_picture(self):
        self.web.mode = "2001"
        ad, dot = "http://ads.example.com/js.ng/site=x&ad_size=468x60", "http://ads.example.com/dot.gif"
        self.site.pages["/web/20010701id_/" + ad] = 302, {"Location": "http://web.archive.org/web/20010702id_/" + dot}, b""
        for date in "0701", "0702":
            self.site.pages[f"/web/2001{date}id_/{dot}"] = 200, {"Content-Type": "image/gif"}, b"GIF89a"
        answer = self.web.answer(get(ad))
        self.assertTrue(answer.startswith(b"HTTP/1.0 200") and b"\r\n\r\ndocument.write('<img" in answer, answer)

    def test_script_errors_stay_quiet(self):
        q = web.QUIET
        for page, after in ((b"<!DOCTYPE x>\n<html><HEAD lang=en><title>", b"<!DOCTYPE x>\n<html><HEAD lang=en>" + q + b"<title>"),
                            (b"<!-- <head> --><html><body>", b"<!-- <head>" + q + b" --><html><body>"),
                            (b"<html><header>x", q + b"<html><header>x"), (b"<script>f()</script>", q + b"<script>f()</script>"),
                            (b"<SPAN id=x><DIV>\r\n<html>", q + b"<SPAN id=x><DIV>\r\n<html>"),
                            (b"<!-- hide\nvar a = '<head>';\n// -->", None), (b"document.write('<html><head>')", None), (b"", None)):
            self.assertEqual(web.quiet(page), after or page)
        self.web.mode = "2001"
        for kind, given in ("text/html; charset=x", b"<head>" + q), ("text/plain", b"<head>"):
            self.site.pages["/web/20010701id_/http://site.example/" + kind[5]] = 200, {"Content-Type": kind}, b"<head>"
            self.assertEqual(self.page("/" + kind[5])[1], given)

    def test_an_error_page_saved_with_one_more_slash(self):
        self.web.mode = "2001"
        self.site.pages["/web/20010701id_/http://site.example/a.jsp"] = (
            302, {"Location": "http://web.archive.org/web/20010702id_/http://site.example:80/a.jsp/"}, b"")
        self.site.pages["/web/20010901id_/http://site.example/a.jsp"] = 200, {}, b"the page"
        self.assertEqual(self.page("/a.jsp")[1], b"the page")

    def test_the_list_of_ads(self):
        for size, addresses in ads.originals().items():
            self.assertRegex(size, r"^\d+x\d+$")
            for address in addresses:
                self.assertTrue(ads.is_ad(address) and address.startswith("http://") and not re.search(r"['\"<>\\]", address), address)

    def test_the_archive_is_asked_over_few_connections(self):
        self.web.mode = "2001"
        names = [f"p{n}.gif" for n in range(30)]
        for name in names:
            self.site.pages[f"/web/20010701id_/http://site.example/{name}"] = 200, {"Content-Length": "2"}, b"ok"
        with mock.patch.object(Site, "protocol_version", "HTTP/1.1"), ThreadPoolExecutor(10) as many:
            answers = list(many.map(lambda name: self.web.answer(get(f"http://site.example/{name}")), names))
        self.assertTrue(all(a.endswith(b"ok") for a in answers))
        self.assertLessEqual(len(self.asked), web.ARCHIVE_LINKS)
        self.assertEqual({scheme for scheme, *_ in self.asked}, {"https"})

    def test_an_archive_that_refuses_is_asked_again_and_never_without_https(self):
        self.web.mode = "2001"
        self.site.pages["/web/20010701id_/http://site.example/"] = 200, {}, b"at last"
        works, tries = web.connect, []

        def refuse(scheme, host, port, deadline):
            tries.append(scheme)
            if len(tries) < self.enough:
                raise ConnectionResetError
            return works(scheme, host, port, deadline)

        with mock.patch.object(web, "connect", refuse), mock.patch.object(web.time, "sleep") as slept:
            self.enough = 100
            self.assertIn(b"is busy", self.page("/")[1])
            self.assertEqual([c[0][0] for c in slept.call_args_list], list(web.ARCHIVE_WAITS))
            self.enough = len(tries) + 3
            self.assertEqual(self.page("/")[1], b"at last")
        self.assertEqual(set(tries), {"https"})

    def test_archive_connection_that_ended_meanwhile(self):
        self.web.mode = "2001"
        self.site.pages["/web/20010701id_/http://site.example/"] = 200, {}, b"hello"
        old = mock.Mock(**{"request.side_effect": BrokenPipeError})
        self.web.archive.idle.append(old)
        with mock.patch.object(web.time, "sleep") as slept:
            self.assertEqual(self.page("/")[1], b"hello")
        slept.assert_called_once_with(0)
        old.close.assert_called_once()

    def test_saved_page_that_tells_itself_about_flash(self):
        self.web.mode = "2001"
        page = b"<script>if (a.location.href == b) location.href = '/?' + 'hasFlash=true';</script>hello"
        self.site.pages["/web/20010701id_/http://site.example/"] = 200, {"Content-Type": "text/html"}, page
        self.assertEqual(self.page("/")[1], web.QUIET + page)
        later = "/web/20110331id_/http://site.example/?hasFlash=true"
        self.site.pages["/web/20010701id_/http://site.example/?hasFlash=true"] = 302, {"Location": "http://web.archive.org" + later}, b""
        self.site.pages[later] = 200, {"Content-Type": "text/html"}, b"ten years later"
        still = web.QUIET + b"<script>if (a.location.href == b) var stays_put = '/?' + 'hasFlash=true';</script>hello"
        for address in ("/?hasFlash=true", "/?noFlash=1"):  # saved much later; never saved
            head, body = self.page(address)
            self.assertEqual(body, still)
            self.assertIn(f"content-length: {len(still)}", head)
        self.site.pages["/web/20010701id_/http://site.example/x"] = 302, {"Location": "http://web.archive.org" + later[:-13]}, b""
        self.assertIn("302 Found", self.page("/x")[0])  # a forward by a page of 2011 does not make it 2011 for the next one
        self.assertEqual(self.page("/")[1], web.QUIET + page)
        self.assertIn(b"no copy", self.page("/?story=1")[1])
        self.assertIn(b"no copy", self.page("/other?hasFlash=true")[1])

    def test_saved_page_without_www_keeps_its_address(self):
        self.web.mode = "2001"
        self.site.pages["/web/20010701id_/http://www.site.example/"] = \
            302, {"Location": "http://web.archive.org/web/20010702id_/http://site.example/"}, b""
        self.site.pages["/web/20010702id_/http://site.example/"] = 200, {"Content-Type": "text/html"}, b"2001!"
        self.assertTrue(self.web.answer(get("http://www.site.example/")).endswith(b"2001!"))

    def test_saved_pages_that_forward_to_each_other(self):
        """The archive's forward is to a copy of another day; the one of the usual day would lead back."""
        self.web.mode = "2001"
        for name, other, day in (("a", "a/", 5), ("a/", "a", 6)):
            self.site.pages[f"/web/20010701id_/http://site.example/{name}"] = \
                302, {"Location": f"http://web.archive.org/web/2001080{day}id_/http://site.example:80/{other}#top"}, b""
        self.site.pages["/web/20010805id_/http://site.example/a/"] = 200, {"Content-Type": "text/html"}, b"home"
        for start in ("a", "a/", "a"):  # the second time leads back at first
            url = f"http://site.example/{start}"
            for _ in range(4):
                answer = self.web.answer(get(url))
                if not answer.startswith(b"HTTP/1.0 302"):
                    break
                url = re.search(rb"(?i)location: (\S+?)(?:#.*)?\r", answer)[1].decode()
            self.assertTrue(answer.endswith(b"home"), start)


class SafetyTests(unittest.TestCase):
    def test_only_public_addresses(self):
        for ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
                   "192.0.2.1", "224.0.0.1", "255.255.255.255"):
            with self.subTest(ip), mock.patch("socket.create_connection") as connect:
                self.assertIn(b"public internet", web.Web(web.LIVE).answer(get(f"http://{ip}/")))
                connect.assert_not_called()

    def test_name_that_leads_inside(self):
        inside = [(2, 1, 6, "", ("192.168.1.1", 80))]
        with mock.patch("socket.getaddrinfo", return_value=inside), mock.patch("socket.create_connection") as connect:
            self.assertIn(b"public internet", web.Web(web.LIVE).answer(get("http://trick.example/")))
            connect.assert_not_called()

    def test_connects_to_the_address_that_was_checked(self):
        outside = [(2, 1, 6, "", ("8.8.8.8", 80))]
        with mock.patch("socket.getaddrinfo", return_value=outside) as lookup, \
                mock.patch("socket.create_connection") as connect:
            web.connect("http", "site.example", 80, web.time.monotonic() + 9)
        self.assertEqual((lookup.call_count, connect.call_args[0][0]), (1, ("8.8.8.8", 80)))

    def test_refused(self):
        live = web.Web(web.LIVE)
        for request in (get("http://site.example:22/"), get("ftp://site.example/"), get("nonsense"), b"\r\n\r\n",
                        b"CONNECT site.example:443 HTTP/1.0\r\n\r\n", b"PUT http://site.example/ HTTP/1.0\r\n\r\n",
                        get("http://site.example:x/"), get("http://[/")):
            with self.subTest(request), mock.patch("socket.create_connection") as connect:
                self.assertIn(b"Page Not Available", live.answer(request))
                connect.assert_not_called()

    def test_what_aol_sends_by_itself_goes_nowhere(self):
        with mock.patch("socket.getaddrinfo") as lookup:
            answer = web.Web(web.LIVE).answer(b"POST http://absync.aol.com/sync HTTP/1.0\r\nContent-Length: 1\r\n\r\nx")
        self.assertTrue(answer.startswith(b"HTTP/1.0 404"))
        lookup.assert_not_called()

    def test_off_unless_asked_for(self):
        answer = web.Web().answer(get("http://site.example/"))
        self.assertIn(b"turned off", answer)
        self.assertTrue(answer.startswith(b"HTTP/1.0 404"))  # or a missing script would be run as one
        self.assertGreater(len(answer), 1024)


class TextTests(unittest.TestCase):
    def test_modern_pages_are_simplified_and_old_ones_kept(self):
        body = b"<p style='x' onclick=\"y\">Hi</p><script>bad()</script><style>p{}</style><noscript>plain</noscript>"
        self.assertEqual(web.simplify(b"<!DOCTYPE html>" + body), b"<!DOCTYPE html><p>Hi</p>plain")
        self.assertEqual(web.simplify(b"<html>" + body), b"<html>" + body)

    def test_addresses_typed_as_keywords(self):
        for typed, url in (("www.example.org", "http://www.example.org"), ("example.com/a", "http://example.com/a"),
                           ("HTTP://x.example/", "HTTP://x.example/"), ("welcome", ""), ("web help", ""), ("", "")):
            self.assertEqual(web.address(typed), url)

    def test_whole(self):
        self.assertFalse(web.whole(b"GET / HTTP/1.0\r\n"))
        self.assertFalse(web.whole(b"POST / HTTP/1.0\r\nContent-Length: 3\r\n\r\nab"))
        self.assertTrue(web.whole(b"POST / HTTP/1.0\r\nContent-Length: 3\r\n\r\nabc"))

    def test_mode(self):
        self.assertEqual([web.mode(m) for m in ("off", "live", "1999")], ["off", "live", "1999"])
        for wrong in ("on", "1950", "99", ""):
            self.assertRaises(ValueError, web.mode, wrong)


class Line:
    """One caller's share of a network: only the packets for its own port."""

    def __init__(self, net, port):
        self.net, self.port, self.receive = net, port, net.receive

    def take(self):
        packets = self.net.take()
        mine = [p for p in packets if tunnel.read(p)[1][1] == self.port]
        assert len(mine) == len(packets), "somebody else's packets"
        return mine


class InAolTests(unittest.TestCase):
    def test_settings_have_the_shape_of_aols_own_record(self):
        data = dict(fdo.decode(web.settings()))[web.names.APPEND]
        words = data[2:].split(b"\0")
        self.assertEqual((int.from_bytes(data[:2], "little"), len(words)), (14, 15))
        self.assertEqual(words[:4], [b"proxHTTP", b"192.0.2.1", b"portHTTP", b"11523"])

    def test_many_visits_at_once_beside_messaging(self):
        link = signed_on()
        chat = Caller(Line(link.tunnel, 1029), 1029).connect()
        callers = [Caller(Line(link.tunnel, port), port, there=tunnel.WEB_PORT).connect() for port in range(1030, 1036)]
        for caller in callers:
            link.tunnel.receive(tunnel.packet(caller.me, caller.there, caller.seq, caller.expected, ACK, get(web.START)))
            caller.seq += len(get(web.START))
        link.web.workers.shutdown(wait=True)
        packets = [p for f in frames(link.flush()) for _, p in tunnel.fields(f.payload[2:])]
        for caller in callers:
            data = b"".join(tunnel.read(p)[6] for p in packets if tunnel.read(p)[1] == caller.me)
            self.assertIn(b"turned off", data)
        self.assertEqual(link.tunnel.messaging.peer, chat.me)

    def test_limit_on_visits(self):
        net = Network(None, lambda link: None)
        for port in range(2000, 2000 + tunnel.MAX_VISITS + 5):
            net.receive(tunnel.packet((tunnel.AOL, port), (tunnel.SERVER, tunnel.WEB_PORT), 1, 0, SYN))
        self.assertEqual(len(net.visits), tunnel.MAX_VISITS)
        net.drop()
        self.assertEqual(net.visits, {})



class ShelfTest(unittest.TestCase):
    URL, PAGE = "http://site.example/", b"HTTP/1.0 200 OK\r\n\r\n" + b"hello " * 50

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.folder = Path(holder.name, "pages")

    def test_pages_are_fetched_once_even_after_a_restart(self):
        for mode, times in (("2001", 1), ("2001", 0), ("1999", 1)):
            pages = web.Web(mode, self.folder)
            with mock.patch.object(pages, "_saved", return_value=self.PAGE) as fetch:
                self.assertEqual(pages.answer(get(self.URL)), self.PAGE)
            self.assertEqual(fetch.call_count, times, mode)

    def test_only_good_pages_are_saved(self):
        for answer in (b"HTTP/1.0 302 Found\r\nlocation: http://b.example/\r\n\r\n", web.reply(404, "Not Found", {}, b"no"),
                       web.reply(200, "OK", {"cache-control": "no-cache"}, b"for now")):
            pages = web.Web("2001", self.folder)
            with mock.patch.object(pages, "_saved", return_value=answer):
                pages.answer(get(self.URL))
        self.assertEqual(list(self.folder.iterdir()), [])
        web.Web(web.LIVE, self.folder / "live")
        self.assertFalse((self.folder / "live").exists())

    def test_files_say_neither_which_address_nor_when(self):
        web.Shelf(self.folder).put("2001", self.URL, self.PAGE)
        file, = self.folder.iterdir()
        self.assertNotIn("site", file.name)
        self.assertEqual(file.stat().st_mtime % 86400, 0)

    def test_oldest_pages_make_room_and_damage_does_no_harm(self):
        shelf = web.Shelf(self.folder, 3000)
        for i in range(12):
            shelf.put("2001", f"{self.URL}{i}", self.PAGE + random.Random(i).randbytes(400))
        self.assertLessEqual(shelf.size, 3000)
        self.assertEqual(shelf.size, sum(f.stat().st_size for f in self.folder.iterdir()))
        self.assertEqual(web.Shelf(self.folder).size, shelf.size)
        for file in self.folder.iterdir():
            file.write_bytes(b"damaged")
        self.assertEqual({shelf.get("2001", f"{self.URL}{i}") for i in range(12)}, {b""})


class DefaultTest(unittest.TestCase):
    def start(self, *words):
        """What the server says when it is started from the command line, without waiting for members."""
        said = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            files = [w for name in ("accounts", "buddies", "mail", "boards", "internet-mail", "web-pages") for w in (f"--{name}", str(Path(folder, name)))]
            with mock.patch("sys.argv", ["server.py", "--host", "127.0.0.1", "--port", "0", *files, *words]), contextlib.redirect_stdout(said), \
                    mock.patch.object(server.Server, "serve_forever", side_effect=KeyboardInterrupt), mock.patch("signal.signal"), \
                    mock.patch.object(server.web, "Web", side_effect=web.Web) as made, mock.patch.object(server.mail, "Mail", return_value=mail.Mail()):
                server.main()
        return made.call_args[0][0], said.getvalue()

    def test_pages_of_2001_unless_the_owner_chooses(self):
        self.assertEqual(self.start()[0], "2001")
        self.assertIn("from 2001", self.start()[1])
        self.assertEqual(self.start("--web", "off")[0], web.OFF)
        self.assertIn("web pages are off", self.start("--web", "off")[1])

    def test_members_are_told_who_can_see(self):
        self.assertIn(web.PRIVACY.encode(), web.start_page("2001"))
        self.assertNotIn(web.PRIVACY.encode(), web.start_page(web.OFF))


if __name__ == "__main__":
    unittest.main()
