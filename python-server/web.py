"""The web, for a browser from 2001.

AOL shows web pages with the Internet Explorer of the old PC and sends every request to
a proxy named in its own database. At sign-on the server puts itself there, at an address
inside AOL's main connection (see tunnel.py). It fetches pages with today's encryption and
returns them as plain http. Only public addresses can be reached, never the network the
server is in.
"""
import hashlib
import html
import http.client
import ipaddress
import os
import re
import socket
import ssl
import threading
import time
import zlib
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qs, quote, urljoin, urlsplit

import ads
import fdo
import names
import landing
import language
import sites
import tunnel
from language import told, tr

OFF, LIVE = "off", "live"         # or a year: pages as the Internet Archive saved them then
DEFAULT = "2001"                  # when the server is started without --web
ARCHIVE = "web.archive.org"
START = "http://start.test/"      # answered here; .test never exists on the internet
OWN = ("absync.aol.com", "sa.payment.aol.com")  # AOL calls these by itself (address book, payments): never passed on
# The US version has a calendar on disk that only works with AOL's own servers. It runs the answer to its first request as a
# script: this one makes it stop waiting and opens our calendar in the same window.
CALENDAR = ".aolcalendar.aol.com"
TO_CALENDAR = f'(CXPipe.currentQuery=null,window.location.href="{START}calendar",null)'
OPEN = (48, 15)                   # opens AOL's browser at an address
QUOTES = "http://finance.yahoo.com/q?d=t&s="
def quote_form() -> str:
    return f'<form action="money"><b>{tr("Stock symbol:")}</b> <input name="s" size="8"> <input type="submit" value="{tr("Get Quote")}"></form>'
SETTINGS = [bytes.fromhex(n) for n in ("14000080", "14000081", "14000058")]  # AOL's records for the proxy
PORTS = (80, 8080)
CONNECT_WAIT, READ_WAIT, TOTAL_WAIT = 8, 20, 60  # seconds
PLAIN_TIME = 600                  # before https is tried again with a site that did not have it
MAX_REQUEST = 1 << 20
MAX_PAGE = 4 << 20
MAX_REDIRECTS = 6
MAX_KEPT = 64 << 20               # bytes of saved pages kept in memory: the Internet Archive refuses those who ask too often
MAX_ON_DISK = 500 << 20           # bytes of them on disk
FOLDER = Path(__file__).with_name("webpages")
MAX_DATES = 10000
ARCHIVE_LINKS = 4                 # connections to the Internet Archive, kept open: it refuses those who open many
ARCHIVE_WAITS = (0, 2, 5, 10)     # seconds before each try to reach it
WORKERS = 24                      # pages fetched at the same time, for all members together
PASS_ON = ("accept", "accept-language", "authorization", "content-type", "cookie", "if-modified-since", "if-none-match",
           "referer", "user-agent")
PASS_BACK = ("content-type", "content-disposition", "last-modified", "etag", "expires", "cache-control", "pragma",
             "www-authenticate")
TEXT = re.compile(r"text/(html|css|javascript)|application/(x-)?javascript|application/xhtml")
PARTS = re.compile(r"\.(gif|jpe?g|png|css|js|swf|class|ico)$", re.I)  # of a page; pictures often come from another address
BUSY = "The Internet Archive is busy. Wait a few minutes and try again."
SAVED = re.compile(r"https?://web\.archive\.org/web/(\d+)id_/(.+)")

LATE = 3                          # years after the chosen one: such a copy is often made for much newer browsers
FLASH = re.compile(r"flash|plugin", re.I)  # in the words after an address: a page tells itself what the browser has
ERROR_COPY = re.compile(r"(?i)\.(html?|jsp|asp|php|cgi)/$")  # x.jsp/ is not x.jsp: what was saved there is an error page
PAGE = re.compile(rb"(?is)\s*(?:<!--.{0,3000}?-->\s*|<!doctype[^>]{0,300}>\s*)*<(?:html|head|title|meta|base|script|frameset|body|span|div|center|table|font|link|style)\b")
HEAD = re.compile(rb"(?i)<head(?:\s[^>]*)?>")
QUIET = b"<script>window.onerror=function(){return true}</script>"  # as browsers do today: scripts are often missing
NO_SCRIPT = re.compile(rb"\s*(<(?!!--)|#)")  # a web page or a robots.txt
LEAVES = re.compile(rb"(?i)(?<![.\w])location\.href(?=\s*=[^=])")


def mode(text: str) -> str:
    """For the command line: off, live or a year."""
    if text not in (OFF, LIVE) and not re.fullmatch(r"199[6-9]|20\d\d", text):
        raise ValueError(text)
    return text


class Problem(Exception):
    """A page that cannot be shown; the text is for the member."""


def settings() -> bytes:
    """Make this server AOL's proxy. A record is a count, then that many texts."""
    host, port = ".".join(map(str, tunnel.SERVER)), str(tunnel.WEB_PORT)
    words = ["proxHTTP", host, "portHTTP", port, "proxOpt", host, "proxHTTPS", host, "portHTTPS", port,
             "proxIE3HTTPS", host, "portIE3HTTPS", port]
    data = len(words).to_bytes(2, "little") + b"".join(w.encode() + b"\0" for w in words)
    a = fdo.atom
    return fdo.stream(*(atom for record in SETTINGS for atom in
                        (a(names.KIND, b"t"), a(names.START, record), a(names.APPEND, data), a(names.END))))


def address(text: str) -> str:
    """The web address in what somebody typed as a keyword, or ""."""
    text = text.strip(" \0")
    if re.match(r"https?://[^\s]+$", text, re.I):
        return text
    if re.match(r"(www\.[^\s/]+|[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|org|net|edu|gov|info|co\.uk))(/[^\s]*)?$", text, re.I):
        return "http://" + text
    return ""


def open_browser(url: str) -> bytes:
    return fdo.stream(fdo.atom(OPEN, url.encode("latin-1", "replace")), fdo.atom(fdo.WAIT_OFF))


def public(host: str, port: int) -> str:
    """An address of this host that is on the public internet."""
    try:
        found = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise Problem("The Internet Archive cannot be reached." if host == ARCHIVE else
                      f"There is no web site called {host}.") from None
    for *_, (ip, _) in found:
        parsed = ipaddress.ip_address(ip)
        if parsed.is_global and not parsed.is_multicast:
            return ip
    raise Problem("This address is not on the public internet.")


def connect(scheme: str, host: str, port: int, deadline: float) -> http.client.HTTPConnection:
    """Connects to the very address that was checked, so a second lookup cannot lead elsewhere."""
    ip, wait = public(host, port), min(CONNECT_WAIT, max(1, deadline - time.monotonic()))
    link = http.client.HTTPConnection(host, port, timeout=wait)
    link.sock = socket.create_connection((ip, port), wait)
    if scheme == "https":
        try:
            link.sock = ssl.create_default_context().wrap_socket(link.sock, server_hostname=host)
        except OSError:
            link.sock.close()
            raise
    link.sock.settimeout(READ_WAIT)
    return link


def path_of(url: str) -> str:
    parts, usual = urlsplit(url), "/%:@!$&'()*+,;=~-._"
    return quote(parts.path or "/", safe=usual) + ("?" + quote(parts.query, safe=usual + "?[]|") if parts.query else "")


def ask(link, method, path, headers, body, deadline):
    """(status, reason, headers, data) from an open connection."""
    link.request(method, path, body or None, {**headers, "accept-encoding": "identity"})
    answer = link.getresponse()
    got = {}
    for name, value in answer.getheaders():
        got.setdefault(name.lower(), []).append(value)
    cookies = got.pop("set-cookie", [])
    got = {k: v[-1] for k, v in got.items()}
    if cookies:
        got["set-cookie"] = cookies
    data = b""
    while piece := answer.read1(65536):
        data += piece
        if len(data) > MAX_PAGE:
            raise Problem("This is too large for this server.")
        if time.monotonic() > deadline:
            raise Problem("The web site took too long.")
    return answer.status, answer.reason, got, unzip(data, got.get("content-encoding", ""))


class Archive:
    """The Internet Archive, always over https, with a few connections that are used again and again."""

    def __init__(self):
        self.idle, self.free = [], threading.BoundedSemaphore(ARCHIVE_LINKS)

    def load(self, method, url, headers, deadline):
        if not self.free.acquire(timeout=max(0, deadline - time.monotonic())):
            raise Problem(BUSY)
        try:
            for wait in ARCHIVE_WAITS:
                if time.monotonic() + wait > deadline:
                    break
                time.sleep(wait)
                while True:
                    used = link = None
                    try:
                        used = link = self.idle.pop() if self.idle else None
                        link = link or connect("https", ARCHIVE, 443, deadline)
                        found = ask(link, method, path_of(url), headers, b"", deadline)
                        if link.sock:  # closed by http.client when the other side wants that
                            self.idle.append(link)
                        link = None
                        return found
                    except (OSError, http.client.HTTPException):
                        if not used:
                            break  # wait, then try again; an old connection may just have ended
                    finally:
                        if link:
                            link.close()
            raise Problem(BUSY)
        finally:
            self.free.release()


class Shelf:
    """Saved pages on disk, so that they are fetched only once, also after a restart. The files do not tell who opened a
    page, and only the day it was fetched. A page of another year is another file. Without a folder, nothing is saved."""

    def __init__(self, folder: Path = None, most: int = MAX_ON_DISK):
        self.folder, self.most, self.lock, self.size = folder, most, threading.Lock(), 0
        if folder:
            folder.mkdir(parents=True, exist_ok=True)
            for left in folder.glob("*.tmp"):
                left.unlink(missing_ok=True)
            self.size = sum(size for _, size, _ in self._files())

    def _files(self) -> list:
        found = []
        for path in self.folder.glob("*.page"):
            try:
                found.append(((state := path.stat()).st_mtime, state.st_size, path))
            except OSError:
                pass  # just removed
        return found

    def _path(self, mode: str, url: str) -> Path:
        return self.folder / (hashlib.sha256(f"{mode} {url}".encode("utf-8", "replace")).hexdigest()[:40] + ".page")

    def get(self, mode: str, url: str) -> bytes:
        """What was sent for this address, or b""."""
        if not self.folder:
            return b""
        try:
            packed = self._path(mode, url).read_bytes()
            return zlib.decompress(packed)
        except (OSError, zlib.error):
            return b""

    def put(self, mode: str, url: str, answer: bytes):
        if not self.folder:
            return
        path, packed = self._path(mode, url), zlib.compress(answer)
        with self.lock:
            try:
                before = path.stat().st_size if path.exists() else 0
                fresh = path.with_suffix(".tmp")
                fresh.write_bytes(packed)
                day = int(time.time()) // 86400 * 86400
                os.utime(fresh, (day, day))
                os.replace(fresh, path)
                self.size += len(packed) - before
                if self.size > self.most:
                    self._make_room()
            except OSError:
                pass  # a full disk or a file in use: the page is shown all the same

    def _make_room(self):
        """Remove the oldest pages until a tenth is free."""
        files = sorted(self._files(), key=lambda f: f[:2])
        self.size = sum(size for _, size, _ in files)
        for _, size, path in files:
            if self.size <= self.most * 9 // 10:
                break
            path.unlink(missing_ok=True)
            self.size -= size


class Web:
    """Fetches pages. Used by all connections at once."""

    def __init__(self, mode: str = OFF, folder: Path = None):
        self.mode = mode
        self.shelf = Shelf(folder if mode not in (OFF, LIVE) else None)
        self.archive = Archive()
        self.plain = {}  # host without working https -> when to try again
        self.workers = ThreadPoolExecutor(WORKERS, "web")
        self.kept, self.kept_size, self.lock = OrderedDict(), 0, threading.Lock()  # address -> a saved page as it was sent
        self.dates = OrderedDict()  # address -> date of the saved copy that another page forwarded to

    def answer(self, request: bytes, member=None) -> bytes:
        """The whole reply to one request of the browser. ``member`` has ``kids``, and pages of the member's own: see myaol.Me."""
        try:
            method, url, headers, body = parse(request)
            if method == "CONNECT":
                raise Problem("Type the address with http:// instead of https://. The server still uses encryption.")
            host = urlsplit(url).hostname
            if host in OWN:
                return reply(404, "Not Found", {}, b"")
            if host and host.endswith(CALENDAR):
                if method == "POST":
                    return reply(200, "OK", {"content-type": "text/plain", "x-iamaze-pipe-status": "ok"}, TO_CALENDAR.encode())
                return reply(200, "OK", {"content-type": "text/html"}, b"<html></html>")
            if host == urlsplit(START).hostname:
                return self._own(url, headers.get("referer", ""), member, headers.get("content-type", "") if method == "POST" else "", body)
            if self.mode == OFF:
                raise Problem("Web sites are turned off on this server.")
            if member and member.kids and not self._for_kids(url, headers.get("referer", "")):
                if self.mode != LIVE and ads.is_ad(url):
                    return self._instead(url)
                raise Problem("This page is not on the list for kids. Try keyword: kids")
            if method not in ("GET", "HEAD", "POST"):
                raise Problem("The browser asked for something this server does not support.")
            return self._fetch(method, url, headers, body)
        except Problem as problem:
            return error_page(str(problem))
        except (OSError, http.client.HTTPException, ValueError):
            return error_page("The web site did not answer, or not in a way this server understands.")

    def _for_kids(self, url: str, referer: str) -> bool:
        if self.mode == LIVE:  # nobody has checked what is at these addresses today
            return False
        allowed = sites.directory.load().for_kids
        return allowed(urlsplit(url).hostname) or bool(PARTS.search(urlsplit(url).path)) and allowed(urlsplit(referer).hostname or "")

    def _own(self, url: str, referer: str, member, kind: str = "", body: bytes = b"") -> bytes:
        """The pages this server makes itself. ``kind`` and ``body``: of a form with a file."""
        parts, found = urlsplit(url), sites.directory.load()
        name, query = parts.path.strip("/").lower(), parse_qs(parts.query, keep_blank_values=True, encoding="latin-1")
        note = f"<p>{html.escape(about(self.mode))}</p>"
        if name == "myaol" and member:
            page = member.my_aol(query, referer.startswith(START))
        elif name == "profile" and member:
            page = member.profile(query, referer.startswith(START))
        elif name in ("calendar", "mailcontrols") and member:
            page = (member.calendar if name == "calendar" else member.mail_controls)(query, referer.startswith(START))
        elif name in ("boardpicture", "boardimage") and member and member.boards and not member.kids:
            number = query.get("message", [""])[0]
            number = int(number) if re.fullmatch(r"\d{1,9}", number) else 0
            if name == "boardimage":
                if not (found := member.board_image(number)):
                    return reply(404, "Not Found", {}, b"")
                return reply(200, "OK", {"content-type": f"image/{found[0]}", "cache-control": "no-cache"}, found[1])
            page = member.board_picture(number, query, referer.startswith(START), sent_file(kind, body))
        elif name in landing.PAGES:
            page = landing.page(name, START)
        elif name == "money" and (symbol := re.sub(r"[^A-Z0-9.^-]", "", query.get("s", [""])[0].upper())[:10]):
            return reply(302, "Found", {"location": QUOTES + quote(symbol)}, b"")
        elif name in found.names:
            channel, talk = found.names[name], member.boards.all() if member and member.boards and not member.kids else []
            page = sites.channel_page(channel, START, note, sites.board_link(channel, talk) + (quote_form() if name == "money" and self.mode != OFF else ""))
        elif name == "keywords":
            page = sites.keywords_page(START, note)
        else:
            page = start_page(self.mode)
        return reply(200, "OK", {"content-type": "text/html", "cache-control": "no-cache", "expires": "0"}, page)

    def _fetch(self, method, url, headers, body) -> bytes:
        deadline = time.monotonic() + TOTAL_WAIT
        if self.mode != LIVE:
            if method == "POST":
                raise Problem("Forms do not work on saved pages.")
            headers = {k: v for k, v in headers.items() if k in ("accept", "user-agent")}
            url = plain_form(url)
            if method != "GET":
                return self._saved(method, url, headers, deadline)
            with self.lock:
                if url in self.kept:
                    self.kept.move_to_end(url)
                    return self.kept[url]
            if answer := self.shelf.get(self.mode, url):
                self._keep(url, answer)
                return answer
            get = self._ad if ads.is_ad(url) else self._script if urlsplit(url).path.lower().endswith(".js") else self._saved
            answer = get(method, url, headers, deadline)
            if answer.startswith((b"HTTP/1.0 200", b"HTTP/1.0 302")) and b"\r\ncache-control: no-cache" not in answer[:300]:
                self._keep(url, answer)
                if answer.startswith(b"HTTP/1.0 200"):  # where another page forwards to depends on dates that are only in memory
                    self.shelf.put(self.mode, url, answer)
            return answer
        status, reason, got, data = self._load(method, url, headers, body, deadline)
        if where := got.get("location"):
            where = urljoin(url, where)
            if same(where, url) and method != "POST":  # only from http to https or back, which the browser must not see
                host = urlsplit(url).hostname
                if where.startswith("http:"):
                    self._no_https(host)
                    status, reason, got, data = self._load(method, url, headers, body, deadline)
                    where = urljoin(url, got.get("location", ""))
                if got.get("location") and same(where, url) and not got.get("set-cookie"):
                    raise Problem("This web site sends the browser in circles.")
            if got.get("location"):
                got["location"] = plain_url(where)
        return finish(status, reason, got, data)

    def _script(self, method, url, headers, deadline) -> bytes:
        """Of some scripts only an error page was saved: AOL would run that and complain."""
        try:
            answer = self._saved(method, url, headers, deadline)
        except Problem as problem:
            if str(problem) == BUSY:
                raise
            answer = b""
        head, _, body = answer.partition(b"\r\n\r\n")
        if head.startswith(b"HTTP/1.0 302") or head.startswith(b"HTTP/1.0 200") and not NO_SCRIPT.match(body):
            return answer
        return reply(200, "OK", {"content-type": "application/x-javascript"}, b"")

    def _ad(self, method, url, headers, deadline) -> bytes:
        """The ad itself if it was saved in time, else another one of that size, else an empty place."""
        if ads.POPUP.search(url):  # nothing at all is right for a script and for a window
            return reply(200, "OK", {"content-type": "text/html"}, b"")
        try:
            answer = self._saved(method, url, headers, deadline, late=False)
            if answer.startswith(b"HTTP/1.0 200"):
                if ads.PROGRAM.search(url) and NO_SCRIPT.match(answer.partition(b"\r\n\r\n")[2]):
                    return self._instead(url, picture=ads.choose(url))
                return answer
            if where := re.match(rb"HTTP/1\.0 302 .*\r\nlocation: (.*)\r\n", answer):  # often to a picture that was not saved
                target = plain_form(where[1].decode("latin-1"))
                picture = self._saved(method, target, headers, deadline, late=False)
                if ads.PROGRAM.search(url) and b"\r\ncontent-type: image" in picture.lower():
                    return self._instead(url, picture=ads.choose(url))  # a clear dot, which AOL would run as a script
                if picture.startswith((b"HTTP/1.0 200", b"HTTP/1.0 302")):
                    self._keep(target, picture)
                    return answer
        except Problem as problem:
            if str(problem) == BUSY:
                return self._instead(url, "no-cache")
        except (OSError, http.client.HTTPException):
            return self._instead(url, "no-cache")
        return self._instead(url, picture=ads.choose(url))

    def _instead(self, url, cache: str = "", picture: str = "") -> bytes:
        kind, data = ads.stand_in(url, picture)
        if picture and data == ads.BLANK:
            return reply(302, "Found", {"location": picture}, b"")
        return reply(200, "OK", {"content-type": kind, **({"cache-control": cache} if cache else {})}, data)

    def _keep(self, url: str, answer: bytes):
        with self.lock:
            self.kept_size += len(answer) - len(self.kept.pop(url, b""))
            self.kept[url] = answer
            while self.kept_size > MAX_KEPT:
                self.kept_size -= len(self.kept.popitem(last=False)[1])

    def _remember(self, url, date):
        """The browser asks for this next: give it the copy of that date. Another one may forward back, in circles."""
        url = plain_form(url)
        with self.lock:
            self.dates[url] = date
            self.dates.move_to_end(url)
            if len(self.dates) > MAX_DATES:
                self.dates.popitem(last=False)
            if self.kept.get(url, b"").startswith(b"HTTP/1.0 302"):
                self.kept_size -= len(self.kept.pop(url))

    def _no_https(self, host):
        if len(self.plain) > 10000:
            self.plain.clear()
        self.plain[host] = time.monotonic() + PLAIN_TIME

    def _load(self, method, url, headers, body, deadline):
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port or 80
        link = None
        if port == 80 and self.plain.get(host, 0) < time.monotonic():
            try:
                link = connect("https", host, 443, deadline)
            except OSError:
                self._no_https(host)
        link = link or connect("http", host, port, deadline)
        try:
            return ask(link, method, path_of(url), {**headers, "connection": "close"}, body, deadline)
        finally:
            link.close()

    def _saved(self, method, url, headers, deadline, late: bool = True) -> bytes:
        """The page as the Internet Archive has it from around the chosen year. ``late``: a much newer copy will do."""
        with self.lock:
            date = self.dates.get(url, self.mode + "0701")
        where = f"https://{ARCHIVE}/web/{date}id_/{url}"
        telling = bool(FLASH.search(urlsplit(url).query))
        for _ in range(MAX_REDIRECTS):
            if telling and self._late(SAVED.match(where)[1]) and (page := self._staying(url, headers, deadline)):
                return page
            status, reason, got, data = self.archive.load(method, where, headers, deadline)
            if not got.get("location"):
                if status == 404 and telling and (page := self._staying(url, headers, deadline)):
                    return page
                if status == 404:
                    raise Problem(f"The Internet Archive has no copy of this page from around {self.mode}.")
                if status in (429, 503):
                    raise Problem(BUSY)
                if not late and self._late(SAVED.match(where)[1]):
                    break
                got = {k: v for k, v in got.items() if k == "content-type"}
                if status == 200 and got.get("content-type", "").lower().startswith("text/html"):
                    data = quiet(data)
                return finish(status, reason, got, data)
            where = urljoin(where, got["location"])
            if not (found := SAVED.match(where)):
                break
            if ERROR_COPY.search(found[2]) and not url.endswith("/") and date.endswith("0701"):
                date = self.mode + "0901"
                where = f"https://{ARCHIVE}/web/{date}id_/{url}"
                continue
            if not same(no_www(found[2]), no_www(url)):  # some pages reload themselves forever at the shorter name
                if not self._late(found[1]):  # that would lead to a newer and newer web
                    self._remember(found[2], found[1])
                return finish(302, "Found", {"location": plain_url(found[2])}, b"")
        raise Problem("The saved copy of this page cannot be found.")

    def _late(self, date: str) -> bool:
        return int(date[:4]) > int(self.mode) + LATE

    def _staying(self, url, headers, deadline) -> bytes:
        """For a page that opens itself again to tell whether the browser has Flash, when that was not saved:
        the page without those words, kept from doing it once more. Empty if there is none."""
        try:
            page = self._saved("GET", urlsplit(url)._replace(query="").geturl(), headers, deadline)
        except Problem:
            return b""
        return LEAVES.sub(b"var stays_put", page) if page.startswith(b"HTTP/1.0 200") else b""  # as long as before


def quiet(page: bytes) -> bytes:
    """A saved page without the window that Internet Explorer opens for every mistake in a script."""
    if not PAGE.match(page):
        return page
    head = HEAD.search(page, 0, 5000)
    at = head.end() if head else 0
    return page[:at] + QUIET + page[at:]


def parse(request: bytes):
    """(method, url, headers to pass on, body)"""
    head, _, body = request.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    method, url, *_ = lines[0].split(" ") + [""]
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    if method != "CONNECT":
        if url.startswith("/"):
            url = "http://" + headers.get("host", "") + url
        parts = urlsplit(url)
        if parts.scheme != "http" or not parts.hostname:
            raise Problem("This is not a web address.")
        if (parts.port or 80) not in PORTS:
            raise Problem("This server only opens web sites on the usual ports.")
        url = parts._replace(netloc=parts.netloc.rpartition("@")[2], fragment="").geturl()
    return method, url, {k: v for k, v in headers.items() if k in PASS_ON}, body


def sent_file(kind: str, body: bytes):
    """The bytes of the file in a form, or None if no form was sent."""
    mark = re.search(r'(?i)^multipart/form-data;.*boundary="?([^";]{1,200})', kind)
    for part in body.split(b"--" + mark[1].encode("latin-1"))[1:] if mark else ():
        head, _, data = part.partition(b"\r\n\r\n")
        if b"filename=" in head:
            return data[:-2]  # without the end of its last line
    return None


def whole(request: bytes) -> bool:
    """True once all of a request has arrived."""
    head, end, body = request.partition(b"\r\n\r\n")
    if not end:
        return False
    size = re.search(rb"(?im)^content-length:\s*(\d{1,9})\s*$", head)
    return len(body) >= (int(size[1]) if size else 0)


def plain_url(url: str) -> str:
    return re.sub(r"(?i)^https:", "http:", url)


def plain_form(url: str) -> str:
    """As the browser asks for it: http, without the usual port or the place in the page."""
    parts = urlsplit(plain_url(url))
    return parts._replace(netloc=re.sub(r":(80|443)?$", "", parts.netloc), path=parts.path or "/", fragment="").geturl()


def no_www(url: str) -> str:
    return re.sub(r"(?i)^(https?://)www\.", r"\1", url)


def same(one: str, two: str) -> bool:
    """The same page, whether by http or https."""
    def form(url):
        parts = urlsplit(url)
        port = parts.port if parts.port not in (80, 443) else None
        return (parts.hostname or "").lower(), port, parts.path or "/", parts.query
    return form(one) == form(two)


def unzip(data: bytes, encoding: str) -> bytes:
    """Some sites compress even when asked not to."""
    if encoding.lower() not in ("gzip", "x-gzip") or not data:
        return data
    try:
        text = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, MAX_PAGE + 1)
    except zlib.error:
        raise Problem("This page could not be read.") from None
    if len(text) > MAX_PAGE:
        raise Problem("This is too large for this server.")
    return text


def simplify(page: bytes) -> bytes:
    """Take out what a browser from 2001 trips over. Pages written for such browsers stay as they are."""
    if not re.match(rb"(?is)(\xef\xbb\xbf)?\s*(<!--.*?-->\s*)*<!doctype\s+html\s*>", page[:4000]):
        return page
    for tag in (b"script", b"style", b"svg", b"template"):
        page = re.sub(rb"(?is)<" + tag + rb"\b[^>]*>.*?</" + tag + rb"\s*>", b"", page)
    page = re.sub(rb"(?i)</?noscript\b[^>]*>|<(link|source)\b[^>]*>", b"", page)
    return re.sub(rb"""(?i)\s(style|srcset|on[a-z]+)\s*=\s*("[^"]*"|'[^']*')""", b"", page)


def finish(status: int, reason: str, got: dict, data: bytes) -> bytes:
    kind = got.get("content-type", "").lower()
    if TEXT.match(kind):
        data = re.sub(rb"(?i)https:(//|\\/\\/)", rb"http:\1", data)
        if "html" in kind:
            data = simplify(data)
    back = {k: v for k, v in got.items() if k in PASS_BACK or k == "location"}
    back["set-cookie"] = [re.sub(r"(?i);\s*(secure|samesite=\w+|partitioned|priority=\w+)(?=;|$)", "", c)
                          for c in got.get("set-cookie", [])]
    return reply(status, reason, back, data)


def reply(status: int, reason: str, headers: dict, data: bytes) -> bytes:
    lines = [f"HTTP/1.0 {status} {reason}"]
    for name, value in headers.items():
        lines += [f"{name}: {v}" for v in (value if isinstance(value, list) else [value])]
    lines += [f"content-length: {len(data)}", "connection: close", "proxy-connection: close"]
    head = "\r\n".join(re.sub(r"[\r\n]+", " ", line) for line in lines)
    return head.encode("latin-1", "replace") + b"\r\n\r\n" + data


def error_page(text: str) -> bytes:
    # an error status, so a missing script is not run; long, because Internet Explorer hides short error pages
    page = f"<html><head><title>{tr('Page Not Available')}</title></head><body><h2>{tr('Page Not Available')}</h2><p>{html.escape(told(text))}</p></body></html>" + " " * 1024
    return reply(404, "Not Found", {"content-type": "text/html", "cache-control": "no-cache", "expires": "0"},
                 page.encode("ascii", "xmlcharrefreplace"))


def about(mode: str) -> str:
    if mode == OFF:
        return tr("Web sites are turned off on this server, so these links do not open yet.")
    if mode == LIVE:
        return tr("These links open today's web. Some addresses have new owners since 2001, and many pages are too modern for this browser.")
    return tr("These sites open as the Internet Archive saved them around {year}. Some pages and pictures are missing.", year=mode)


PRIVACY = "Whoever runs this server can see which pages you open."


def start_page(mode: str) -> bytes:
    links = (("frogfind.com", "search, made for old browsers"), ("68k.news", "news, made for old browsers")) if mode == LIVE else (
        ("www.aol.com", ""), ("www.yahoo.com", ""), ("www.google.com", ""))
    told = about(mode) if mode == OFF else f"{about(mode)} {tr(PRIVACY)}"
    items = "" if mode == OFF else "<ul>" + "".join(f"<li>{sites.link(f'http://{site}/', site)} {tr(what)}</li>" for site, what in links) + "</ul>"
    channels = " | ".join(sites.link(START + c.key, tr(c.title)) for c in sites.directory.load().channels)
    return sites.page(tr("The Web"), f"<p>{tr('Type an address at the top of the AOL window, or choose a channel.')}</p><p>{channels}</p>"
                                 f"<p>{html.escape(told)}</p>{items}")


class Visit:
    """One connection of the browser: a request and its reply. ``send`` may be called from any thread
    and gets the reply, then None."""

    def __init__(self, web: Web, send, member=None):
        self.web, self.send, self.member, self.request, self.asked = web, send, member, b"", False

    def feed(self, data: bytes):
        if self.asked:
            return
        self.request += data
        if len(self.request) > MAX_REQUEST:
            self.asked = True
            self.send(error_page("This is too large to send."))
            self.send(None)
        elif whole(self.request):
            self.asked = True
            self.web.workers.submit(self._work)

    def _work(self):
        if self.send:
            with language.speaking(getattr(self.member, "language", language.ENGLISH)):
                try:
                    answer = self.web.answer(self.request, self.member)
                except Exception:  # whatever a web site sends, the browser gets an answer
                    answer = error_page("This page could not be read.")
            if send := self.send:
                send(answer)
                send(None)

    def leave(self):
        self.send = None
