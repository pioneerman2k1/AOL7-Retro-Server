"""Mail to and from the internet, through a mailbox that the server's owner has elsewhere. Off unless internet.json exists:

    {
      "address": "someone+NAME@example.com",
      "smtp": "smtp.example.com",
      "imap": "imap.example.com",
      "user": "someone@example.com",
      "password": "an app password, not the real one",
      "members": ["Screen Name", "Another Name"],
      "daily": 20
    }

NAME stands for the screen name, in small letters and without spaces. Most providers deliver someone+anything@ to
someone@; with a domain of your own that collects everything, use NAME@example.com. Only the members listed can send and
receive, each at most "daily" messages to the internet in 24 hours, and never one with the limit "kids". Other mail in
that mailbox is not looked at. This mail is not encrypted: this server, your provider and the other side can read it.
"""
import email
import email.policy
import email.utils
import html
import imaplib
import json
import re
import smtplib
import ssl
import threading
import time
from email.message import EmailMessage
from html.parser import HTMLParser
from pathlib import Path

import files
import mail
from accounts import key

FILE = Path(__file__).with_name("internet.json")
ADDRESS = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+")
WAIT = 120  # seconds between looks at the mailbox
TIMEOUT = 30
MAX_SIZE = 2 * files.MAX_FILE  # of a message from the internet; an attached file takes a third more in there
DAY = 24 * 60 * 60


class Text(HTMLParser):
    """The words of a web page or of AOL's own text."""
    BREAKS = {"br", "p", "div", "tr", "li", "h1", "h2", "h3", "blockquote"}

    def __init__(self, source: str):
        super().__init__()
        self.found, self.hidden = "", 0
        self.feed(source)
        self.close()
        self.found = re.sub(r"\n{3,}", "\n\n", "\n".join(" ".join(line.split()) for line in self.found.split("\n"))).strip()

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "title"):
            self.hidden += 1
        elif tag in self.BREAKS:
            self.found += "\n"

    def handle_endtag(self, tag):
        if tag in ("script", "style", "title") and self.hidden:
            self.hidden -= 1

    def handle_data(self, data):
        if not self.hidden:
            self.found += data.replace("\n", " ")


class Internet:
    def __init__(self, post: "mail.Mail", accounts, path: Path = FILE):
        """Raises ValueError if the settings are not complete."""
        settings = json.loads(path.read_text(encoding="utf-8"))
        missing = [k for k in ("address", "smtp", "imap", "user", "password", "members") if not settings.get(k)]
        if missing:
            raise ValueError(f"{path.name}: missing {', '.join(missing)}")
        if settings["address"].count("NAME") != 1 or not ADDRESS.fullmatch(settings["address"]):
            raise ValueError(f"{path.name}: \"address\" must look like someone+NAME@example.com")
        self.address, self.smtp, self.imap = settings["address"], settings["smtp"], settings["imap"]
        self.user, self.password = settings["user"], settings["password"]
        self.members = {key(name) for name in settings["members"]}
        self.daily = int(settings.get("daily", 20))
        self.post, self.accounts = post, accounts
        self.lock = threading.Lock()
        self.used = {}  # key -> when each message of the last day was sent
        self.skipped = set()  # numbers of messages that turned out not to be for members
        self.stopped = threading.Event()

    def address_of(self, name: str) -> str:
        return self.address.replace("NAME", key(name))

    def allowed(self, name: str) -> bool:
        account = self.accounts.load().get(key(name))
        return bool(account) and key(name) in self.members and account.get("limit") != "kids"

    # to the internet

    def check(self, sender: str, addresses: list):
        """Raises mail.Refused if this member cannot send to these."""
        if not self.allowed(sender):
            raise mail.Refused("Not sent. You cannot send mail to the internet from here.")
        for address in addresses:
            if not ADDRESS.fullmatch(address):
                raise mail.Refused(f"Not sent. {address[:100]} is not a complete address.")
        with self.lock:
            if len(self._recent(sender)) + len(addresses) > self.daily:
                raise mail.Refused(f"Not sent. You can send mail to {self.daily} internet addresses a day.")

    def _recent(self, sender: str) -> list:
        self.used[key(sender)] = [t for t in self.used.get(key(sender), []) if t > time.time() - DAY]
        return self.used[key(sender)]

    def send(self, sender: str, addresses: list, draft: "mail.Draft", file: "mail.File" = None):
        """Returns at once. If it fails, the member gets a mail that says so."""
        self.check(sender, addresses)
        with self.lock:
            self._recent(sender).extend([time.time()] * len(addresses))
        message = self.compose(sender, draft, file)
        threading.Thread(target=self._send, args=(sender, addresses, message, draft.subject), daemon=True).start()

    def compose(self, sender: str, draft: "mail.Draft", file: "mail.File" = None) -> EmailMessage:
        message = EmailMessage()
        message["From"] = email.utils.formataddr((sender, self.address_of(sender)))
        for field, kind in (("To", mail.TO), ("Cc", mail.CC)):  # hidden copies stay hidden
            if found := [name for name in draft.people[kind] if "@" in name and ADDRESS.fullmatch(name)]:
                message[field] = ", ".join(found)
        message["Subject"] = draft.subject or "(No Subject)"
        message["Date"] = email.utils.localtime()
        message["Message-ID"] = email.utils.make_msgid(domain=self.address.split("@")[1])
        body = draft.body.decode("cp1252", "replace").replace("\0", "")
        message.set_content(Text(body).found + "\n")
        message.add_alternative(f"<html><body>{body}</body></html>", subtype="html")
        if file:
            message.add_attachment(file.data, maintype="application", subtype="octet-stream", filename=file.name.decode("latin-1"))
        return message

    def _send(self, sender: str, addresses: list, message: EmailMessage, subject: str):
        try:
            with self._smtp() as server:
                refused = server.send_message(message, self.address_of(sender), addresses)
        except smtplib.SMTPRecipientsRefused as error:
            refused = error.recipients
        except (OSError, smtplib.SMTPException) as error:
            print(f"mail to the internet: {type(error).__name__}", flush=True)
            refused = addresses
        if refused:
            text = f"Your mail &quot;{html.escape(subject)}&quot; could not be delivered to {html.escape(', '.join(refused))}."
            self.post.deliver(sender, mail.ROBOT, "Mail not delivered", text.encode("latin-1", "xmlcharrefreplace"))

    def _smtp(self):
        server = smtplib.SMTP_SSL(self.smtp, 465, timeout=TIMEOUT, context=ssl.create_default_context())
        try:
            server.login(self.user, self.password)
        except BaseException:
            server.close()
            raise
        return server

    # from the internet

    def start(self):
        threading.Thread(target=self._watch, daemon=True).start()

    def _watch(self):
        problem = None
        while not self.stopped.is_set():
            try:
                self.fetch()
                problem = None
            except (OSError, imaplib.IMAP4.error) as error:
                if problem != type(error).__name__:
                    problem = type(error).__name__
                    print(f"mail from the internet: {problem}", flush=True)  # not the details: they can name people
            self.stopped.wait(WAIT)

    def _imap(self):
        server = imaplib.IMAP4_SSL(self.imap, timeout=TIMEOUT, ssl_context=ssl.create_default_context())
        try:
            server.login(self.user, self.password)
        except BaseException:
            server.shutdown()
            raise
        return server

    def fetch(self):
        """Deliver what is new for members. The provider searches, so other mail never comes here."""
        accounts = self.accounts.load()
        server = self._imap()
        try:
            server.select("INBOX")
            for k in sorted(self.members):
                if k not in accounts or not self.allowed(k):
                    continue
                address = self.address_of(k)
                _, found = server.uid("SEARCH", None, "UNSEEN", "OR", "OR", "TO", f'"{address}"', "CC", f'"{address}"',
                                      "HEADER", "Delivered-To", f'"{address}"')
                for number in (found[0] or b"").split():
                    if not self.post.has_room(k):
                        break  # it waits at the provider
                    if number not in self.skipped:
                        self._take(server, number, accounts[k]["name"], address)
        finally:
            try:
                server.logout()
            except (OSError, imaplib.IMAP4.error):
                pass

    def _take(self, server, number: bytes, name: str, address: str):
        _, size = server.uid("FETCH", number, "(RFC822.SIZE)")
        size = re.search(rb"RFC822\.SIZE (\d+)", size[0] if isinstance(size[0], bytes) else b"")
        too_large = not size or int(size[1]) > MAX_SIZE
        _, parts = server.uid("FETCH", number, "(BODY.PEEK[HEADER])" if too_large else "(BODY.PEEK[])")
        raw = next((part[1] for part in parts if isinstance(part, tuple)), None)
        if raw is None:
            return
        sender, subject, body, file = read(raw, address)
        if not sender:
            self.skipped.add(number)
            return
        if self.post.refuses(name, email.utils.parseaddr(sender)[1] or sender):
            server.uid("STORE", number, "+FLAGS", "(\\Seen)")
            return
        if too_large:
            body, file = b"This message is too large for AOL. It is still in the mailbox outside.", None
        self.post.deliver(name, sender, subject, body, file)
        server.uid("STORE", number, "+FLAGS", "(\\Seen)")


def read(raw: bytes, address: str) -> tuple:
    """(sender, subject, text for AOL, file or None). The sender is None if it is not addressed to exactly ``address``:
    providers also find longer addresses that contain it."""
    message = email.message_from_bytes(raw, policy=email.policy.default)
    try:
        lines = [str(value) for field in ("To", "Cc", "Delivered-To", "X-Original-To") for value in message.get_all(field, [])]
        if address.lower() not in {found.lower() for _, found in email.utils.getaddresses(lines)}:
            return None, "", b"", None
        sender = email.utils.parseaddr(str(message.get("From", "")))[1]
        subject = _clean(str(message.get("Subject", "")))
    except (ValueError, IndexError, AttributeError, LookupError):  # damaged headers, which spam often has
        return None, "", b"", None
    if not ADDRESS.fullmatch(sender):
        sender = "unknown@invalid"  # must have an @, or it could look like a member
    text, file, more = "", None, []
    try:
        if part := message.get_body(("plain", "html")):
            text = part.get_content()
            if part.get_content_subtype() == "html":
                text = Text(text).found
        for part in message.iter_attachments():
            name, data = part.get_filename() or "file", part.get_payload(decode=True) or b""
            if not file and 0 < len(data) <= files.MAX_FILE:
                file = mail.File(mail.plain_name(name.encode("latin-1", "replace")), data)
            else:
                more.append(name)
    except (ValueError, LookupError, KeyError, AttributeError, TypeError):
        text = text or "(This message could not be read.)"
    if more:
        text += f"\n\n[Not included: {', '.join(more)}. AOL can only take one file with each mail.]"
    text = "".join(c for c in text.replace("\r", "") if c >= " " or c in "\n\t")
    body = html.escape(text).replace("\n", "<BR>").encode("latin-1", "xmlcharrefreplace")
    return sender, subject, body[:mail.MAX_BODY], file


def _clean(line: str) -> str:
    return "".join(c for c in " ".join(line.split()) if c.isprintable())[:200]
