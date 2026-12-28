"""Mail to and from the internet, against small stand-ins for a provider's servers on this PC."""
import email
import email.policy
import imaplib
import json
import re
import smtplib
import socketserver
import tempfile
import threading
import time
import unittest
from pathlib import Path

import fdo
import internet
import mail
import test_mail

MIXED = (b"From: =?utf-8?q?Ren=C3=A9?= <rene@example.org>\r\nTo: me+ann@example.com\r\nSubject: =?utf-8?q?Caf=C3=A9?=\r\n"
         b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=X\r\n\r\n--X\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
         b"Hello <Ann> \xe2\x82\xac5\r\nBye\r\n--X\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; "
         b"filename=\"..\\\\a.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nZmlsZQ==\r\n--X\r\nContent-Type: text/csv\r\n"
         b"Content-Disposition: attachment; filename=b.csv\r\n\r\n1,2\r\n--X--\r\n")


def plain(to: str, sender: str = "x@example.org", extra: str = "") -> bytes:
    return f"From: {sender}\r\nTo: {to}\r\nSubject: s\r\n{extra}\r\nwords\r\n".encode()


class Smtp(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 hi\r\n")
        to = []
        while line := self.rfile.readline():
            word = line[:4].upper()
            if word == b"RCPT" and b"nobody" in line:
                self.wfile.write(b"550 unknown\r\n")
                continue
            if word == b"RCPT":
                to.append(line.split(b"<")[1].split(b">")[0].decode())
            if word == b"DATA":
                self.wfile.write(b"354 go\r\n")
                data = b""
                while (line := self.rfile.readline()) != b".\r\n":
                    data += line[1:] if line[:1] == b"." else line
                self.server.got.append((to, data))
            self.wfile.write(b"221 bye\r\n" if word == b"QUIT" else b"250 ok\r\n")
            if word == b"QUIT":
                return


class Imap(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"* PREAUTH hi\r\n")
        while line := self.rfile.readline():
            tag, words = line.split(b" ", 1)
            box, answer = self.server.box, b""
            self.server.asked.append(words)
            if words.startswith(b"UID SEARCH UNSEEN OR OR TO"):
                wanted = words.split(b'"')[1].lower()
                hits = [n for n, m in box.items() if n not in self.server.seen and wanted in m.lower()]
                answer = b"* SEARCH " + b" ".join(b"%d" % n for n in hits) + b"\r\n"
            elif words.startswith(b"SELECT"):
                answer = b"* %d EXISTS\r\n" % len(box)
            elif found := re.match(rb"UID FETCH (\d+) \((\S+?)\)\r", words):
                n = int(found[1])
                if found[2] == b"RFC822.SIZE":
                    answer = b"* 1 FETCH (UID %d RFC822.SIZE %d)\r\n" % (n, self.server.sizes.get(n, len(box[n])))
                else:
                    data = box[n].split(b"\r\n\r\n")[0] + b"\r\n\r\n" if b"HEADER" in found[2] else box[n]
                    answer = b"* 1 FETCH (UID %d BODY[] {%d}\r\n%s)\r\n" % (n, len(data), data)
            elif found := re.match(rb"UID STORE (\d+) \+FLAGS \(\\Seen\)", words):
                self.server.seen.add(int(found[1]))
            elif words.startswith(b"LOGOUT"):
                answer = b"* BYE\r\n"
            elif words.startswith(b"CAPABILITY"):
                answer = b"* CAPABILITY IMAP4REV1\r\n"
            self.wfile.write(answer + tag + b" OK done\r\n")


class InternetTests(test_mail.MailTests):
    load_tests = None

    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "internet.json"
        self.settings = {"address": "me+NAME@example.com", "smtp": "-", "imap": "-", "user": "u", "password": "p",
                         "members": ["Ann", "Bob Bee"], "daily": 3}
        self.path.write_text(json.dumps(self.settings))
        self.limits = {}
        members = test_mail.Members()
        members.load = lambda: {k: {**v, **self.limits.get(k, {})} for k, v in test_mail.Members().load().items()}
        self.net = self.post.internet = internet.Internet(self.post, members, self.path)
        self.smtp, self.imap = self.serve(Smtp), self.serve(Imap)
        self.smtp.got = []
        self.imap.box, self.imap.seen, self.imap.sizes, self.imap.asked = {}, set(), {}, []
        self.net._smtp = lambda: smtplib.SMTP("127.0.0.1", self.smtp.server_address[1], timeout=5)
        self.net._imap = lambda: imaplib.IMAP4("127.0.0.1", self.imap.server_address[1], timeout=5)

    def serve(self, handler):
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def wait(self, ready):
        for _ in range(100):
            if ready():
                return
            time.sleep(0.05)
        self.fail("nothing happened")


class Outgoing(InternetTests):
    def test_sent(self):
        ann = self.join("Ann")
        answer = self.send(ann, ["x@example.org", "Bob Bee"], "Hi\r\nBcc: evil@example.org", b"<B>Hello</B> you<BR>Bye", ["y@example.org"], ["z@example.org"])
        self.assertIn((mail.DONE, b""), answer)
        self.wait(lambda: self.smtp.got)
        to, data = self.smtp.got[0]
        message = email.message_from_bytes(data, policy=email.policy.default)
        self.assertEqual(sorted(to), ["x@example.org", "y@example.org", "z@example.org"])
        self.assertEqual((message["From"], message["To"], message["Cc"], message["Bcc"]),
                         ("Ann <me+ann@example.com>", "x@example.org", "y@example.org", None))
        self.assertNotIn(b"z@example.org", data)
        self.assertNotIn(b"Bob", data)
        self.assertEqual(message.get_body(("plain",)).get_content().split(), ["Hello", "you", "Bye"])
        self.assertEqual(len(self.post.rows("Bob Bee", "new")), 1)
        self.assertEqual(self.post.rows("Ann", "sent")[0][2], "x@example.org, Bob Bee")
        self.assertIn("x@example.org: On the internet", self.post.status("Ann", 1, {}))
        self.assertIn("cannot be taken back", self.post.unsend("Ann", 1))
        self.assertEqual(len(self.post.rows("Bob Bee", "new")), 1)

    def test_refused(self):
        ann, cat = self.join("Ann"), self.join("Cat")
        self.refusal(self.send(cat, ["x@example.org"]))  # not listed
        for address in ("x@", "@example.org", "a b@example.org,c@example.org", "x@example.org>", "x@localhost"):
            self.refusal(self.send(ann, [address]))
        self.refusal(self.send(ann, [f"{i}@example.org" for i in range(4)]))  # more than a day's
        self.assertIn((mail.DONE, b""), self.send(ann, ["1@example.org", "2@example.org"]))
        self.refusal(self.send(ann, ["3@example.org", "4@example.org"]))
        self.limits["ann"] = {"limit": "kids"}
        self.refusal(self.send(ann, ["3@example.org"]))
        self.post.internet = None
        self.refusal(self.send(self.join("Bob Bee"), ["3@example.org"]))
        self.wait(lambda: self.smtp.got)
        self.assertEqual(len(self.smtp.got), 1)

    def test_not_delivered(self):
        self.send(self.join("Ann"), ["nobody@example.org"], "<Hi>")
        self.wait(lambda: self.post.rows("Ann", "new"))
        self.assertEqual(self.post.rows("Ann", "new")[0][2:4], ("AOL", "Mail not delivered"))
        self.assertIn(b"&lt;Hi&gt;", self.post.open("Ann", 2)[5])
        self.net._smtp = lambda: (_ for _ in ()).throw(ConnectionRefusedError())
        self.send(self.join("Ann"), ["x@example.org"])
        self.wait(lambda: len(self.post.rows("Ann", "new")) == 2)

    def test_file(self):
        draft = mail.Draft()
        draft.people[mail.TO], draft.subject, draft.body = ["x@example.org"], "s", b"b"
        self.post.send("Ann", draft, test_mail.Members().load(), None, mail.File(b"a.bin", bytes(range(256))))
        self.wait(lambda: self.smtp.got)
        part, = email.message_from_bytes(self.smtp.got[0][1], policy=email.policy.default).iter_attachments()
        self.assertEqual((part.get_filename(), part.get_payload(decode=True)), ("a.bin", bytes(range(256))))


class Incoming(InternetTests):
    def test_received(self):
        self.imap.box = {1: MIXED, 2: plain("me@example.com"), 3: plain("Bob <ME+BobBee@example.com>")}
        self.net.fetch()
        (number, _, sender, subject, _, has_file), = self.post.rows("Ann", "new")
        self.assertEqual((sender, subject, has_file), ("rene@example.org", "Caf\xe9", 1))
        text = self.post.open("Ann", number)[5]
        self.assertTrue(text.startswith(b"Hello &lt;Ann&gt; &#8364;5<BR>Bye"), text)
        self.assertIn(b"Not included: b.csv", text)
        file = self.post.file("Ann", number, whole=True)
        self.assertEqual((file.name, file.data), (b"a.txt", b"file"))
        self.assertEqual(len(self.post.rows("Bob Bee", "new")), 1)
        self.assertEqual(self.imap.seen, {1, 3})  # the owner's own mail stays as it was,
        self.assertFalse(any(b"FETCH 2 " in asked for asked in self.imap.asked))  # and was never asked for
        self.net.fetch()
        self.assertEqual(len(self.post.rows("Ann", "new")), 1)

    def test_not_for_everyone(self):
        self.imap.box = {1: plain("me+cat@example.com"), 2: plain("some+me+ann@example.com"), 3: plain("me+ann@example.com")}
        self.limits["ann"] = {"limit": "kids"}
        self.net.fetch()
        self.assertEqual(self.imap.seen, set())
        self.limits.clear()
        self.net.fetch()
        self.assertEqual([len(self.post.rows(n, "new")) for n in ("Ann", "Cat")], [1, 0])
        self.assertEqual(self.imap.seen, {3})

    def test_senders_cannot_pose_as_members(self):
        for i, sender in enumerate(("AOL", "Bob Bee", "\"Bob Bee\"", "", "a@b", "Bob Bee <Bob Bee>", "\x01AOL7KEY"), 1):
            self.imap.box[i] = plain("me+ann@example.com", sender)
        self.net.fetch()
        rows = self.post.rows("Ann", "new")
        self.assertEqual(len(rows), 7)
        self.assertTrue(all("@" in row[2] for row in rows), rows)

    def test_blocked_senders(self):
        self.imap.box = {1: plain("me+ann@example.com", "Spam <a@spam.example>"), 2: plain("me+ann@example.com", "Rene <r@example.org>")}
        self.post.refuse("Ann", "@spam.example")
        self.net.fetch()
        self.assertEqual([row[2] for row in self.post.rows("Ann", "new")], ["r@example.org"])
        self.assertEqual(self.imap.seen, {1, 2})

    def test_too_large_and_damaged(self):
        self.imap.box = {1: plain("me+ann@example.com"), 2: plain("me+ann@example.com", extra="Content-Type: text/plain; charset=nonsense\r\n"),
                         3: plain("me+ann@example.com", extra="Content-Type: text/html\r\n").replace(b"words", b"<style>x</style><p>a<script>b</script><p>c")}
        self.imap.sizes[1] = internet.MAX_SIZE + 1
        self.net.fetch()
        texts = [self.post.open("Ann", row[0])[5] for row in self.post.rows("Ann", "new")]
        self.assertEqual(len(texts), 3)
        self.assertIn(b"too large", texts[2])
        self.assertEqual(texts[0], b"a<BR>c")

    def test_settings(self):
        for change in ({"password": ""}, {"address": "me@example.com"}, {"address": "NAME"}):
            self.path.write_text(json.dumps({**self.settings, **change}))
            with self.assertRaises(ValueError):
                internet.Internet(self.post, None, self.path)


# only the helpers of MailTests are wanted here, not its tests again
for name in [n for n in dir(test_mail.MailTests) if n.startswith("test_")]:
    if name not in vars(Outgoing) and name not in vars(Incoming):
        setattr(InternetTests, name, None)
del InternetTests.load_tests


if __name__ == "__main__":
    unittest.main()
