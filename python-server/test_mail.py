import tempfile
import unittest
import unittest.mock
import zlib
from pathlib import Path

import fdo
import files
import mail
import test_files
import windows
from server import Link

NAMES = ("Ann", "Bob Bee", "Cat")


class Members:
    def check(self, name, password):
        return name

    def load(self):
        return {"".join(n.lower().split()): {"name": n} for n in NAMES}


class MailTests(unittest.TestCase):
    def setUp(self):
        self.post = mail.Mail()

    def join(self, name, log=None):
        link = Link(record=log.append if log is not None else lambda entry: None, members=Members(), post=self.post)
        link.flap = True
        fields = [fdo.atom(fdo.DE_DATA, v.encode()) for v in (name, "secret")]
        link._token(b"Dd", fdo.stream(*fields), b"")
        return link

    def ask(self, link, token, *atoms):
        """Send a request; returns [(atom, data), ...] of the answer."""
        body = fdo.stream(*atoms)
        said = token + b"\0\0" + body
        raw, found = link.feed(b"\x2a\2\0\0" + len(said).to_bytes(2, "big") + said), b""
        while raw:
            size = int.from_bytes(raw[4:6], "big")
            piece = raw[6:6 + size]
            found += piece[6:] if piece[:2] == b"at" else piece[2:]
            raw = raw[6 + size:]
        return fdo.decode(found)

    def send(self, link, to=("Ann",), subject="Hi", body=b"text", copies=(), hidden=()):
        a, packed = fdo.atom, zlib.compress(body)
        first = [a(mail.START, b"\0\0\0\1"), a(mail.TYPE, mail.PACKED_TEXT), a(mail.LARGE, bytes(mail.BODY)),
                 a(mail.LARGE_PART, packed[:5])]
        self.assertEqual(self.ask(link, mail.SEND, *first), [])
        self.assertEqual(self.ask(link, mail.SEND, a(mail.LARGE_END, packed[5:])), [])
        last = []
        for kind, names in ((0, to), (1, copies), (2, hidden)):
            last += [a(mail.KIND, bytes([0, kind]))] + [a(mail.ADDRESS, n.encode()) for n in names]
        return self.ask(link, mail.SEND, *last, a(mail.SUBJECT, subject.encode()), a((17, 1)), a(mail.END))

    def refusal(self, answer):
        self.assertIn((mail.FAILED, b""), answer)
        return dict(answer)[mail.PROBLEM].decode("latin-1")

    def open(self, link, number):
        return self.ask(link, mail.OPEN, fdo.atom(mail.WHICH, number.to_bytes(4, "big")))

    def change(self, link, number, what):
        return self.ask(link, mail.CHANGE, fdo.atom(mail.WHICH, number.to_bytes(4, "big")),
                        fdo.atom(mail.WHAT, what.to_bytes(4, "big")))

    def test_as_aol_sent_it(self):
        draft = mail.Draft()
        for request in ("000100110004000000010016024400000402110b00055c7801b3f108f1f5b1b371f3f70b515008f68c72b53552080801330c0d14"
                        "dc1c7d3d7d226d95821dfd82835d833cdd948042ceaeb64a8e459989394a0a3e8e7eeeb64a064a7649f929950a399979a90af979"
                        "a9364e4176bc604e4979be", "00060e8d3ec86c3b1b7db04500a0831f58000200",
                        "0001001113020000110909526574726f2046616e1113020001110a0b7375626a656374206f6e65110100110200000200"):
            self.assertFalse(draft.finished)
            draft.add(bytes.fromhex(request))
        self.assertTrue(draft.finished)
        self.assertEqual((draft.people[0], draft.subject), (["Retro Fan"], "subject one"))
        self.assertIn(b">body line one<BR>\rline two</FONT></HTML>", draft.body)

    def test_send_list_and_open(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        body = b"<b>caf\xe9</b>" * 300
        self.assertIn((mail.DONE, b""), self.send(bob, ["ann", " Cat"], "News", body))
        rows = self.ask(ann, b"m7")
        self.assertEqual([k for k, _ in rows].count(mail.ROW), 1)
        self.assertEqual([d for k, d in rows if k == mail.ROW_TEXT], [b"Bob Bee\0", b"News\0"])
        self.assertEqual(dict(rows)[mail.ROW_FLAGS], b"\0")
        found = self.open(ann, 1)
        self.assertEqual(b"".join(d for k, d in found if k == mail.BODY), body)
        self.assertEqual([d for k, d in found if k == mail.ADDRESS], [b"Ann\0", b"Cat\0"])
        self.assertEqual(dict(found)[mail.SENDER], b"Bob Bee\0")
        self.assertEqual(dict(self.ask(ann, b"m7"))[mail.ROW_FLAGS], b"\0")
        self.assertEqual([d for k, d in self.ask(bob, b"m8") if k == mail.ROW_TEXT], [b"Ann, Cat\0", b"News\0"])

    def test_every_piece_of_text_is_marked_as_text(self):
        self.send(self.join("Bob Bee"), body=b"x" * 1000)
        found = self.open(self.join("Ann"), 1)
        for i, (kind, _) in enumerate(found):
            if kind == mail.BODY:
                self.assertEqual(found[i - 1], (mail.TYPE, mail.TEXT))

    def test_hidden_copies(self):
        self.send(self.join("Bob Bee"), ["Ann"], hidden=["Cat"])
        self.assertEqual(len(self.post.rows("Cat", "new")), 1)
        for reader in ("Ann", "Cat"):
            self.assertNotIn(b"Cat", b"".join(d for _, d in self.open(self.join(reader), 1)))

    def test_only_ones_own_mail(self):
        self.send(self.join("Bob Bee"), ["Ann"])
        cat = self.join("Cat")
        self.assertEqual([k for k, _ in self.open(cat, 1)], [fdo.START, fdo.WAIT_OFF, fdo.END])
        self.change(cat, 1, mail.DELETE)
        self.assertEqual(len(self.post.rows("Ann", "new")), 1)
        stranger = Link(members=Members(), post=self.post)
        stranger.flap = True
        self.assertEqual(self.ask(stranger, b"m7"), [])

    def test_refusals(self):
        bob = self.join("Bob Bee")
        self.assertIn("no member here called Zed", self.refusal(self.send(bob, ["Ann", "Zed"])))
        self.assertIn("Enter the screen name", self.refusal(self.send(bob, [])))
        self.assertIn("at most", self.refusal(self.send(bob, ["Ann"] * 99)))
        self.assertEqual(self.post.rows("Ann", "new"), [])
        self.assertIn((mail.DONE, b""), self.send(bob))  # and it still works afterwards

    def attach(self, link, data, name=b"C:\\My Documents\\a.txt", more=(), size=None):
        """What AOL does to send a file; returns the last answer."""
        a = fdo.atom
        self.assertEqual(self.ask(link, mail.SEND, a(mail.ATTACHED), a(mail.ATTACHED_KIND, mail.A_FILE), a(mail.FILE_NAME, name),
                                  a(mail.FILE_SIZE, len(data).to_bytes(4, "big")), a(mail.ATTACHED_END)), [])
        said = self.raw(link, mail.SEND + b"\0\0" + fdo.stream(a(mail.KIND, b"\0\0"), a(mail.ADDRESS, b"Ann"), a(mail.SUBJECT, b"Hi"),
                                                              *more, a(mail.END)))
        if said != [files.ABOUT + files.INFO]:
            return said
        said = self.raw(link, files.INFO + b"\0" + (len(data) if size is None else size).to_bytes(4, "little") + bytes(22))
        for request in test_files.requests(data) if said[0][:3] == b"tf\xa0" else ():
            said = self.raw(link, files.BLOCKS + request)
        return said

    @staticmethod
    def raw(link, said):
        """The answers to a request, as they are."""
        raw, found = link.feed(b"\x2a\2\0\0" + len(said).to_bytes(2, "big") + said), []
        while raw:
            size = int.from_bytes(raw[4:6], "big")
            found.append(raw[6:6 + size])
            raw = raw[6 + size:]
        return found

    def take(self, link, number):
        """What Download does; returns the start and the file."""
        *_, start = self.raw(link, files.TAKE + b"\0\0" + fdo.stream(fdo.atom(mail.ABOUT, number.to_bytes(4, "big"))))
        blocks = []
        while found := self.raw(link, files.GO + b"\0\0"):
            blocks += found
        return start, test_files.taken(blocks) if blocks else None

    def test_attached_file(self):
        log = []
        ann, bob = self.join("Ann", log), self.join("Bob Bee", log)
        data = b"a secret \x0d[]" * 3000
        said = self.attach(bob, data)
        self.assertEqual(said[0][:2], files.MORE)
        self.assertEqual(said[1], files.over())
        self.assertIn((mail.DONE, b""), fdo.decode(said[2][2:]))
        self.assertEqual(dict(self.ask(ann, b"m7"))[mail.ROW_FLAGS], b"\1")
        found = self.open(ann, 1)
        self.assertEqual((dict(found)[mail.FILE_NAME], dict(found)[mail.FILE_SIZE]), (b"a.txt\0", len(data).to_bytes(4, "big")))
        for who in (ann, bob):
            start, got = self.take(who, 1)
            self.assertIn(b"a.txt", start)
            self.assertEqual(got, data)
        self.assertEqual(self.take(self.join("Cat"), 1)[1], None)
        self.assertNotIn(b"a secret".hex(), str(log))
        self.change(ann, 1, mail.DELETE)
        self.assertEqual(self.post.db.execute("select count(*) from file").fetchone(), (1,))
        self.change(bob, 1, mail.DELETE_SENT)
        self.assertEqual(self.post.db.execute("select count(*) from file").fetchone(), (0,))

    def test_files_that_cannot_be_sent(self):
        bob = self.join("Bob Bee")
        for size, words in ((0, "is empty"), (files.MAX_FILE + 1, "at most 10 MB"), (12, "could not be read")):
            self.assertIn(words, self.refusal(fdo.decode(self.attach(bob, b"ten bytes!", size=size)[-1][2:])))
        with unittest.mock.patch.object(mail, "MAX_FILES", 5):
            self.assertIn("take up", self.refusal(fdo.decode(self.attach(bob, b"ten bytes!")[-1][2:])))
        self.assertIn("no member here", self.refusal(fdo.decode(self.attach(bob, b"x", more=[fdo.atom(mail.ADDRESS, b"Zed")])[-1][2:])))
        for stray in (files.BLOCKS + b"\0\0\0\1\2\3A", files.INFO + bytes(9), files.GO + b"\0\0"):
            self.assertEqual(self.raw(bob, stray), [])
        self.assertIn((mail.DONE, b""), self.send(bob))
        self.assertEqual([row[5] for row in self.post.rows("Ann", "new")], [0])

    def test_canceling(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        data = bytes(range(256)) * 40
        with unittest.mock.patch.object(test_files, "requests", lambda data, whole=test_files.requests: whole(data)[:3]):
            self.assertEqual([said[:2] for said in self.attach(bob, data)], [files.MORE])  # the rest is still to come
        over, *_ = self.raw(bob, files.STOPPED + b"\xfe")
        self.assertEqual(over, files.over("The mail was not sent."))
        self.assertEqual(self.raw(bob, files.BLOCKS + test_files.requests(data)[3]), [])  # was already on its way
        self.assertEqual(self.post.rows("Ann", "new"), [])
        self.attach(bob, data)
        self.assertEqual(self.take(ann, 1)[1], data)

    def test_file_names(self):
        for name, plain in ((b"C:\\dos\\a.txt", b"a.txt"), (b"../../etc/passwd", b"passwd"), (b"a:b?\x01.exe", b"a_b__.exe"), (b"\\", b"file"), (b"", b"file")):
            self.assertEqual(mail.plain_name(name), plain)

    def test_return_receipt(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        a = fdo.atom
        self.ask(bob, mail.SEND, a(mail.RECEIPT, b"\1"), a(mail.KIND, b"\0\0"), *(a(mail.ADDRESS, n) for n in (b"Ann", b"Cat", b"Bob Bee")),
                 a(mail.SUBJECT, b"Hi"), a(mail.END))
        self.assertEqual(len(self.post.rows("Bob Bee", "new")), 1)
        for _ in range(2):  # reading it again says nothing
            self.open(ann, 1)
            self.assertEqual([(r[2], r[3]) for r in self.post.rows("Bob Bee", "new")][0], ("AOL", "Return Receipt"))
            self.assertEqual(len(self.post.rows("Bob Bee", "new")), 2)
        self.assertRegex(b"".join(d for k, d in self.open(bob, 2) if k == mail.BODY), rb"^Ann read the mail that you sent on .*\. It was read on .*\.$")
        self.open(bob, 1)
        self.assertEqual(len(self.post.rows("Bob Bee", "new")), 2)  # not about oneself

    def test_too_long(self):
        a = fdo.atom
        for size in (mail.MAX_BODY + 1, 200_000_000):  # the second one is tiny until unpacked
            draft = mail.Draft()
            packed = zlib.compress(bytes(size))
            with self.assertRaises(mail.Refused):
                for i in range(0, len(packed), 30000):
                    draft.add(fdo.stream(a(mail.TYPE, mail.PACKED_TEXT), a(mail.LARGE, bytes(mail.BODY)), a(mail.LARGE_PART, packed[i:i + 30000]))
                              if not i else fdo.stream(a(mail.LARGE_PART, packed[i:i + 30000])))
                draft.add(fdo.stream(a(mail.LARGE_END)))
        draft = mail.Draft()
        with self.assertRaises(mail.Refused):
            for _ in range(99):
                draft.add(fdo.stream(a((17, 60), bytes(30000))))

    def test_full_mailbox(self):
        self.post.db.executemany("insert into box (owner, message, list) values ('ann', ?, 'old')",
                                 [(-n,) for n in range(1, mail.MAX_BOX + 1)])
        self.assertIn("mailbox of Ann is full", self.refusal(self.send(self.join("Bob Bee"))))
        self.assertEqual(self.post.rows("Bob Bee", "sent"), [])

    def test_deleting(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        self.send(bob)
        self.change(ann, 1, mail.DELETE)
        self.assertEqual((self.post.rows("Ann", "new"), len(self.post.rows("Bob Bee", "sent"))), ([], 1))
        self.change(bob, 1, mail.DELETE_SENT)
        self.assertEqual(self.post.db.execute("select count(*) from message").fetchone(), (0,))

    def test_read_mail_becomes_old_mail(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        self.send(bob, subject="one")
        self.send(bob, subject="two")
        self.open(ann, 1)
        self.assertEqual(len(self.post.rows("Ann", "new")), 2)
        ann.end()
        self.assertEqual([[r[3] for r in self.post.rows("Ann", box)] for box in ("new", "old")], [["two"], ["one"]])

    def test_mail_to_oneself(self):
        ann = self.join("Ann")
        self.send(ann)
        self.assertEqual([len(self.post.rows("Ann", box)) for box in ("new", "sent")], [1, 1])

    def pushed(self, link):
        """What was sent to this member's AOL without being asked for."""
        raw = link.flush()
        return [action for action in (mail.NEW_MAIL, mail.NO_NEW_MAIL) if mail.notice(action == mail.NEW_MAIL) in raw]

    def ask_about(self, link, token, number):
        answer = self.ask(link, token, fdo.atom(mail.ABOUT, number.to_bytes(4, "big")))
        return b"".join(d for k, d in answer if k == windows.APPEND).decode("latin-1").replace("\r", "")

    def raw_open(self, link, number):
        said = mail.OPEN + b"\0\0" + fdo.stream(fdo.atom(mail.WHICH, number.to_bytes(4, "big")))
        return link.feed(b"\x2a\2\0\0" + len(said).to_bytes(2, "big") + said)

    def test_new_mail_notice(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        self.assertEqual(self.pushed(ann), [])
        self.send(bob, ["Ann", "Cat"])
        self.assertEqual((self.pushed(ann), self.pushed(bob)), ([mail.NEW_MAIL], []))
        self.send(bob)
        self.pushed(ann)
        self.assertNotIn(b"You've Got Mail", self.raw_open(ann, 1))  # one is still unread: not announced again
        self.assertIn(mail.notice(False), self.raw_open(ann, 2))
        cat = Link(members=Members(), post=self.post)
        cat.flap = True
        with unittest.mock.patch("server.threading.Timer") as timer:
            cat._token(b"Dd", fdo.stream(*(fdo.atom(fdo.DE_DATA, v) for v in (b"Cat", b"x"))), b"")
        _, call, args = timer.call_args[0]
        self.assertEqual(self.pushed(cat), [])
        call(*args)
        self.assertEqual(self.pushed(cat), [mail.NEW_MAIL])
        cat.end()
        self.assertEqual(set(self.post.online), {"ann", "bobbee"})

    def test_signed_on_twice(self):
        first, second = self.join("Ann"), self.join("Ann")
        first.end()
        self.send(self.join("Bob Bee"))
        self.assertEqual(self.pushed(second), [mail.NEW_MAIL])

    def test_status(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        self.send(bob, ["Ann"], hidden=["Cat"])
        self.assertIn("Ann: Not yet read\nCat: Not yet read", self.ask_about(bob, mail.STATUS, 1))
        self.open(ann, 1)
        self.change(self.join("Cat"), 1, mail.DELETE)
        self.assertIn("Ann: Read on ", self.ask_about(bob, mail.STATUS, 1))
        self.assertNotIn("Cat", self.ask_about(ann, mail.STATUS, 1))
        self.assertIn("no longer there", self.ask_about(self.join("Cat"), mail.STATUS, 1))

    def test_unsend(self):
        ann, bob = self.join("Ann"), self.join("Bob Bee")
        self.send(bob)
        self.assertIn("Only mail that you sent", self.ask_about(ann, mail.UNSEND, 1))
        self.assertIn("taken back", self.ask_about(bob, mail.UNSEND, 1))
        self.assertEqual((self.post.rows("Ann", "new"), self.post.rows("Bob Bee", "sent")), ([], []))
        self.assertEqual(self.pushed(ann)[-1:], [mail.NO_NEW_MAIL])
        self.send(bob)
        self.open(ann, 2)
        self.assertIn("no longer", self.ask_about(bob, mail.UNSEND, 2))
        self.assertEqual(len(self.post.rows("Ann", "new")), 1)

    def test_keep_as_new(self):
        ann = self.join("Ann")
        self.send(self.join("Bob Bee"))
        self.open(ann, 1)
        ann.end()
        self.change(self.join("Ann"), 1, mail.KEEP_NEW)
        self.assertEqual([(len(self.post.rows("Ann", box))) for box in ("new", "old")], [1, 0])
        self.assertTrue(self.post.unread("Ann"))

    def test_dates(self):
        self.assertEqual(mail._date(1009843200), (1009843200 - 315532800).to_bytes(4, "big"))  # from 1980
        self.assertEqual(mail._date(0), bytes(4))

    def test_not_recorded(self):
        log = []
        ann = self.join("Ann", log)
        self.send(ann, subject="private matter", body=b"private text")
        self.ask(ann, b"m7")
        self.open(ann, 1)
        for text in (b"private matter", b"private text", zlib.compress(b"private text")[5:]):
            self.assertNotIn(text.hex(), str(log))
            self.assertNotIn(text.decode("latin-1"), str(log))

    def test_kept_on_disk(self):
        self.assertEqual(mail.FILE.name, "mail.db")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "mail.db"
            self.post = mail.Mail(path)
            self.send(self.join("Bob Bee"))
            self.post.db.close()
            self.post = mail.Mail(path)
            self.assertEqual(len(self.post.rows("Ann", "new")), 1)
            self.post.db.close()


if __name__ == "__main__":
    unittest.main()
