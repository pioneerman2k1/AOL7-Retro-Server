"""What a dishonest server could try against people whose AOL encrypts. The members' relays have to notice.

Needs the same as test_relay98.py.
"""
import hmac
import time
import unittest
from unittest import mock

import chat
import fdo
import mail
import oscar
import sealed
import server
import test_relay98
import tunnel
import unlock
from test_relay98 import READY, Buddy, im

SUBJECT = b"Dinner"
WORDS = b"".join(b"%03d I do not want to lend him money. " % i for i in range(20))  # several pieces
FORGED = b"Send him my money"


@unittest.skipUnless(READY, "needs setup-tool/build.bat to have run")
class AttackTests(test_relay98.LockedMailTests):
    def shown(self, change, sender="Ann", attach=False) -> bytes:
        """What Bob sees after the server changed the atoms of an encrypted mail."""
        ann, bob = self.both()
        if attach:
            self.assertSent(ann.attach(b"Bob Bee", b"a.exe", bytes(3000)))
        else:
            self.assertSent(ann.send([b"Bob Bee"], SUBJECT, WORDS))
        real = mail.message

        def message(*found):
            atoms = [a for a in fdo.decode(real(*found)) if a[0] not in (fdo.START, fdo.END)]
            return fdo.stream(*(fdo.atom(*a) for a in change(atoms)))

        with mock.patch.object(mail, "message", message):
            atoms = bob.ask(mail.OPEN, fdo.atom(mail.WHICH, b"\0\0\0\1"))
        self.atoms = atoms
        return b"".join(d for k, d in atoms if k == mail.BODY)

    def test_text_added_to_an_encrypted_mail(self):
        at = lambda atoms: next(i for i, a in enumerate(atoms) if a[0] == mail.END)
        text = self.shown(lambda atoms: atoms[:at(atoms)] + [(mail.TYPE, mail.TEXT), (mail.BODY, FORGED)] + atoms[at(atoms):])
        self.assertIn(b"I do not want", text)
        self.assertNotIn(FORGED, text)

    def test_text_in_the_long_form(self):
        """AOL also takes a text in parts, and then its kind stands elsewhere."""
        at = lambda atoms: next(i for i, a in enumerate(atoms) if a[0] == mail.END)
        self.shown(lambda atoms: atoms[:at(atoms)] + [(mail.LARGE, bytes(mail.BODY)), (mail.LARGE_PART, FORGED[:5]), (mail.LARGE_END, FORGED[5:])] + atoms[at(atoms):])
        self.assertNotIn(FORGED[:5], b"".join(d for _, d in self.atoms))

    def test_piece_left_out(self):
        def change(atoms):
            pieces = [i for i, a in enumerate(atoms) if a[0] == mail.BODY]
            return atoms[:pieces[1]] + atoms[pieces[1] + 1:]
        self.assertRegex(self.shown(change), rb"\[[^]]*missing")

    def test_end_left_out(self):
        def change(atoms):
            pieces = [i for i, a in enumerate(atoms) if a[0] == mail.BODY]
            return atoms[:pieces[2]] + [a for a in atoms[pieces[2]:] if a[0] != mail.BODY]
        self.assertRegex(self.shown(change), rb"\[[^]]*missing")

    def test_other_subject(self):
        text = self.shown(lambda atoms: [(k, FORGED + b"\0") if k == mail.SUBJECT else (k, d) for k, d in atoms])
        self.assertRegex(text, rb"\[Warning[^]]*subject")

    def test_sender_named_after_the_text(self):
        """The check of the sender's key comes with the text."""
        def change(atoms):
            end = [a for a in atoms if a[0] == mail.END]
            return [a for a in atoms if a[0] != mail.END] + [(mail.SENDER, b"Cat\0")] + end
        self.shown(change)
        self.assertNotIn(b"Cat\0", [d for k, d in self.atoms if k == mail.SENDER])

    def test_no_sender_before_the_text(self):
        def change(atoms):
            rest = [a for a in atoms if a[0] not in (mail.END, mail.SENDER)]
            return rest + [(mail.SENDER, b"Cat\0"), (mail.END, b"")]
        self.assertRegex(self.shown(change), rb"\[Warning")
        self.assertNotIn((mail.SENDER, b"Cat\0"), self.atoms)

    def test_file_kept_back(self):
        hide = (mail.ATTACHED, mail.ATTACHED_KIND, mail.FILE_NAME, mail.FILE_SIZE, mail.ATTACHED_END)
        self.assertRegex(self.shown(lambda atoms: [a for a in atoms if a[0] not in hide], attach=True), rb"\[Warning[^]]*file")

    def test_file_exchanged_by_another_receiver(self):
        """Everybody who gets a mail knows the key of its file. Together with the server's owner, one of them could make another file."""
        ann, bob = self.both()
        ann.attach(b"Bob Bee", b"a.exe", bytes(3000))
        me = unlock.Key((self.relays[1].folder / "mailkeys" / "bobbee.key").read_bytes())
        head, box = (self.post.db.execute(q).fetchone()[0] for q in ("select head from sealed", "select box from lock where owner='bobbee'"))
        self.assertEqual(head[0], 3)
        shared = (unlock._kem_open(me.seed, me.public[:unlock.KEM_PUBLIC], me.secret, box[:unlock.KEM_BOX])
                  + unlock._x25519(me.seed[64:], box[unlock.KEM_BOX:unlock.KEM_BOX + 32]) + unlock._x25519(me.seed[64:], head[1:33]))
        message_key = unlock._open(unlock._lock_key(shared, box, me.public, head), 0, box[unlock.KEM_BOX + 32:])
        keys = b"".join(hmac.digest(message_key, b"AOL7 server file 1\0\1", "sha256") for _ in range(1))
        keys += hmac.digest(message_key, keys + b"AOL7 server file 1\0\2", "sha256")
        virus = b"virus" * 100
        stream = b"".join(unlock._block(keys[:32], i, bytes(12)) for i in range(8))
        locked = bytes(a ^ b for a, b in zip(virus, stream))
        with self.post.lock, self.post.db:
            self.post.db.execute("update file set data=?, size=500, tag=?", (locked, hmac.digest(keys[32:], locked, "sha256")))
            self.post.db.execute("delete from file_tag")
        ann.list(b"m8")
        self.assertEqual(len(ann.list(b"m8")), 1)
        with self.assertRaises((AssertionError, OSError)):
            ann.take(1)

    def test_file_arrives(self):
        ann, bob = self.both()
        ann.attach(b"Bob Bee", b"a.exe", bytes(range(200)) * 30)
        self.assertEqual(self.post.db.execute("select count(*), count(distinct tag) from file_tag").fetchone(), (2, 2))
        for who, box in ((bob, b"m7"), (ann, b"m8")):
            who.list(box)
            self.assertEqual(who.take(1), (b"a.exe", bytes(range(200)) * 30))

    def test_pieces_in_another_order(self):
        def change(atoms):
            pieces = [i for i, a in enumerate(atoms) if a[0] == mail.BODY]
            atoms[pieces[1]], atoms[pieces[2]] = atoms[pieces[2]], atoms[pieces[1]]
            return atoms
        self.assertRegex(self.shown(change), rb"missing[^]]*\]</B>$")

    def test_message_in_its_place_is_shown_whole(self):
        self.assertEqual(self.shown(lambda atoms: atoms).rstrip(), WORDS.rstrip())

    def test_messages_over_the_port_for_web_pages(self):
        """The server can tell AOL where to connect. Messages must not leave readable there either."""
        ann, _ = self.both()
        seen = []
        with mock.patch("tunnel.Network.receive", lambda net, raw: seen.append(raw)):
            for port in (11523, 8080):
                data = b"\x2a\2\0\1\0\x20" + b"\0\4\0\6" + bytes(6) + b"COOKIE00\0\1" + b"secret words"
                ann.frame(b"yc" + tunnel.field(0, tunnel.packet((tunnel.AOL, 1050), (tunnel.SERVER, port), 5, 5, tunnel.ACK, data)))
                ann.frame(b"yc" + tunnel.field(0, tunnel.packet((tunnel.AOL, 1050), (tunnel.SERVER, port), 5, 5, tunnel.ACK, b"GET / HTTP/1.0")))
            for _ in range(100):
                if len(seen) >= 4:
                    break
                time.sleep(0.05)
        self.assertTrue(any(b"GET /" in raw for raw in seen))
        self.assertFalse(any(b"secret" in raw for raw in seen))

    def test_instant_message_shown_again(self):
        ann, bob = self.talkers()
        target = self.server.hub.sessions["bobbee"]
        records, give = [], target.instant.give
        target.instant.give = lambda record: (records.append(record), give(record))
        ann.say("Bob Bee", im("yes, tonight"))
        self.assertIn(b"yes, tonight", bob.hears()[1])
        size = len(im("yes, tonight"))

        def again():
            give(records[0])
            target.snac(4, 7, b"COOKIE00\0\1" + self.server.hub.sessions["ann"].info() + bytes(size))
            return bob.hears()[1]

        self.assertNotIn(b"tonight", again())

    def test_instant_message_shown_again_another_day(self):
        ann, bob = self.talkers()
        target = self.server.hub.sessions["bobbee"]
        records, give = [], target.instant.give
        target.instant.give = lambda record: (records.append(record), give(record))
        ann.say("Bob Bee", im("yes, tonight"))
        self.assertIn(b"yes, tonight", bob.hears()[1])
        bob.aol.s.close()
        self.relays[1].stop()
        self.relays[1].start()
        bob = Buddy(self.join(self.relays[1], "Bob Bee", True))
        target = self.server.hub.sessions["bobbee"]
        target.instant.give(records[0])
        target.snac(4, 7, b"COOKIE00\0\1" + self.server.hub.sessions["ann"].info() + bytes(len(im("yes, tonight"))))
        self.assertNotIn(b"tonight", bob.hears()[1])

    def test_false_line_in_the_list_of_codes(self):
        """A name with a new line in it would add a line for somebody else."""
        ann, bob = self.both()
        self.assertSent(ann.send([b"Bob Bee"], SUBJECT, WORDS))
        with self.post.lock, self.post.db:
            self.post.db.execute("update message set sender=? where id=1", ("\r\ndan",))
        bob.open(1)
        self.assertNotRegex((self.relays[1].folder / "mailkeys" / "codes.txt").read_text(), r"\ndan")

    def test_more_people_than_can_be_remembered(self):
        """Once the list of known keys is full, a new key must not be trusted without a word."""
        relay = self.relays[0]
        relay.stop()
        known = b"".join((b"x%d" % i).ljust(32, b"\0") + bytes(32) for i in range(4000))
        keys = relay.folder / "mailkeys"
        keys.mkdir(exist_ok=True)
        before = (keys / "dan.who").read_bytes() if (keys / "dan.who").exists() else None
        (keys / "dan.who").write_bytes(known)
        relay.start()
        try:
            self.join(self.relays[1], "Bob Bee", True)
            dan = self.join(relay, "Dan", False)
            self.assertIn(mail.PROBLEM, dict(dan.send([b"Bob Bee"], SUBJECT, WORDS)))
        finally:
            (keys / "dan.who").unlink() if before is None else (keys / "dan.who").write_bytes(before)


    def test_claims_about_encryption(self):
        """Only the member's own program says whether a room is encrypted, so no line of the server's may, in either language."""
        _, bob = self.den()
        tell = self.server.rooms.relays["bobbee"].tell
        for claim in ("This room is ENCRYPTED.", "Dieser Raum ist verschlüsselt.", "VERSCHLÜSSELT", "Verschluesselt", "encrypt"):
            tell(chat.announced(claim))
            self.assertEqual(bob.chat(), [chat.announced("[...]")], claim)
        for hidden in ("This room is en<B></B>crypted.", "This room is en&#99;rypted."):
            tell(chat.announced(hidden))
            self.assertEqual(bob.chat(), [chat.announced("[...]")], hidden)
        tell(chat.announced("Ann &amp; Bob &lt;3"))
        self.assertEqual(bob.chat(), [chat.announced("Ann &amp; Bob &lt;3")])

    def german(self, place: int):
        """This relay speaks German during the test."""
        relay = self.relays[place]
        mark = relay.folder / "german"

        def switch(on):
            relay.stop()
            mark.touch() if on else mark.unlink()
            relay.start()
        switch(True)
        self.addCleanup(switch, False)

    def test_german_mail(self):
        self.german(1)
        ann, bob = self.both()
        self.assertSent(ann.send([b"Bob Bee"], b"", WORDS))
        subject, text = bob.open(1)
        self.assertEqual((subject, text.strip()), (b"(Kein Thema)", WORDS.strip()))
        real = mail.message
        with mock.patch.object(mail, "message", lambda *found: real(*found).replace(sealed.MARK, b"x" * 8)):
            text = bob.open(1)[1]
        self.assertIn(b"Nicht verschl&#252;sselt: Der Betreiber", text)
        self.assertIn("Vergleichen Sie diese Codes am Telefon oder persönlich".encode("latin-1"),
                      (self.relays[1].folder / "mailkeys" / "codes.txt").read_bytes())

    def test_german_instant_messages(self):
        self.german(1)
        ann, bob = self.talkers()
        ann.say("Bob Bee", im("yes, tonight"))
        self.assertEqual(bob.hears()[1], im("yes, tonight"))
        dan, _ = self.without_relay("Dan")
        dan.on_04_06(b"COOKIE00\0\1" + oscar.text("Bob Bee") + oscar.tlv(2, oscar.words("hello")), 0)
        self.assertEqual(bob.hears()[1], im("<B>Unverschlüsselt </B>hello"))

    def test_german_chat(self):
        self.german(1)
        ann, bob = self.both()
        number, = self.invite(ann, "Bob Bee", "Den", bob)
        self.ask_for(bob, chat.JOIN, number)
        self.assertEqual(bob.chat(), [chat.announced("Dieser Raum ist verschlüsselt. Nur die Personen in der Liste können lesen, was hier gesagt wird.")])
        bob.chat(2)
        tell = self.server.rooms.relays["bobbee"].tell
        tell(b"AA\1no\0")
        self.assertEqual(bob.chat(), ["AA\1[Eine unverschlüsselte Zeile wurde weggelassen.]\0".encode("latin-1")])


for name in dir(test_relay98.LockedMailTests):  # only what is new here
    if name.startswith("test_") and name not in vars(AttackTests):
        setattr(AttackTests, name, None)


if __name__ == "__main__":
    unittest.main()
