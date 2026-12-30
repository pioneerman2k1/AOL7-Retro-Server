import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import accounts
import boards
import mail
import myaol
import oscar


class AccountTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.members = accounts.Accounts(Path(folder.name) / "accounts.json")
        self.members.set("Retro Fan", "correct horse", new=True)

    def test_right_and_wrong_passwords(self):
        self.assertEqual(self.members.check("retrofan", "correct horse"), "Retro Fan")
        for name, password in (("Retro Fan", "Correct horse"), ("Retro Fan", ""), ("Nobody", "correct horse")):
            self.assertIsNone(self.members.check(name, password))

    def test_password_is_not_in_the_file(self):
        self.assertNotIn("correct horse", self.members.path.read_text())

    def test_change_and_remove(self):
        self.members.set("retrofan", "another one", new=False)
        self.assertIsNone(self.members.check("Retro Fan", "correct horse"))
        self.assertEqual(self.members.check("Retro Fan", "another one"), "Retro Fan")
        self.members.remove("RETROFAN")
        self.assertIsNone(self.members.check("Retro Fan", "another one"))

    def run_tool(self, *words, typed=()):
        """Run accounts.py with everything in the test's folder. Returns the error, if any."""
        folder, answers = self.members.path.parent, iter(typed)
        places = [f"--{k}={folder / n}" for k, n in (("file", "accounts.json"), ("buddies", "b"), ("mail", "mail.db"), ("favorites", "f.json"), ("boards", "boards.db"))]
        with mock.patch("sys.argv", ["accounts.py", *words, *places]), mock.patch("builtins.input", lambda _: next(answers)), \
                mock.patch("accounts.getpass.getpass", lambda _: "correct horse"), mock.patch("builtins.print"):
            try:
                accounts.main()
            except SystemExit as error:
                return str(error)
        return ""

    def test_removing_erases_everything(self):
        folder = self.members.path.parent
        self.members.set("Ann", "correct horse", new=True)
        hub, post, liked = oscar.Hub(folder / "b"), mail.Mail(folder / "mail.db"), myaol.Favorites(folder / "f.json")
        forum = boards.Boards(folder / "boards.db")
        for name in ("Retro Fan", "Ann"):
            hub.items(name)[(0, 1)] = ["Bob", oscar.DENY, b""]
            hub.save(name)
            hub.write(name, "hi")
            liked.change(name, "nick", True)
            post.set_key(name, b"k")
            forum.post(name, "games", 0, name, "hi")
            liked.change_date(name, ["2001-12-25", "Christmas", True], True)
            post.refuse(name, "Somebody")
        post.deliver("Retro Fan", "Ann", "one", b"x", mail.File(b"a.txt", b"data"))
        post.deliver("Ann", "Retro Fan", "two", b"x")
        self.assertIn("nothing was removed", self.run_tool("remove", "Retro Fan", typed=["ann"]))
        self.assertTrue(post.keeps("Retro Fan") and "retrofan" in self.members.load())
        self.members.remove("Retro Fan")  # as earlier versions did
        self.assertIn("still here", self.run_tool("add", "RetroFan"))
        self.assertEqual(self.run_tool("remove", "retrofan", typed=["Retro Fan"]), "")
        self.assertEqual((liked.dates("Retro Fan"), post.refused("Retro Fan")), ([], []))
        for store in (hub, post, liked, forum):
            self.assertEqual((store.keeps("Retro Fan"), store.keeps("Ann")), (False, True))
        self.assertEqual([row[3] for row in post.rows("Ann", "new")], ["two"])
        self.assertEqual(post.db.execute("select count(*) from file").fetchone(), (0,))
        self.assertIn("no account", self.run_tool("remove", "Retro Fan", "--yes"))
        self.assertEqual(self.run_tool("add", "RetroFan"), "")
        oscar.Session(hub, "RetroFan", lambda data: None).start()  # the running server had the old list in memory
        self.assertEqual(hub.items("RetroFan"), {})
        self.assertEqual(liked.get("RetroFan"), [])
        self.assertEqual(self.run_tool("limit", "Ann", "teen"), "")
        self.assertEqual(self.members.load()["ann"]["limit"], "teen")
        post.db.close()
        forum.db.close()

    def test_new_members_have_mail(self):
        path = self.members.path.parent / "mail.db"
        self.assertEqual(self.run_tool("add", "Ann  Bee"), "")
        self.assertEqual(self.run_tool("password", "Ann Bee"), "")
        self.assertIn("exists", self.run_tool("add", "Ann Bee"))
        post = mail.Mail(path)
        self.assertTrue(post.unread("annbee"))
        (row,) = post.rows("Ann Bee", "new")
        sender, to, _, subject, _, body = post.open("Ann Bee", row[0])
        self.assertEqual((sender, to, subject), (mail.ROBOT, "Ann Bee", "Welcome to AOL!"))
        self.assertTrue(body.startswith(b"Hello Ann Bee,<BR>"))
        self.assertNotIn(b"\n", body)
        with mock.patch("accounts.WELCOME", path.with_name("none.txt")):
            self.assertEqual(self.run_tool("add", "Bob"), "")
        self.assertFalse(post.keeps("Bob"))
        post.db.close()

    def test_bad_names_and_passwords_are_refused(self):
        for name in ("ab", "1abc", "New User", "guest", "Gast", "Neues Mitglied", "a" * 17, "a/b/c", "RetroFan"):
            with self.assertRaises(ValueError, msg=name):
                self.members.set(name, "long enough", new=True)
        for password in ("short", "x" * 17, " padded pw", "caf\u00e9 noir"):
            with self.assertRaises(ValueError, msg=password):
                self.members.set("Another", password, new=True)

    def test_guessing_is_limited_and_then_forgiven(self):
        with mock.patch("accounts.time.monotonic", return_value=1000.0) as clock:
            for _ in range(accounts.MAX_FAILURES):
                self.members.check("Retro Fan", "wrong")
            self.assertIsNone(self.members.check("Retro Fan", "correct horse"))
            clock.return_value += accounts.WINDOW + 1
            self.assertEqual(self.members.check("Retro Fan", "correct horse"), "Retro Fan")

    def test_unknown_names_do_not_fill_memory(self):
        self.members.check("Nobody", "x")
        self.assertEqual(self.members.failures, {})


class SignUpTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.members, self.post = accounts.Accounts(Path(folder.name) / "accounts.json"), mail.Mail()
        self.join = accounts.SignUp()
        patch = mock.patch("accounts._hash", lambda password, salt: password[::-1])  # quick
        patch.start()
        self.addCleanup(patch.stop)

    def create(self, name, address="1", password="secret1", again="secret1", code=""):
        return self.join.create(self.members, [self.post], address, name, password, again, code)

    def test_create(self):
        self.assertEqual(self.create("Ann  Bee "), "Ann Bee")
        self.assertEqual(self.members.check("annbee", "secret1"), "Ann Bee")
        self.post.deliver("Old Bob", "Ann", "left behind", b"x")
        for name in ("ANNBEE", "Old Bob", "AOL Staff", "Admin1", "OnlineHost", "guest", "ab"):
            with self.assertRaises(ValueError, msg=name):
                self.create(name)
        for wrong in ({"again": "secret2"}, {"password": "short", "again": "short"}):
            with self.assertRaises(ValueError):
                self.create("Cat", **wrong)
        self.assertEqual(list(self.members.load()), ["annbee"])

    def test_limits_for_a_day(self):
        with mock.patch("accounts.time.monotonic", return_value=1000.0) as clock:
            for i in range(3):
                self.create(f"One {i}")
            with self.assertRaisesRegex(ValueError, "today"):
                self.create("One 3")
            for i in range(self.join.PER_DAY - 3):
                self.create(f"More {i}", address=str(i + 10))
            with self.assertRaisesRegex(ValueError, "today"):
                self.create("Too Late", address="2")
            clock.return_value += self.join.DAY + 1
            self.create("One 3")

    def test_invitation_code(self):
        self.join.code = "Modem"
        self.create("Ann", code=" modem ")
        for _ in range(self.join.WRONG_CODES):
            with self.assertRaisesRegex(ValueError, "not right"):
                self.create("Bob", code="guess")
        with self.assertRaisesRegex(ValueError, "tomorrow"):
            self.create("Bob", code="modem")
        self.create("Bob", address="2", code="modem")

    def test_many_changes_at_once(self):
        other = accounts.Accounts(self.members.path)  # as accounts.py, next to the server
        threads = [threading.Thread(target=(self.members, other)[i % 2].set, args=(f"Name {i}", "secret1", True)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(self.members.load()), 20)
        self.assertEqual([p.name for p in self.members.path.parent.iterdir()], ["accounts.json"])


class TurnTests(unittest.TestCase):
    def test_few_password_checks_at_once(self):
        now, most, lock = [0], [0], threading.Lock()

        def slow(*args, **kwargs):
            with lock:
                now[0] += 1
                most[0] = max(most[0], now[0])
            time.sleep(0.01)
            with lock:
                now[0] -= 1
            return b"x"
        with mock.patch.object(accounts.hashlib, "scrypt", slow):
            threads = [threading.Thread(target=accounts._hash, args=("secret", bytes(16))) for _ in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(most[0], 2)


if __name__ == "__main__":
    unittest.main()
