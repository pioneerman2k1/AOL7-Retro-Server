import tempfile
import unittest
from pathlib import Path
from unittest import mock

import accounts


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

    def test_bad_names_and_passwords_are_refused(self):
        for name in ("ab", "1abc", "New User", "guest", "a" * 17, "a/b/c", "RetroFan"):
            with self.assertRaises(ValueError, msg=name):
                self.members.set(name, "long enough", new=True)
        for password in ("short", "x" * 33, " padded pw", "caf\u00e9 noir"):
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


if __name__ == "__main__":
    unittest.main()
