import hashlib
import json
import random
import tempfile
import time
import unittest
from pathlib import Path

import bot
import oscar
import unlock
from test_oscar import Member, item


class Chat(unittest.TestCase):
    def setUp(self):
        self.kept = {}
        self.brain = bot.Brain("Robo", lambda: ["Ann", "Bob", "Cat"], lambda name: self.kept.setdefault(name, {"met": True}),
                               self.kept.__setitem__, random.Random(1))

    def say(self, message, name="Ann"):
        return self.brain.answer(name, message)

    def assertFrom(self, lines, answer):
        answer = answer.split("\n>>>")[0]
        self.assertIn(answer, [line.replace("{me}", "Ann").replace("{bot}", "Robo") for line in lines])

    def test_first_meeting_says_who_can_read(self):
        self.kept["New"] = {}
        self.assertIn("can read what you tell me", self.say("hi", "New"))
        self.assertNotIn("can read what you tell me", self.say("hi", "New"))

    def test_crisis_comes_before_everything(self):
        for message in ("I want to die", "im going to kill myself", "I don't want to live anymore"):
            self.assertEqual(self.say(message), bot.CARE)
        for _ in range(3):
            self.say("you suck")
        self.assertEqual(self.say("fine, I'll kill myself"), bot.CARE)
        self.say("sorry")
        self.say("hangman")
        self.assertEqual(self.say("suicide"), bot.CARE)

    def test_wants_an_apology(self):
        self.assertFrom(bot.SCOLD, self.say("you suck"))
        self.assertFrom(bot.HURT, self.say("idiot"))
        self.assertFrom(bot.ENOUGH, self.say("shut up"))
        for message in ("hangman", "home", "hi"):
            self.assertFrom(bot.DEMAND, self.say(message))
        for message in ("sorry not sorry", "sorry?", "why should I be sorry", "I'm never sorry"):
            self.assertFrom(bot.FAKE, self.say(message))
        accepted = self.say("ok, I'm sorry")
        self.assertFrom(bot.FORGIVEN, accepted.split("\n\n")[0])
        self.assertIn("Look something up", self.say("home"))

    def test_after_an_apology_it_does_what_was_asked(self):
        for message in ("you suck", "idiot", "moron", "hangman", "please?"):
            self.say(message)
        self.say("hangman")
        self.assertIn("Guess one letter", self.say("sorry"))
        self.say("stop")
        self.assertFrom(bot.HURT, self.say("idiot"))  # less patient the second time
        self.assertFrom(bot.ENOUGH, self.say("idiot"))

    def test_tips_fit(self):
        self.say("call me Fred")
        for _ in range(60):
            self.assertNotIn("call me Captain", self.say("tell me a joke"))
            self.assertNotIn(">>>", self.say("bye"))

    def test_menus(self):
        self.assertIn("1  Play games", self.say("home"))
        self.assertIn("2  Trivia", self.say("1"))
        self.assertIn("Guess one letter", self.say("1"))
        self.assertIn("Play games", self.say("stop"))
        self.say("3")
        self.assertIn("type weather", self.say("1"))
        for name, (_, items) in bot.MENUS.items():
            for _, typed in items:
                self.brain.talks.clear()
                self.say("hi")
                self.assertTrue(self.brain._command(self.brain.talks["ann"], typed, typed), typed)

    def test_greets_and_listens(self):
        self.assertTrue(self.say("hi").endswith("?"))
        self.assertFrom(bot.GOOD, self.say("pretty good"))
        self.assertFrom(bot.AGAIN, self.say("hello"))
        self.say("whats up")
        self.assertFrom(bot.BAD, self.say("not so good"))

    def test_asks_a_new_member_for_a_name(self):
        self.kept["New"] = {}
        self.assertTrue(self.say("hi", "New").endswith("What should I call you?"))
        self.assertIn("call you Fred", self.say("Fred", "New"))
        self.assertEqual(self.kept["New"]["name"], "Fred")

    def test_changes_the_subject_when_lost(self):
        for message in ("purple elephants dance on tuesdays", "seven boxes under them"):
            self.assertIsNone(self.brain.talks.get("ann") and self.brain.talks["ann"].asked)
            self.say(message)
        answer = self.say("green tables near rivers")
        self.assertIn(self.brain.talks["ann"].asked, bot.TOPICS)
        self.assertTrue(answer.endswith("?"))
        self.brain.talks["ann"].asked = "music"
        self.assertIn("Jazz", self.say("I like jazz"))
        self.brain.talks["ann"].asked = "game"
        self.assertIn("Hangman", self.say("yes"))

    def test_asks_which_meaning(self):
        self.assertIn("Which mouse", self.say("what is a mouse"))
        self.assertIn("cheese", self.say("1"))
        self.say("mouse")
        self.assertIn("click", self.say("the keyboard"))

    def test_one_word_insults(self):
        for message in ("Loser!", "stupid"):
            self.assertIn(self.brain._reply(bot.Talk("Ann", {"met": True}), message), bot.SCOLD)

    def test_harmless_words_are_no_insults(self):
        for message in ("the class passes at the cocktail bar", "I met Charles Dickens", "assassins", "my bass", "that game was stupid"):
            self.assertIsNone(bot.RUDE.search(message.lower()), message)

    def test_remembers(self):
        self.say("call me Fred")
        self.assertIn("Fred", self.say("what's my name?"))
        self.assertIn("now it's Al", self.say("my name is Al"))
        self.say("My favorite color is dark green.")
        self.assertIn("dark green", self.say("what is my favorite color?"))
        self.assertIn("never told me", self.say("what's my favorite food"))
        self.assertEqual(self.kept["Ann"]["name"], "Al")
        self.say("forget me")
        self.assertEqual(self.kept["Ann"], {"met": True})
        self.assertIn("Ann", self.say("who am i"))

    def test_sums(self):
        for message, result in (("what is 12 x 12", "144."), ("2+2", "4."), ("10 divided by 4?", "2.5."), ("5 / 0", "Divide by zero")):
            self.assertTrue(self.say(message).startswith(result), message)
        self.assertFalse(self.say("call 555-1234 now").startswith("-"))
        self.assertFalse(self.say("call 555-1234").startswith("-"))

    def test_hangman(self):
        self.say("hangman")
        game = self.brain.talks["ann"].game
        game["word"] = "modem"
        self.assertIn("M _ _ _ M", self.say("m"))
        self.assertIn("already tried", self.say("M"))
        self.assertIn("Misses: Z (6 left)", self.say("z"))
        self.assertIn("(5 left)", self.say("total"))
        self.assertIn("You got it", self.say("modem"))
        self.assertIsNone(self.brain.talks["ann"].game)
        self.say("hangman")
        self.brain.talks["ann"].game["word"] = "modem"
        for letter in "abcfgh":
            self.say(letter)
        self.assertIn("It was MODEM", self.say("i"))

    def test_trivia(self):
        self.say("trivia")
        game = self.brain.talks["ann"].game
        for n in range(bot.ROUND):
            answer = self.say(str(game["choices"].index(game["answer"]) + 1) if n % 2 else game["answer"])
        self.assertIn(f"{bot.ROUND} out of {bot.ROUND}", answer)
        for question, *answers in bot.TRIVIA:
            self.assertEqual(len(set(answers)), 3, question)

    def test_turns_words_around(self):
        for said, back in (("you called me lame", "I called you lame"), ("i love you", "you love me"), ("you are my friend", "I am your friend"),
                           ("i was here", "you were here")):
            self.assertEqual(bot.flipped(said.split()), back)

    def test_nothing_typed_comes_back_as_a_tag(self):
        self.brain.chance.choice = lambda lines: lines[0]
        self.assertNotIn("<img", self.say("<img src=x> is <img here now"))

    def test_everything_gets_an_answer(self):
        for message in ("", "?", "a", "hello there my friend how is it", "\u2603", "x" * 5000, "why", "1 2 3", "you", "i am", "im", "the end"):
            answer = self.say(message)
            self.assertTrue(answer)
            self.assertLess(len(answer), 1500)
            self.assertNotIn("{", answer)

    def test_does_not_tell_who_is_online(self):
        answer = self.say("who's online?")
        self.assertIn("2 people", answer)
        self.assertNotIn("Bob", answer)


class Online(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.hub = oscar.Hub(self.folder)
        self.bot = bot.Bot(self.hub, delay=0)
        self.ann = Member(self.hub, "Ann", ["CleverKid"])

    def answers(self, count=1):
        found, end = [], time.monotonic() + 5
        while len(found) < count and time.monotonic() < end:
            found += [data for kind, data in self.ann.take() if kind == (4, 7)]
            time.sleep(0.01)
        return found

    def test_answers(self):
        self.ann.message("CleverKid", oscar.words("<HTML>what is 3 x 3</HTML>"))
        self.assertIn(b"9.", self.answers()[0])
        self.assertTrue(json.loads((self.folder / "ann.bot").read_text())["met"])
        self.hub.forget("Ann")
        self.assertFalse(self.hub.keeps("Ann"))

    def test_new_members_have_it_as_a_buddy(self):
        self.hub.bot = self.bot
        new = Member(self.hub, "New One")
        self.assertEqual(new.session.online(), ["CleverKid"])
        new.ask(0x13, 4)
        self.assertIn(b"\0\x09CleverKid\0\1\0\1\0\0\0\0", new.take()[0][1])
        new.ask(0x13, 0x0A, item("CleverKid", 1, 1, oscar.BUDDY))
        new.session.leave()
        self.assertEqual(Member(self.hub, "New One").session.online(), [])  # removed for good

    def test_older_lists_stay_as_they_are(self):
        self.hub.items("Old One")[(5, 6)] = ["Ann", oscar.BUDDY, b""]
        self.hub.save("Old One")
        self.hub.bot = self.bot
        self.assertEqual(Member(self.hub, "Old One").session.online(), ["Ann"])

    def test_shown_as_online(self):
        self.assertEqual(self.ann.session.online(), ["CleverKid"])
        self.assertIn("can read what you write", self.hub.profile("CleverKid", "Ann"))

    def test_no_answer_to_automatic_messages(self):
        self.ann.message("CleverKid", oscar.words("I am away"), oscar.tlv(4, b""))
        time.sleep(0.1)
        self.assertEqual(self.ann.take(), [])

    def test_a_flood_is_cut_short(self):
        self.bot.delay = 0.3
        for _ in range(30):
            self.ann.message("CleverKid", oscar.words("hi"))
        time.sleep(0.8)
        self.assertEqual(len(self.answers(1)), bot.MOST_WAITING)
        self.assertEqual(self.bot.waiting, {})


class Unlocking(unittest.TestCase):
    """Against published test values. With real messages from the relay: test_relay98.py."""

    def test_x25519(self):  # RFC 7748, 5.2
        self.assertEqual(unlock._x25519(bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                                        bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).hex(),
                         "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")

    def test_changed_box_gives_another_secret(self):
        key = unlock.Key(bytes(range(96)))
        public, message = key.public[:unlock.KEM_PUBLIC], bytes(range(32))
        both = hashlib.sha3_512(message + hashlib.sha3_256(public).digest()).digest()
        box = unlock._kem_lock(public, message, both[32:])
        self.assertEqual(unlock._kem_open(key.seed, public, key.secret, box), both[:32])
        self.assertNotEqual(unlock._kem_open(key.seed, public, key.secret, bytes([box[0] ^ 1]) + box[1:]), both[:32])


if __name__ == "__main__":
    unittest.main()
