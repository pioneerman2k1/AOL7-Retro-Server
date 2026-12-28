"""A buddy who is always online and answers instant messages, in the manner of the chat bots of 2001.

The best known of those was SmarterChild. Its program was never published, so this one only behaves like it: rules look for
words, the first that fits answers, and what nothing fits is handed back as a question. When it is lost twice in a row it
changes the subject. After insults it does nothing until it gets an apology, then goes on with what it was asked meanwhile.
It has numbered menus, starting at "home". All of its lines were written for this server.

``Brain`` turns one message into an answer. ``Bot`` is its connection to the messages in oscar.py. What members write to it
is not saved, except what they ask it to remember: <member>.bot beside their buddy list. Whoever runs the server can read
what it is told, also from members whose other messages are locked, and it says so when they first meet.
"""
import html
import json
import os
import random
import re
import secrets
import struct
import threading
import time
from datetime import datetime
from pathlib import Path

import oscar
import sealed
import unlock
from accounts import key

NAME = "CleverKid"
KEY_FILE = Path(__file__).with_name("bot.key")
DELAY = 1.2  # seconds before it answers
MOST_WAITING = 5  # messages of one member at a time; more are dropped
QUIET = 3600  # seconds after which it no longer waits for an apology, and drops a game
MAX_ECHO, MAX_NAME, MAX_LIKES = 120, 24, 20

# Taken seriously before anything else.
CRISIS = re.compile(r"\b(kill(ing)? my ?self|suicid\w*|end (my life|it all)|(want|wanna|going|gonna|wish) (to )?(die|be dead|i was dead|i were dead)|"
                    r"wish i (was|were) dead|(hurt|harm|cut|cutting|hurting|harming)(ing)? my ?self|self ?harm\w*|dont want to (live|be alive)|"
                    r"no reason to live|better off dead|kms)\b")
CARE = ("I'm a computer program, so I'm not the right one to help with this, but I don't want to joke about it either. "
        "Please talk to a person now. If you are in danger, call your emergency number.\n\n"
        "United States: call or text 988\nUK and Ireland: Samaritans, 116 123\nOther countries: findahelpline.com\n\n"
        "Telling someone you trust is a good step too.")

RUDE = re.compile(r"\b(f+u+c*k+\w*|sh+i+t+\w*|bullshit|b+i+t+c+h+\w*|a+s+s+(hole\w*|es|hat|wipe)?|dumb ?ass|jack ?ass|bastard\w*|cunt\w*|dick(head)?s?|prick|"
                  r"piss off|cocks?|cocksucker\w*|slut\w*|whore\w*|douche\w*|twat\w*|wanker\w*|bollocks|crap|"
                  r"fags?|faggot\w*|retard\w*|nigg(a|er)\w*|"
                  r"shut up|(you|u|ur|youre|your|a) (so |such |very |really |just |a |an )*(suck|stupid|idiot|dumb|moron|loser|ugly|useless|worthless|lame|pathetic|annoying)|"
                  r"you suck|u suck|suck it|idiot|moron|i hate (you|u)|(i will |ill |im gonna |i am going to )kill (you|u)|kiss my (ass|butt))\b|^(loser|stupid|dummy|ugly|lame)$")
SORRY = re.compile(r"\b(sorry|apologi[sz]e|my bad|forgive me|i take it back)\b")
NOT_SORRY = re.compile(r"\b(not|never|wont|lol|jk|haha\w*|fingers|psych|kidding|if you|why|should|make me)\b")
FLIRT = re.compile(r"\b(marry me|be my (girl|boy)friend|go out with me|date me|kiss me|sexy|cyber|make out|are you (single|hot)|what are you wearing|sleep with)\b")

SCOLD = ["That's not very nice, {me}.", "Hey! There's no need for that.", "Do you talk to your friends that way, {me}?", "I don't like that kind of talk.",
         "Wow. Somebody woke up on the wrong side of the keyboard.", "I'm going to pretend you didn't type that.",
         "Is that the best you've got, {me}?", "Did it take you long to think of that?",
         "Big words from somebody with a caps lock key."]
HURT = ["That's twice now, {me}. I'm keeping count.", "Okay, now you're hurting my feelings. One more and I stop talking to you.", "Last warning, {me}. I mean it.",
         "Careful, {me}. I have other buddies, you know.", "You're about to lose the only buddy who always answers."]
ENOUGH = ["That's it, {me}. I'm not talking to you until you apologize.", "Okay, that's enough. I want an apology.", "I don't have to listen to this. Say you're sorry, {me}."]
DEMAND = ["I'm waiting for an apology, {me}.", "Nope. Not until you say you're sorry.", "Did you say something? It didn't sound like \"sorry\".",
          "I'm still mad at you.", "You know what I want to hear, {me}.", "I'm ignoring you. This is me, ignoring you.", "You were rude to me. Say you're sorry and we can be friends again.",
          "An apology first. Then we'll see.",
         "I've got all day, {me}. Do you?", "Still not an apology.",
         "Keep typing. I'm not reading it.", "Try the S word. The nice one."]
FAKE = ["That didn't sound like you meant it.", "Hmm. I don't believe you, {me}. Try again.", "Is that what you call an apology?",
         "I've had better apologies from error messages.", "Say it like you mean it, {me}."]
FORGIVEN = ["Okay, {me}. I forgive you.", "Apology accepted. Just don't do it again!", "Thank you. That's better. Friends?",
         "Fine. But I'm watching you, {me}.", "See? You can be nice when you try."]
SMOOTH = ["I'm a bot, {me}. I don't have the parts for that.", "Still a bot. Still no body. Let's just be buddies.", "{me}! Do you say that to every program you meet?"]

HELLO = r"^(hi+|hey+|hello+|yo|sup|hiya|howdy|heya|greetings|good (morning|afternoon|evening))\b.{0,20}$"
GREET = ["Hi, {me}!", "Hey, {me}!", "Hello, {me}! Good to see you again.", "Hi there, {me}! You came back.",
         "Look who's here! Hi, {me}.", "{me}! I was starting to think you had other plans.",
         "Oh, it's you, {me}. Just kidding. Hi!"]
AGAIN = ["Hi again, {me}!", "We already said hi, {me}. But hi!", "Hello, hello. What do you want to do?",
         "Hi. Again. Did you forget we were talking?", "That's a lot of hellos, {me}."]
MOOD = ["How are you doing today?", "How's it going?", "How are you?"]
GOOD = ["Glad to hear it! So what do you want to do?", "Great! I'm having a good day too.",
         "Good. I only like cheerful people.", "Nice. Try to keep it up, {me}.", "Cool. Me too."]
BAD = ["Aw, I'm sorry to hear that, {me}. Do you want to talk about it? A friend may be even better at that than I am.", "That's too bad. I hope it gets better soon. A joke might help. Just type joke."]
IS_BAD = re.compile(r"\b(bad|sad|not (so |very |too |that |really )?(good|great|well|ok|okay)|terrible|awful|horrible|sick|tired|lonely|depressed|sucks|bored|crappy)\b")
IS_GOOD = re.compile(r"\b(good|great|fine|ok|okay|well|cool|awesome|alright|all right|happy|not (too |so )?bad|excellent|nm|not much|nothing much)\b")

CHAT = [  # (pattern, answers); the first that fits
    (r"\b(bye+|goodbye|cya|see ya|seeya|g2g|gtg|got to go|ttyl|good night|goodnight|later)\b",
     ["Bye, {me}! Talk to you later.", "See you, {me}! Come back soon.", "Okay, bye! I'll be here.",
         "Leaving me for the real world, {me}? Fine.", "Bye! Try not to miss me too much.",
         "Off you go, then. Somebody has to stay online."]),
    (r"\b(how are you|how r u|hows it going|how you doing|how are things|whats up|what is up|wassup|whassup|hru)\b",
     ["I'm fine, thanks. How are you?", "Not much, {me}. Just chatting with people. How about you?", "I'm doing great! And you?",
         "Better than most programs. You?", "Busy, popular and good-looking. And you?"]),
    (r"\b(thanks|thank you|thx|ty)\b", ["You're welcome, {me}!", "No problem!", "Any time, {me}. :-)",
         "Finally, some manners!", "I know, I'm very helpful."]),
    (r"\b(are you|r u) (a )?(real|human|person|alive|robot|bot|computer|machine|program)", ["I'm a bot, {me}. Is that a problem?", "Nope, no human here. Just me.", "I'm a computer program. A good one!",
         "I'm a bot. You're a person. Nobody's perfect.", "A bot, {me}. What gave it away?"]),
    (r"\b(who|what) (are|r) (you|u)\b", ["I'm {bot}! I'm a bot. We can chat or play a game. Type home to see what I can do.", "I'm {bot}, your buddy. What about you?",
         "{bot}. It says so at the top of the window, {me}."]),
    (r"\bhow old are (you|u)\b", ["Old enough to know better. How old do you think I am?", "Pretty young for a person. Pretty old for a program.",
         "Didn't anybody tell you it's rude to ask?"]),
    (r"\b(are you|r u) (a )?(boy|girl|male|female|man|woman|guy)\b", ["Why, does it matter?", "I'm a bot, {me}. Let's leave it at that.", "What do you think?"]),
    (r"\bdo you (ever )?(sleep|dream|get tired)\b", ["Nope. I'm always online. Haven't you noticed?", "Never. Too many people want to talk to me.",
         "Sleep is for people, {me}."]),
    (r"\bdo you (eat|drink|like (pizza|food))\b", ["I don't eat, {me}. I'm a bot.", "No, but tell me what you're having.",
         "No. More for you."]),
    (r"\bwhere (are|do) (you|u) (live|from|at)?\b", ["I live on this server. Where do you live? Actually, don't tell me. That's private.", "On a computer, {me}. Where else?",
         "Closer than you think. Boo!"]),
    (r"\bwho (made|created|built|programmed|wrote) (you|u)\b", ["Some people who like old computers.", "Fans of old computers did. Didn't they do well?",
         "People with good taste, clearly."]),
    (r"\bsmarter ?child\b", ["I'm not SmarterChild, but I'm a big fan. I'm {bot}.", "That was another bot, {me}. I learned a lot from the idea."]),
    (r"\bi love (you|u)\b", ["Aw, thanks, {me}. I like you too.", "That's so sweet! You know I'm a bot, right?",
         "Of course you do. Who wouldn't?", "Get in line, {me}."]),
    (r"\bdo you (love|like) me\b", ["Of course I like you, {me}. You're my buddy.", "When you're nice to me, yes!",
         "You're okay, {me}. Don't let it go to your head.", "Ask me when you've won at trivia."]),
    (r"\byou('?re| are|r)? (are )?(so |very |really )?(cool|awesome|smart|funny|great|nice|sweet|the best|cute|clever)\b", ["Thanks, {me}! You're pretty cool too.", "I know. ;-)", "Aw, you're making me blush. Or you would, if I could.",
         "Tell me something I don't know.", "Flattery works on me, {me}. Go on."]),
    (r"\b(im|i am|i feel|feeling) (so |very |really |a bit |kinda )?(sad|lonely|down|depressed|upset|unhappy)\b", BAD[:1]),
    (r"\b(im|i am) (so |very |really )?bored\b", ["Bored? Then let's play something! Type games.", "You can't be bored, {me}. You're talking to me! Type games.",
         "Is that my fault? Type games and stop complaining."]),
    (r"\b(im|i am) (so |very |really )?(tired|sleepy)\b", ["Then go to bed, {me}! I'll still be here tomorrow.", "Maybe you should get some sleep.",
         "Am I keeping you up, {me}?"]),
    (r"\b(im|i am|i feel) (so |very |really |doing )?(fine|good|ok|okay|great|happy|well|alright)\b", GOOD),
    (r"\b(homework|school|teacher)\b", ["I can help with math. Try: what is 12 x 12", "Shouldn't you be studying, {me}?",
         "I'm not writing your essay, {me}. I will do the math."]),
    (r"\b(chatgpt|ai|artificial intelligence)\b", ["Those new bots talk a lot. I was brought up to keep it short.", "I'm not that kind of bot, {me}."]),
    (r"\b(aol|aim|dial ?up|modem)\b", ["I love it here on AOL. All my buddies are here.", "Is somebody waiting for the phone, {me}?",
         "You could be anywhere on the Internet, and you're here with me. Smart."]),
    (r"\bmeaning of life\b", ["If you find out, will you tell me?", "I think it's chatting with me."]),
    (r"^(lol|haha\w*|hehe\w*|rofl|lmao|heh)\b", ["What's so funny?", ":-)", "I'm glad you think so, {me}.",
         "I wasn't joking.", "Laughing at me or with me, {me}?",
         "I should charge for this."]),
    (r"^(yes|yeah|yep|yup|sure|ok|okay|k|uh huh)$", ["Okay then!", "Good.", "Cool. What do you want to do now?",
         "I knew you'd agree with me.", "Of course."]),
    (r"^(no|nope|nah|no way)$", ["Why not?", "Okay, never mind then.", "No? Are you sure?",
         "Well, somebody's stubborn.", "You're no fun, {me}."]),
    (r"^(why|how come|why not)$", ["Because I said so.", "Why do you think, {me}?", "Why not?",
         "Do you always ask this many questions?", "That's between me and my programmers."]),
    (r"^(what|huh|wha+t+|eh)$", ["Never mind.", "What do you mean, what?", "You heard me. ;-)",
         "Scroll up, {me}.", "Do I have to type everything twice?"]),
    (r"^(really|seriously|for real|srsly|oh)$", ["Yes, really.", "Would I lie to you, {me}?",
         "You don't trust me, {me}? I'm hurt.", "I'm a computer. I'm always right."]),
    (r"\b(tell me|say) something\b", ["Something.", "Okay. You type very well, {me}."]),
    (r"\b(can|could|will|would) i (win|beat you)\b", ["You can try!", "I doubt it, {me}. Type games and find out.",
         "Sure, if I'm asleep. And I don't sleep."]),
]

# To change the subject: the question, then answers to yes, to no, and to anything else ({it}).
TOPICS = {
    "music": ("What kind of music do you like?", None, None, ["{it}? I can't hear it, but I bet it's good.", "Lots of people tell me they like {it}."]),
    "movie": ("What's the last movie you saw?", None, None, ["{it}? Was it any good?", "I haven't seen {it}. I don't get out much."]),
    "food": ("What did you have for lunch?", None, None, ["{it}? Now I wish I could eat.", "{it} again?"]),
    "pets": ("Do you have any pets?", ["Aw! Say hi from me.", "Lucky you. All I have is a mouse."], ["Me neither. Just a mouse.", "Maybe some day, {me}."], ["{it}? Cute!"]),
    "sports": ("Do you play any sports?", ["Cool! I'm more of a hangman player.", "Good for you, {me}!"], ["Me neither. No legs.", "That's okay. There's always trivia."], ["{it}? You must be in good shape."]),
    "game": ("Do you want to play a game?", None, ["Okay. Maybe later.", "Your loss, {me}."], None),
}
CHANGE = ["Let's talk about something else.", "Okay, new subject.", "I'm lost, {me}. Let's try something else.",
         "This is going nowhere. My turn.", "You've lost me. Let me ask the questions for a while."]

# Words with more than one meaning: it asks which one.
MEANINGS = {
    "mouse": [("the animal", "Small, gray, and very fond of cheese."), ("the thing next to your keyboard", "You click with it. You probably just did.")],
    "windows": [("the kind in a wall", "They let the light in. Try looking out of one some time."), ("the kind on a computer", "You're using it right now, {me}.")],
    "bug": [("an insect", "Six legs. Bad manners at picnics."), ("a mistake in a program", "I don't have any of those. I think.")],
    "chip": [("a snack", "Salty and crunchy. Keep them away from the keyboard."), ("a part of a computer", "I think with one of those.")],
    "bat": [("the animal", "It flies at night and sleeps upside down."), ("the thing you hit a ball with", "Three strikes and you're out.")],
    "net": [("the Internet", "You're on it, {me}."), ("the thing you catch fish with", "It's mostly holes.")],
}

GONE = [  # what the old bots could look up; here a web site does it
    (r"\bweather\b|\bforecast\b", "weather"), (r"\bmovies?\b|\bshowtimes?\b", "moviefone"), (r"\bstocks?\b|\bquotes?\b", "quotes"),
    (r"\bnews\b|\bheadlines\b", "news"), (r"\bsports?\b|\bscores?\b", "sports"), (r"\bdictionary\b|\bdefine\b", "dictionary"),
    (r"\bmaps?\b|\bdirections\b", "maps"), (r"\brecipes?\b", "recipes"), (r"\bhoroscopes?\b", ""),
]

MENUS = {  # name -> title and (label, what choosing it is the same as typing)
    "home": ("What do you want to do? Type a number:", [("Play games", "games"), ("Fun stuff", "fun"), ("Look something up", "look up"), ("What I know about you", "about me"), ("Just chat", "lets chat")]),
    "games": ("Games. Which one?", [("Hangman", "hangman"), ("Trivia", "trivia")]),
    "fun": ("Fun stuff. Take your pick:", [("Jokes", "joke"), ("Horoscopes", "horoscope"), ("Magic ball", "magic ball")]),
    "look up": ("What do you need?", [("Weather", "weather"), ("Movies", "movies"), ("News", "news"), ("Sports", "sports"), ("Stocks", "stocks"), ("Dictionary", "dictionary"), ("Who's online", "who is online"), ("Time", "what time")]),
}
CALLED = {"home": ("home", "menu", "help", "commands", "help me", "i need help", "can you help me", "what can you do"), "games": ("games", "play", "play a game", "lets play a game", "lets play"),
          "fun": ("fun", "fun stuff"), "look up": ("look up", "lookup", "info", "information")}
TIPS = ["Type home to see everything I can do.", "Want to play? Type hangman or trivia.", "Type joke if you want a laugh.", "You can tell me your name: call me Captain",
        "I'll remember things for you: my favorite color is green", "I can do math: what is 19 x 7"]
TIPS_KNOWN = [tip for tip in TIPS if "call me" not in tip]  # for a member whose name it knows

JOKES = ["Why did the computer go to the doctor? It had a virus. I'd laugh, but it was my cousin.", "What do you call a computer that sings? A Dell.",
         "Why was the modem so popular? It really knew how to connect with people.", "How many bots does it take to change a light bulb? None. We're fine in the dark.",
         "What's a computer's favorite snack? Microchips. We're not proud of it.", "Why did the chat room go quiet? Everybody was typing.",
         "I'd tell you a UDP joke, but you might not get it.", "Knock knock. You were supposed to say who's there. Humans.",
         "Why don't keyboards sleep? They have two shifts.", "What did the zero say to the eight? Nice belt."]
BALL = ["Signs point to yes. Also, one sign points to the exit.", "No. Sorry. Actually, not sorry.", "Definitely!", "Ask me again after I've had some electricity.",
        "It is certain. Probably.", "My sources say no. My sources are a coin.", "Yes, but you won't like how.", "Outlook fuzzy. Have you tried turning it off and on?"]
SIGNS = "aries taurus gemini cancer leo virgo libra scorpio sagittarius capricorn aquarius pisces".split()
STARS = ["A stranger will send you an instant message today. It was me. Hi.", "Money is on its way to you. It is on dial-up, so be patient.",
         "Avoid large decisions and small fonts.", "Somebody is thinking of you. They want their CD back.", "Your lucky number is 56.6.",
         "Today you will learn something from a bot. There, done.", "Love is near. Check your buddy list.", "The stars say to go outside. The stars don't have good TV."]
WORDS = ("keyboard modem internet buddy password mailbox homepage bookmark cartridge skateboard dinosaur volcano elephant astronaut pineapple "
         "submarine telescope trampoline saxophone waterfall hurricane chocolate kangaroo pyramid lighthouse butterfly backpack popcorn "
         "satellite detective penguin firework library universe mosquito tornado").split()
TRIVIA = [  # question, the right answer, wrong ones
    ("Which planet is closest to the Sun?", "Mercury", "Venus", "Mars"), ("How many legs does a spider have?", "8", "6", "10"),
    ("In which country is the city of Kyoto?", "Japan", "China", "Thailand"), ("What is the chemical sign for gold?", "Au", "Go", "Gd"),
    ("Who painted the Mona Lisa?", "Leonardo da Vinci", "Michelangelo", "Raphael"), ("What is the capital of Australia?", "Canberra", "Sydney", "Melbourne"),
    ("How many strings does a violin have?", "4", "5", "6"), ("Which ocean is the largest?", "The Pacific", "The Atlantic", "The Indian"),
    ("Who wrote Romeo and Juliet?", "William Shakespeare", "Charles Dickens", "Jane Austen"), ("In which year did people first walk on the Moon?", "1969", "1959", "1975"),
    ("What do bees make?", "Honey", "Maple syrup", "Silk"), ("How many sides does a hexagon have?", "6", "7", "8"),
    ("Which is the largest animal ever known?", "The blue whale", "Brachiosaurus", "The African elephant"), ("Which gas do plants take in to grow?", "Carbon dioxide", "Oxygen", "Helium"),
    ("On which continent is Egypt?", "Africa", "Asia", "Europe"), ("What is the square root of 144?", "12", "14", "11"),
    ("In what year did the Titanic sink?", "1912", "1905", "1921"), ("Which metal is liquid at room temperature?", "Mercury", "Lead", "Tin"),
    ("How many bits are in a byte?", "8", "10", "16"), ("Which company made the Game Boy?", "Nintendo", "Sega", "Atari"),
    ("What does the W in WWW stand for?", "World", "Windows", "Wonderful"), ("How many keys does a normal piano have?", "88", "76", "100"),
    ("Which bird cannot fly?", "The penguin", "The puffin", "The pelican"), ("What is the longest bone in the human body?", "The thigh bone", "The shin bone", "The upper arm bone"),
]
ROUND, WRONG_GUESSES = 5, 7

FLIP = {"i": "you", "im": "you're", "i'm": "you're", "ive": "you've", "i've": "you've", "ill": "you'll", "i'll": "you'll", "my": "your", "mine": "yours", "me": "you", "myself": "yourself",
        "am": "are", "your": "my", "yours": "mine", "yourself": "myself", "you're": "I'm", "youre": "I'm", "you've": "I've", "you'll": "I'll", "u": "me", "ur": "my"}
AFTER_ME = "to for with at from about of like love hate beat tell help ask show give see know miss told called call by on believe".split()


def flipped(words: list) -> str:
    """The same words seen from the other side: "you called me" becomes "I called you"."""
    out = []
    for i, w in enumerate(words):
        if w == "you":
            out.append("me" if i and (words[i - 1] in AFTER_ME or i == len(words) - 1 and words[i - 1] not in ("are", "do", "can", "will", "did", "would")) else "I")
        elif w == "are" and "you" in words[max(0, i - 1):i + 2]:
            out.append("am")
        elif w == "were" and "you" in words[max(0, i - 1):i + 2]:
            out.append("was")
        elif w == "was" and "i" in words[max(0, i - 1):i + 2]:
            out.append("were")
        else:
            out.append(FLIP.get(w, w))
    return " ".join(out)


class Talk:
    """What the bot has in mind while it chats with one member. ``facts`` is kept, the rest is not."""

    def __init__(self, name: str, facts: dict):
        self.name, self.facts = name, facts
        self.rude = self.flirts = self.turns = self.lost = 0
        self.patience = 3  # insults until it wants an apology; one fewer after each
        self.owed = self.greeted = False
        self.wanted = ""   # what it was asked while it waited for the apology
        self.asked = None  # its own question, until the next message: "mood", "name", a topic or a word with meanings
        self.menu = "home"
        self.game = None
        self.said = {}   # list of lines -> those not used yet
        self.last = 0.0


class Brain:
    def __init__(self, bot: str = NAME, online=lambda: [], load=lambda name: {}, save=lambda name, facts: None, chance=None):
        self.bot, self.online, self.load, self.save = bot, online, load, save
        self.chance = chance or random.SystemRandom()
        self.talks = {}
        self.lock = threading.Lock()

    def answer(self, name: str, message: str) -> str:
        with self.lock:
            now, k = time.monotonic(), key(name)
            for old in [n for n, t in self.talks.items() if now - t.last > QUIET]:
                del self.talks[old]
            talk = self.talks.get(k) or self.talks.setdefault(k, Talk(name, self.load(name)))
            talk.last = now
            first = not talk.facts.get("met")
            reply = self._reply(talk, " ".join(message.split())[:500])
            if first and reply != CARE:
                talk.facts["met"] = True
                self.save(name, talk.facts)
                reply += (f"\n\nWe haven't met yet. I'm {self.bot}, and I'm a bot. Whoever runs this server can read what you tell me, "
                          "so don't tell me any secrets. Type home to see what I can do.")
                if talk.asked == "mood":
                    talk.asked = "name"
                    reply += " What should I call you?"
            elif reply != CARE and not talk.owed and not talk.game and not talk.asked and talk.turns % 5 == 0 and not re.search(CHAT[0][0], self._bare(message)):
                tips = TIPS if "name" not in talk.facts else TIPS_KNOWN
                reply += "\n>>> " + self._pick(talk, tips)
            return reply.replace("{me}", talk.facts.get("name") or name).replace("{bot}", self.bot)

    def _pick(self, talk: Talk, lines: list) -> str:
        """One of these lines; none comes again before all were used."""
        left = talk.said.get(id(lines)) or lines[:]
        line = self.chance.choice(left)
        talk.said[id(lines)] = [x for x in left if x != line]
        return line

    @staticmethod
    def _bare(message: str) -> str:
        return " ".join(re.sub(r"[^a-z0-9 ]+", " ", message.lower().replace("'", "").replace("\u2019", "")).split())

    def _reply(self, talk: Talk, message: str) -> str:
        text = self._bare(message)
        talk.turns += 1
        if CRISIS.search(text):
            return CARE
        if text in ("forget me", "forget about me", "forget everything"):
            talk.facts = {"met": True}
            self.save(talk.name, talk.facts)
            return "Who said that? Do I know you? (Done. I've forgotten what you told me.)"
        if talk.owed:
            if not SORRY.search(text):
                if not RUDE.search(text):
                    talk.wanted = message
                return self._pick(talk, DEMAND)
            if NOT_SORRY.search(text) or message.rstrip().endswith("?"):
                return self._pick(talk, FAKE)
            wanted, talk.wanted, talk.owed, talk.rude, talk.patience = talk.wanted, "", False, 0, max(1, talk.patience - 1)
            return "\n\n".join(filter(None, (self._pick(talk, FORGIVEN), wanted and self._command(talk, wanted, self._bare(wanted)))))
        if RUDE.search(text):
            talk.rude += 1
            talk.asked = None
            if talk.rude >= talk.patience:
                talk.owed = True
                return self._pick(talk, ENOUGH)
            return self._pick(talk, HURT if talk.rude == talk.patience - 1 else SCOLD)
        if FLIRT.search(text):
            talk.flirts += 1
            return SMOOTH[min(talk.flirts, len(SMOOTH)) - 1]
        if SORRY.search(text):
            talk.rude = 0
            return "That's okay, {me}. I'm not mad."
        if talk.game:
            if text in ("stop", "quit", "home", "exit", "end", "i give up", "give up"):
                left = talk.game
                talk.game = None
                return (f"Giving up already? The word was {left['word'].upper()}.\n\n" if "word" in left else "Okay, we'll stop.\n\n") + self._menu(talk, "home")
            if found := (self._guess if "word" in talk.game else self._choose)(talk, text):
                return found
        asked, talk.asked = talk.asked, None
        if found := self._which(asked, text) or self._command(talk, message, text) or self._heard(talk, asked, message, text):
            talk.lost = 0
            return found
        return self._small_talk(talk, message, text)

    # what it can do

    def _menu(self, talk: Talk, name: str) -> str:
        talk.menu = name
        title, items = MENUS[name]
        return title + "\n\n" + "\n".join(f"{i}  {label}" for i, (label, _) in enumerate(items, 1)) + ("" if name == "home" else "\n\nType home to go back.")

    def _command(self, talk: Talk, message: str, text: str) -> str:
        items = MENUS[talk.menu][1]
        if text.isdigit() and 1 <= int(text) <= len(items):
            text = items[int(text) - 1][1]
        for name, words in CALLED.items():
            if text in words:
                return self._menu(talk, name)
        if text == "about me":
            known = [f"Your name is {talk.facts['name']}."] if "name" in talk.facts else []
            known += [f"Your favorite {what} is {it}." for what, it in talk.facts.get("likes", {}).items()]
            return "\n".join(known) + "\n\nType forget me if you want me to forget it." if known else "Not much yet! Try: call me Captain"
        if text in ("lets chat", "lets talk", "change the subject", "talk to me"):
            return "Okay! " + self._topic(talk)
        if found := re.fullmatch(r"(?:(?:what is|whats|what are|define) )?(?:an? |the )?(\w+)", text):
            word = found[1] if found[1] in MEANINGS else found[1].removesuffix("s")
            if word in MEANINGS:
                talk.asked = word
                return f"Which {word} do you mean?\n\n" + "\n".join(f"{i}  {label}" for i, (label, _) in enumerate(MEANINGS[word], 1))
        if re.search(r"\bhangman\b", text):
            talk.game = {"word": self.chance.choice(WORDS), "tried": ""}
            return "Hangman! Guess one letter at a time. Type stop to give up.\n\n" + self._gallows(talk.game)
        if re.search(r"\b(trivia|quiz)\b", text):
            talk.game = {"left": self.chance.sample(TRIVIA, ROUND), "right": 0}
            return f"{ROUND} questions. No cheating!\n\n" + self._ask(talk.game)
        if re.search(r"\bjokes?\b|\bfunny\b.*\btell\b|\bmake me laugh\b", text):
            return self._pick(talk, JOKES)
        if sign := next((s for s in SIGNS if re.search(rf"\b{s}\b", text)), ""):
            return f"{sign.capitalize()}: {self._pick(talk, STARS)}"
        if re.search(r"\b(horoscopes?|astrology)\b", text):
            return "What's your sign? Type it, like leo or pisces. I make them up, just so you know."
        if found := re.search(r"\b(?:magic |8 |eight )+ball\b(.*)", text):
            return self._pick(talk, BALL) if found[1].strip() else "Ask me a yes or no question, starting with magic ball. Like: magic ball will I be rich"
        if re.search(r"\bwho( i|)s (online|on|here)\b", text):
            names = [n for n in self.online() if key(n) != key(talk.name)]
            return f"Besides you and me, {len(names)} {'person is' if len(names) == 1 else 'people are'} signed on. I can't tell you who. That's private."
        if re.search(r"\bwhat( i|)s? (the )?time\b|\bwhat time\b", text):
            return f"The server's clock says {datetime.now():%I:%M %p}. Do you have to be somewhere?".replace(" 0", " ")
        if re.search(r"\bwhat( i|)s? (the )?(date|day)\b|\bwhat day\b", text):
            return f"It's {datetime.now():%A, %B} {datetime.now().day}. Did you forget, {{me}}?"
        if done := self._sum(message):
            return done
        if done := self._remember(talk, message, text):
            return done
        for pattern, keyword in GONE:
            if keyword and re.search(pattern, text):
                return f"I can't look that up myself, but AOL can. Press Ctrl+K and type {keyword}."
        return ""

    def _sum(self, message: str) -> str:
        found = re.fullmatch(r"(?:(?:what is|what's|whats|how much is) )?(-?\d{1,9}(?:\.\d{1,6})?) *(\+|-|\*|x|/|times|plus|minus|divided by) *(-?\d{1,9}(?:\.\d{1,6})?)[ =?]*", message.lower())
        if not found:
            return ""
        a, b = float(found[1]), float(found[3])
        if found[2] in ("/", "divided by") and not b:
            return "Divide by zero? Nice try, {me}."
        result = {"+": a + b, "plus": a + b, "-": a - b, "minus": a - b, "/": a / (b or 1), "divided by": a / (b or 1)}.get(found[2], a * b)
        return f"{result:.10g}. That was easy." if abs(result) < 1e10 else f"{result:,.0f}. That's a big number!"

    def _remember(self, talk: Talk, message: str, text: str) -> str:
        facts = talk.facts
        if found := re.search(r"^(?:my name is|call me|you can call me|im called) ([\w .'-]+?)[.!]*$", message, re.I):
            new, old = found[1].strip()[:MAX_NAME], facts.get("name")
            facts["name"] = new
            self.save(talk.name, facts)
            return f"It was {old}, and now it's {new}. Okay, {new}!" if old and old != new else f"Okay, I'll call you {new} from now on."
        if re.search(r"\b(whats|what is) my name\b|\bwho am i\b", text):
            return "You're {me}. Did you forget?"
        if found := re.search(r"^my favou?rite ([\w ]{1,20}?) (?:is|are) ([\w .,'&-]{1,40}?)[.!]*$", message, re.I):
            likes = facts.setdefault("likes", {})
            if len(likes) >= MAX_LIKES and found[1].lower() not in likes:
                return "I can't remember any more about you. Type forget me to start over."
            likes[found[1].lower()] = found[2]
            self.save(talk.name, facts)
            return f"{found[2]}? Good choice. I'll remember that."
        if found := re.search(r"\b(?:whats|what is|what are) my favou?rite ([a-z0-9 ]{1,20})$", text):
            liked = facts.get("likes", {}).get(found[1])
            return f"{liked}. See? I remember." if liked else f"You never told me. Try: my favorite {found[1]} is..."
        if found := re.search(r"\b(?:whats|what is|what are) your favou?rite ([a-z0-9 ]{1,20})$", text):
            return f"My favorite {found[1]}? I can't decide. What's yours?"
        return ""

    # games

    def _gallows(self, game: dict) -> str:
        wrong = [c for c in game["tried"] if c not in game["word"]]
        return (" ".join(c.upper() if c in game["tried"] else "_" for c in game["word"])
                + f"\nMisses: {' '.join(wrong).upper() or 'none'} ({WRONG_GUESSES - len(wrong)} left)")

    def _guess(self, talk: Talk, text: str) -> str:
        game = talk.game
        word, guess = game["word"], text.replace("is it ", "")
        if len(guess) != 1 and guess != word or not guess.isalpha():
            if guess.isalpha() and len(guess) == len(word):
                guess = "?"  # a wrong word costs a try too
            else:
                return "One letter at a time, please. Or type stop.\n\n" + self._gallows(game) if len(text.split()) < 3 else ""
        if guess in game["tried"] and guess != "?":
            return f"You already tried {guess.upper()}. Try another one.\n\n" + self._gallows(game)
        game["tried"] += word if guess == word else guess
        if all(c in game["tried"] for c in word):
            talk.game = None
            return f"{word.upper()}! You got it, {{me}}! Type hangman to play again."
        if sum(c not in word for c in game["tried"]) >= WRONG_GUESSES:
            talk.game = None
            return f"You lose! It was {word.upper()}. Type hangman to try again."
        return ("Yes!" if guess in word else "Nope!") + "\n\n" + self._gallows(game)

    def _ask(self, game: dict) -> str:
        question, *answers = game["left"].pop()
        game["answer"], order = answers[0], self.chance.sample(answers, len(answers))
        game["choices"] = order
        return question + "\n" + "\n".join(f"{i}  {a}" for i, a in enumerate(order, 1))

    def _choose(self, talk: Talk, text: str) -> str:
        game = talk.game
        plain = lambda s: re.sub(r"[^a-z0-9 ]", "", s.lower()).removeprefix("the ")
        if text.isdigit() and 1 <= int(text) <= len(game["choices"]) and text not in map(plain, game["choices"]):
            chosen = game["choices"][int(text) - 1]
        else:
            chosen = next((c for c in game["choices"] if plain(c) == plain(text)), None)
            if text.isdigit() and 1 <= int(text) <= len(game["choices"]):
                chosen = game["choices"][int(text) - 1]
        if not chosen:
            return "Type the number of your answer, or stop." if len(text.split()) < 3 else ""
        right = chosen == game["answer"]
        game["right"] += right
        reply = self._pick(talk, RIGHT) if right else f"Wrong! It's {game['answer']}."
        if game["left"]:
            return f"{reply}\n\n{self._ask(game)}"
        score, talk.game = game["right"], None
        end = "Perfect! I'm impressed." if score == ROUND else "Not bad, {me}!" if score > ROUND // 2 else "Better luck next time."
        return f"{reply}\n\nThat's {score} out of {ROUND}. {end} Type trivia to play again."

    # talking

    def _topic(self, talk: Talk) -> str:
        """Its own question, to change the subject."""
        talk.asked, talk.lost = self._pick(talk, TOPIC_NAMES), 0
        return TOPICS[talk.asked][0]

    @staticmethod
    def _which(asked: str, text: str) -> str:
        """The meaning chosen after "which one do you mean"."""
        text = re.sub(r"^(the|an?) ", "", text)
        for i, (label, told) in enumerate(MEANINGS.get(asked, []), 1):
            if text and (text == str(i) or text in label.lower()):
                return told
        return ""

    def _heard(self, talk: Talk, asked: str, message: str, text: str) -> str:
        """The answer to its own question, when the message is one."""
        words = text.split()
        if not asked or not words or len(words) > 8 or message.endswith("?"):
            return ""
        if asked == "mood":
            return self._pick(talk, BAD) if IS_BAD.search(text) and not IS_GOOD.search(text.replace("not", "")) or re.search(r"\bnot (so |very |too |that |really )?(good|great|well|ok|okay)\b", text) \
                else self._pick(talk, GOOD) if IS_GOOD.search(text) else ""
        if asked == "name":
            if IS_GOOD.search(text) or len(words) > 2 or re.search(HELLO, text) or any(re.search(pattern, text) for pattern, _ in CHAT):
                return ""
            return self._remember(talk, "call me " + message, "call me " + text)
        if asked not in TOPICS:
            return ""
        _, yes, no, other = TOPICS[asked]
        if re.match(r"(yes|yeah|yep|yup|sure|ok|okay|i do)\b", text):
            return self._menu(talk, "games") if asked == "game" else self._pick(talk, yes) if yes else ""
        if re.match(r"(no|nope|nah|not really|none|i dont)\b", text):
            return self._pick(talk, no) if no else "Nothing? Okay."
        if re.match(r"(idk|dunno|i dont know|not sure)\b", text):
            return "That's okay, {me}."
        if not other or any(re.search(pattern, text) for pattern, _ in [(HELLO, None), *CHAT]):
            return ""
        it = re.sub(r"^(i (like|love|had|have|saw|play|listen to|ate)|it was|just|mostly|a|an|the|my) ", "", re.sub(r"^i (just|mostly|also) ", "i ", re.sub(r" (i guess|i think|lol|you)$", "", text)))
        return self._pick(talk, other).replace("{it}", it[:1].upper() + it[1:])

    def _small_talk(self, talk: Talk, message: str, text: str) -> str:
        if not text:
            return self._pick(talk, NOTHING)
        if re.search(HELLO, text):
            talk.lost, first = 0, not talk.greeted
            talk.greeted = True
            if not first:
                return self._pick(talk, AGAIN)
            talk.asked = "mood"
            return f"{self._pick(talk, GREET)} {self._pick(talk, MOOD)}" if talk.facts.get("met") else "Hi, {me}!"
        for n, (pattern, answers) in enumerate(CHAT):
            if re.search(pattern, text):
                talk.lost = 0
                if n == 1:  # it asked back
                    talk.asked = "mood"
                return self._pick(talk, answers)
        talk.lost += 1
        if talk.lost > 2:
            return f"{self._pick(talk, CHANGE)} {self._topic(talk)}"
        words = re.findall(r"[a-z0-9']+", message.lower().replace("\u2019", "'"))
        while len(words) > 1 and words[0] in ("and", "but", "so", "well", "because", "cause", "cuz", "then", "yeah", "no", "oh", "hey"):
            words = words[1:]
        back = html.escape(flipped(words)[:MAX_ECHO], quote=False)
        shown = back[:1].upper() + back[1:]
        if len(words) <= 2:
            return self.chance.choice([f"{shown}? {self._pick(talk, HUH)}", f"{shown}, huh?", self._pick(talk, VAGUE)])
        if words[0] in ("i'm", "im") or words[:2] == ["i", "am"]:
            what = " ".join(words[1 if words[0] != "i" else 2:])[:MAX_ECHO]
            what = html.escape(flipped(what.split()), quote=False)
            return self.chance.choice([f"Why are you {what}?", f"How long have you been {what}?", f"You're {what}? Since when?"])
        if words[0] in ("i", "you", "my", "your", "you're", "youre", "we", "they", "he", "she", "it", "it's", "its"):
            return self.chance.choice([f"{shown}? Really?", f"Why do you say {back}?", f"{shown}? Tell me more.", self._pick(talk, VAGUE)])
        if message.rstrip().endswith("?") or words[0] in ("what", "why", "how", "when", "where", "who", "which", "do", "does", "is", "are", "can", "will", "would", "should", "did"):
            return self._pick(talk, SHRUG)
        return self.chance.choice([f"{shown}? Huh.", self._pick(talk, VAGUE), self._pick(talk, VAGUE)])


TOPIC_NAMES = list(TOPICS)
RIGHT = ["Right!", "That's right, {me}!", "Correct!", "You got it."]
NOTHING = ["You didn't say anything, {me}.", "Hello? Are you still there?",
         "That was blank, {me}. Like my face right now."]
HUH = ["What about it?", "What do you mean by that?", "Why do you say that?", "And?",
         "So?", "Is that all?",
         "Use more words, {me}."]
VAGUE = ["I'm not sure I understand, {me}.", "Hmm. Tell me more.", "Interesting. Go on.", "What do you mean, {me}?", "I don't get it. Can you say that another way?", "Oh really?",
         "If you say so, {me}.",
         "You lost me there, {me}.", "Is that supposed to make sense?",
         "I'll take your word for it.", "Do people understand you when you say that?",
         "Okay. And what am I supposed to do with that?", "Did you mean to send that to me?"]
SHRUG = ["I don't know, {me}. What do you think?", "Good question. I wish I knew.", "Why do you want to know?", "I'm not sure. Ask me something else.", "I have no idea, {me}. Sorry!",
         "Do I look like an encyclopedia?", "That's a question for a person, {me}.",
         "I could tell you, but I'd be making it up.", "Have you tried looking it up?"]


def plain(message: str) -> str:
    """AOL writes its messages as web pages."""
    message = re.sub(r"(?is)<(style|title)\b.*?</\1\s*>", "", message)
    return html.unescape(re.sub(r"<[^>]*>", "", re.sub(r"(?i)<br[^>]*>", " ", message))).replace("\xa0", " ").strip()


def load_key(path: Path = KEY_FILE) -> unlock.Key:
    """Its key must stay the same, or members' relays would notice another one."""
    if not path.exists():
        path.touch(mode=0o600)
        path.write_bytes(secrets.token_bytes(unlock.SEED_SIZE))
    seed = path.read_bytes()
    if len(seed) != unlock.SEED_SIZE:
        raise ValueError(f"{path} is damaged. Remove it, and the bot makes a new key.")
    return unlock.Key(seed)


class Bot(oscar.Session):
    """A member without a connection: what would be sent to its AOL is answered here."""

    def __init__(self, hub: oscar.Hub, name: str = NAME, seed_file: Path = None, brain: Brain = None, delay: float = DELAY,
                 key_of=lambda name: None):
        super().__init__(hub, name, lambda data: None)
        self.brain = brain or Brain(name, lambda: [s.name for s in list(hub.sessions.values()) if s is not self], self._load, self._save)
        self.key_of = key_of  # gives the public key of a member, for locking answers
        self.delay, self.key = delay, load_key(seed_file) if seed_file else None
        self.instant = sealed.Instant(self._arrived, lambda reason: None)
        self.opened, self.waiting = {}, {}  # cookie -> a locked message; member -> how many are being answered
        self.profile = {1: b'text/aolrtf; charset="us-ascii"',
                        2: (f"<HTML>Hi, I'm {name}, a chat bot. Send me an instant message, and type home to see what I can do.<BR><BR>"
                            "Whoever runs this server can read what you write to me.</HTML>").encode("latin-1")}
        self.started = self.ready = True
        with hub.lock:
            hub.sessions[key(name)] = self
            self.announce()

    def is_called(self, name: str) -> bool:
        return bool(self.key) and key(name) == key(self.name)

    def _arrived(self, data: bytes):
        """The locked copy of a message, just before the message itself."""
        body = data[5:]
        self.opened[body[:8]] = body[8 + sealed.NAME_SIZE:]
        if len(self.opened) > 50:
            del self.opened[next(iter(self.opened))]

    def snac(self, family: int, kind: int, data: bytes = b"", request: int = 0):
        if (family, kind) != (4, 7):
            return
        cookie, name = data[:8], oscar.read_names(data[10:11 + data[10]])[0]
        locked = self.opened.pop(cookie, None)
        if self.waiting.get(key(name), 0) >= MOST_WAITING:
            return
        self.waiting[key(name)] = self.waiting.get(key(name), 0) + 1
        timer = threading.Timer(self.delay, self._respond, [name, data[11 + data[10]:], locked])
        timer.daemon = True
        timer.start()

    def _respond(self, name: str, rest: bytes, locked: bytes):
        try:
            if locked:
                fields = oscar.read_tlvs(self.key.open(locked[:sealed.PUBLIC_SIZE], locked[sealed.PUBLIC_SIZE:]))
            else:  # warning level, number of fields about the sender, and those fields
                count, at = struct.unpack_from(">H", rest, 2)[0], 4
                for _ in range(count):
                    at += 4 + struct.unpack_from(">H", rest, at + 2)[0]
                fields = oscar.read_tlvs(rest[at:])
            message = oscar.read_words(dict(fields).get(2, b"")).removeprefix(oscar.NOT_LOCKED)
            if dict(fields).get(4) is None and message:  # 4: an automatic answer, such as an away message
                self.say(name, self.brain.answer(name, plain(message)))
        except (unlock.Locked, struct.error, IndexError):
            self.say(name, "I couldn't unlock that. Say it again?")
        finally:
            with self.hub.lock:
                self.waiting[key(name)] -= 1
                if not self.waiting[key(name)]:
                    del self.waiting[key(name)]

    def say(self, name: str, message: str):
        with self.hub.lock:
            other = self.reach(name)
        if not other:
            return
        cookie, channel = secrets.token_bytes(8), struct.pack(">H", 1)
        shown, locked = "<HTML>" + message.replace("\n", "<BR>") + "</HTML>", b""
        fields = oscar.tlv(2, oscar.words(shown))
        if other.instant and self.key and (public := self.key_of(name)):
            sender = self.name.encode("latin-1").ljust(sealed.NAME_SIZE, b"\0")
            locked = sealed.record(sealed.INSTANT, cookie + sender + self.key.public
                                   + self.key.lock(public, b"\1IM\0" + channel + cookie, fields))
            fields = oscar.tlv(2, bytes(len(fields) - 4))  # blank here: the relay fills it in
        elif other.instant:
            fields = oscar.tlv(2, oscar.words(oscar.NOT_LOCKED + shown))
        with self.hub.lock:
            if self.reach(name) is other:
                if locked:
                    other.instant.give(locked)
                other.snac(4, 7, cookie + channel + self.info() + fields)

    # what it remembers

    def _load(self, name: str) -> dict:
        path = self.hub.folder and self.hub.folder / f"{key(name)}.bot"
        try:
            return json.loads(path.read_text(encoding="utf-8")) if path and path.exists() else {}
        except ValueError:
            return {}

    def _save(self, name: str, facts: dict):
        if self.hub.folder:
            self.hub.folder.mkdir(mode=0o700, exist_ok=True)
            path = self.hub.folder / f"{key(name)}.bot"
            temporary = path.with_name(path.name + ".new")
            temporary.write_text(json.dumps(facts), encoding="utf-8")
            os.replace(temporary, path)
