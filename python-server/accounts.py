"""Screen names and passwords, kept in accounts.json.

    python accounts.py add NAME        create an account (asks for a password), with a first mail from welcomemail.txt
    python accounts.py password NAME   change a password
    python accounts.py remove NAME     also erases the member's mailbox, buddy list, profile, favorites, calendar and messages on the boards
    python accounts.py limit NAME kids  for a child: only the sites for kids, no chat rooms or message boards, no mail from the internet
    python accounts.py limit NAME teen  only chat rooms of the server, such as the Lobby, not those of members
    python accounts.py limit NAME none  remove the limit
    python accounts.py list

Changes take effect at the next sign-on; the server does not need a restart. Only
salted scrypt hashes are stored, never the passwords.
"""
import argparse
import contextlib
import getpass
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

FILE = Path(__file__).with_name("accounts.json")
WELCOME = Path(__file__).with_name("welcomemail.txt")  # the first mail of a new member: subject, then text. Empty or gone = none
NAME = re.compile(r"[A-Za-z][A-Za-z0-9 ]{2,15}")
RESERVED = {"newuser", "guest", "existingmember", "neuesmitglied", "bereitsmitglied", "gast", "aol", "cleverkid", "onlinehost"}  # names AOL itself sends, the one that signs return receipts, bot.py, and who speaks for the server in chat rooms
OFFICIAL = ("aol", "admin", "onlinehost", "server")  # those who choose their own name cannot start it with these
LIMITS = ("kids", "teen")
MIN_PASSWORD, MAX_PASSWORD = 6, 16  # the password box in AOL holds 16
PATIENCE = 5  # seconds to wait for another program that changes the accounts
MAX_FAILURES, WINDOW = 10, 15 * 60  # per screen name; WINDOW in seconds


def key(name: str) -> str:
    """Capitals and spaces in a screen name do not matter."""
    return name.replace(" ", "").lower()


TURNS = threading.BoundedSemaphore(2)  # each check takes 16 MB, and many at once would use up a small server's memory


def _hash(password: str, salt: bytes) -> str:
    with TURNS:
        return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def _patiently(act):
    """On Windows a file cannot be replaced while it is read, or read while it is replaced."""
    for _ in range(100):
        try:
            return act()
        except PermissionError:
            time.sleep(0.02)
    return act()


class Accounts:
    def __init__(self, path: Path = FILE):
        self.path = path
        self.lock, self.changes = threading.Lock(), threading.Lock()
        self.failures = {}  # key -> times of recent wrong passwords

    def load(self) -> dict:
        try:
            return json.loads(_patiently(lambda: self.path.read_text(encoding="utf-8")))
        except FileNotFoundError:
            return {}

    def _save(self, data: dict):
        temporary = self.path.with_name(self.path.name + ".new")
        temporary.touch(mode=0o600)
        temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
        _patiently(lambda: os.replace(temporary, self.path))

    @contextlib.contextmanager
    def _changing(self):
        """One change at a time: accounts.py and the server may both be at it."""
        mark, end = self.path.with_name(self.path.name + ".lock"), time.time() + PATIENCE
        with self.changes:
            while True:
                try:
                    os.close(os.open(mark, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
                    break
                except (FileExistsError, PermissionError):  # Windows says the second while the file is being deleted
                    if time.time() > end:
                        raise ValueError(f"{self.path.name} is being changed by another program. If not, delete {mark.name}") from None
                    time.sleep(0.02)
            try:
                yield
            finally:
                _patiently(lambda: mark.unlink(missing_ok=True))

    def set(self, name: str, password: str, new: bool):
        """Create an account, or change its password. Raises ValueError with the reason."""
        name = " ".join(name.split())
        if new and (not NAME.fullmatch(name) or key(name) in RESERVED):
            raise ValueError("a screen name is 3 to 16 letters, numbers or spaces, starting with a letter")
        if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD or not password.isascii() or password != password.strip():
            raise ValueError(f"a password is {MIN_PASSWORD} to {MAX_PASSWORD} plain characters, no space at either end")
        self._known(name, not new, self.load())  # before the slow part
        salt = secrets.token_bytes(16)
        digest = _hash(password, salt)
        with self._changing():
            data = self.load()
            self._known(name, not new, data)
            shown = name if new else data[key(name)]["name"]
            data[key(name)] = {**data.get(key(name), {}), "name": shown, "salt": salt.hex(), "hash": digest}
            self._save(data)

    def _known(self, name: str, expected: bool, data: dict):
        if (key(name) in data) != expected:
            raise ValueError(f"there is no account named {name}" if expected else f"{name} already exists")

    def limit(self, name: str, limit: str):
        """``limit`` is one of LIMITS, or "" for none."""
        with self._changing():
            data = self.load()
            self._known(name, True, data)
            data[key(name)].pop("limit", None)
            if limit:
                data[key(name)]["limit"] = limit
            self._save(data)

    def remove(self, name: str):
        with self._changing():
            data = self.load()
            self._known(name, True, data)
            del data[key(name)]
            self._save(data)

    def check(self, name: str, password: str):
        """Return the screen name if the password is right, else None.

        After MAX_FAILURES wrong tries a name is refused for a while, even with the
        right password.
        """
        now, k = time.monotonic(), key(name)
        account = self.load().get(k)
        if account:
            with self.lock:
                recent = [t for t in self.failures.get(k, []) if now - t < WINDOW]
                if len(recent) >= MAX_FAILURES:
                    return None
                # counted before the slow hash, so parallel guesses cannot slip past the limit
                self.failures[k] = recent + [now]
        salt = bytes.fromhex(account["salt"]) if account else bytes(16)
        digest = _hash(password, salt)  # also for unknown names, so timing does not reveal them
        if not account or not hmac.compare_digest(digest, account["hash"]):
            return None
        with self.lock:
            self.failures.pop(k, None)
        return account["name"]


class SignUp:
    """Lets people create an account in AOL, unless the owner of the server turns it off (server.py --no-sign-up)."""
    DAY, PER_ADDRESS, PER_DAY = 24 * 60 * 60, 3, 50  # accounts in a day: for one internet address, and for all
    WRONG_CODES = 10  # for one address in a day

    def __init__(self, code: str = ""):
        self.code, self.lock = code, threading.Lock()
        self.made, self.wrong = [], []  # (when, address)

    def _count(self, what: list, address: str = None) -> int:
        what[:] = [one for one in what if time.monotonic() - one[0] < self.DAY]
        return sum(address in (None, one[1]) for one in what)

    def create(self, members: Accounts, stores: list, address: str, name: str, password: str, again: str, code: str = "") -> str:
        """Returns the screen name. Raises ValueError with the reason. ``stores``: what else is kept under a screen name."""
        name = " ".join(name.split())
        with self.lock:
            if self.code:
                if self._count(self.wrong, address) >= self.WRONG_CODES:
                    raise ValueError("too many wrong invitation codes. Please try again tomorrow")
                if not hmac.compare_digest(code.strip().lower().encode(), self.code.strip().lower().encode()):
                    self.wrong.append((time.monotonic(), address))
                    raise ValueError("that invitation code is not right. Ask the person who runs this server for it")
            if password != again:
                raise ValueError("the passwords do not match")
            if self._count(self.made, address) >= self.PER_ADDRESS or self._count(self.made) >= self.PER_DAY:
                raise ValueError("no more screen names can be created today. Please try again tomorrow")
            if key(name).startswith(OFFICIAL) or any(store.keeps(name) for store in stores):
                raise ValueError(f"{name} already exists")  # or something of an earlier member of that name is still here
            members.set(name, password, new=True)  # one after the other: this also keeps two from taking the last place
            self.made.append((time.monotonic(), address))
        return name


def stores(args) -> list:
    """What else is kept under a screen name. Each has ``keeps(name)`` and ``forget(name)``."""
    import boards  # these import this file
    import mail
    import myaol
    import oscar
    return [oscar.Hub(args.buddies), myaol.Favorites(args.favorites), *([mail.Mail(args.mail)] if args.mail.exists() else []),
            *([boards.Boards(args.boards)] if args.boards.exists() else [])]


def welcome(name: str, post):
    """Put the first mail into the mailbox of a new member, so AOL says "You've Got Mail". ``post`` is a mail.Mail."""
    subject, _, text = (WELCOME.read_text(encoding="utf-8") if WELCOME.exists() else "").strip().partition("\n")
    if subject:
        body = html.escape(text.strip().replace("{name}", name), quote=False).replace("\n", "<BR>")
        post.deliver(name, "AOL", subject.strip(), body.encode("latin-1", "xmlcharrefreplace"))


def main():
    parser = argparse.ArgumentParser(description="Manage screen names.")
    parser.add_argument("action", choices=["add", "password", "remove", "limit", "list"])
    parser.add_argument("name", nargs="?")
    parser.add_argument("limit", nargs="?", choices=[*LIMITS, "none"])
    parser.add_argument("--file", type=Path, default=FILE)
    for name, default in (("buddies", "buddies"), ("mail", "mail.db"), ("favorites", "favorites.json"), ("boards", "boards.db")):
        parser.add_argument("--" + name, type=Path, default=FILE.with_name(default), help="needed if the server uses another place")
    parser.add_argument("--yes", action="store_true", help="remove without asking")
    args = parser.parse_args()
    accounts = Accounts(args.file)
    if args.action == "list":
        print("\n".join(a["name"] + (f" ({a['limit']})" if a.get("limit") else "") for a in accounts.load().values()) or "no accounts yet")
        return
    if not args.name:
        parser.error("give a screen name")
    try:
        if args.action == "remove":
            kept, known = [s for s in stores(args) if s.keeps(args.name)], key(args.name) in accounts.load()
            if not kept and not known:
                raise ValueError(f"there is no account named {args.name}")
            if not args.yes:
                print(f"This erases {args.name} with mailbox, buddy list, profile, favorites, calendar and messages on the boards. It cannot be undone.\n"
                      "Mail in other people's mailboxes stays. The member should not be signed on now.")
                if key(input("Type the screen name again to go on: ")) != key(args.name):
                    raise ValueError("nothing was removed")
            if known:
                accounts.remove(args.name)
            for store in kept:
                store.forget(args.name)
        elif args.action == "limit":
            if not args.limit:
                raise ValueError("say kids, teen or none")
            accounts.limit(args.name, args.limit if args.limit in LIMITS else "")
        else:
            if args.action == "add" and key(args.name) not in accounts.load() and any(s.keeps(args.name) for s in stores(args)):
                raise ValueError(f"mail, lists or messages of an earlier {args.name} are still here. To erase them: python accounts.py remove \"{args.name}\"")
            password = getpass.getpass("Password: ")
            if password != getpass.getpass("Again: "):
                raise ValueError("the passwords do not match")
            accounts.set(args.name, password, new=args.action == "add")
            if args.action == "add":
                import mail  # it imports this file
                welcome(accounts.load()[key(args.name)]["name"], mail.Mail(args.mail))
    except ValueError as error:
        raise SystemExit(f"error: {error}")
    print("done")


if __name__ == "__main__":
    main()
