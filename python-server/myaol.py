"""My AOL: a page of the member's own, with mail, buddies, news and favorite keywords (kept in favorites.json)."""
import html
import json
import os
import threading
from pathlib import Path

import pages
import sites
from accounts import key
from oscar import MOST_WRITTEN

FILE = Path(__file__).with_name("favorites.json")
MOST = 30


class Favorites:
    def __init__(self, path: Path = None):
        self.path, self.lock = path, threading.Lock()  # without a path they are kept in memory only
        self.kept = {}

    def _load(self) -> dict:
        """From the file every time, because accounts.py changes it too."""
        if self.path:
            self.kept = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}
        return self.kept

    def _save(self):
        if self.path:
            temporary = self.path.with_name(self.path.name + ".new")
            temporary.touch(mode=0o600)
            temporary.write_text(json.dumps(self.kept), encoding="utf-8")
            os.replace(temporary, self.path)

    def get(self, name: str) -> list:
        return self._load().get(key(name), [])

    def keeps(self, name: str) -> bool:
        return key(name) in self._load()

    def forget(self, name: str):
        with self.lock:
            self._load().pop(key(name), None)
            self._save()

    def change(self, name: str, keyword: str, add: bool):
        keyword = sites.key(keyword)
        with self.lock:
            now = [k for k in self.get(name) if k != keyword]
            if add and keyword in sites.directory.load().sites and len(now) < MOST:
                now.append(keyword)
            self.kept[key(name)] = now
            self._save()


class Me:
    """What the web pages know about the member who asks for them."""

    def __init__(self, name: str, kids: bool, post, hub, favorites: Favorites, boards=None):
        self.boards = boards  # boards.Boards
        self.name, self.kids, self.post, self.hub, self.favorites = name, kids, post, hub, favorites

    def profile(self, query: dict, own: bool) -> bytes:
        """The form for what others see when they choose this member in a chat room."""
        saved = ""
        if own and "text" in query:
            self.hub.write(self.name, query["text"][0])
            saved = "<p><b>Your profile was saved.</b></p>"
        return sites.page("My Profile", f"{saved}<p>Up to {MOST_WRITTEN} characters. Others see them when they double-click your name in a chat room, and can find you by them in the Member Directory. The owner of the server can read them too, "
                                        "so leave out your address and phone number.</p>"
                                        f'<form action="profile"><textarea name="text" rows="8" cols="50">{html.escape(self.hub.written(self.name))}</textarea>'
                                        '<br><br><input type="submit" value="Save"></form>')

    def my_aol(self, query: dict, own: bool) -> bytes:
        """``own`` is False for requests that another web site caused; those change nothing."""
        for action in ("add", "remove"):
            if own and query.get(action):
                self.favorites.change(self.name, query[action][0][:60], action == "add")
        found = sites.directory.load().sites
        mail = "You have new mail." if self.post.unread(self.name) else "No new mail."
        buddies = ", ".join(html.escape(n) for n in self.hub.online(self.name)) or "None of your buddies are online."
        news = "".join(f"<li>{html.escape(pages.title_of(k))}" for k in pages.stories())
        links = "".join(f'<li>{sites.link(found[k].address, found[k].title)} <font size="1">({sites.link("myaol?remove=" + k, "remove")})</font>'
                        for k in self.favorites.get(self.name) if k in found) or "<li>Nothing yet. Add a keyword below, for example nick."
        return sites.page("My AOL", f"<p>Hello, <b>{html.escape(self.name)}</b>!</p><p><b>Mail:</b> {mail}</p><p><b>Buddies online:</b> {buddies}</p>"
                                    f"<p><b>AOL News</b> (keyword: news)</p><ul>{news}</ul><p><b>My favorites</b></p><ul>{links}</ul>"
                                    '<form action="myaol">Keyword: <input name="add" size="20"> <input type="submit" value="Add"></form>'
                                    f'<hr size="1">{sites.link("keywords", "All keywords")}')
