"""Pages of the member's own: My AOL, with mail, buddies, news and favorite keywords; the calendar; the profile; Mail Controls.

Favorites and calendars are kept in favorites.json."""
import calendar
import datetime
import html
import json
import os
import threading
import zlib
from pathlib import Path
from urllib.parse import urlencode

import boards
import pages
import sites
from accounts import key
from oscar import MOST_WRITTEN

FILE = Path(__file__).with_name("favorites.json")
MOST = 30
MOST_DATES, MAX_DATE_TEXT = 200, 80
DATES = "dates:"  # in front of a member's key, for the calendar
YEARS = range(1990, 2100)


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
        kept = self._load()
        return key(name) in kept or DATES + key(name) in kept

    def forget(self, name: str):
        with self.lock:
            self._load()
            for k in (key(name), DATES + key(name)):
                self.kept.pop(k, None)
            self._save()

    def change(self, name: str, keyword: str, add: bool):
        keyword = sites.key(keyword)
        with self.lock:
            now = [k for k in self.get(name) if k != keyword]
            if add and keyword in sites.directory.load().sites and len(now) < MOST:
                now.append(keyword)
            self.kept[key(name)] = now
            self._save()


    def dates(self, name: str) -> list:
        """The calendar, as [date, text, every year] with the date as 2001-12-25."""
        return self._load().get(DATES + key(name), [])

    def change_date(self, name: str, entry: list, add: bool):
        with self.lock:
            now = [e for e in self.dates(name) if e != entry]
            if add and len(now) < MOST_DATES:
                now.append(entry)
            self.kept[DATES + key(name)] = sorted(now)
            self._save()


def date_of(text: str):
    """A date from a form, as 2001-12-25 or 12/25/2001. None if it is not one."""
    for form in ("%Y-%m-%d", "%m/%d/%Y"):
        try:
            found = datetime.datetime.strptime(text.strip(), form).date()
            return found if found.year in YEARS else None
        except ValueError:
            pass


def falls_on(entry: list, day: datetime.date) -> bool:
    date, _, yearly = entry
    first = datetime.date.fromisoformat(date)
    if first == day or not yearly or day < first:
        return first == day
    leap = (first.month, first.day) == (2, 29) and not calendar.isleap(day.year)
    return (day.month, day.day) == ((2, 28) if leap else (first.month, first.day))


def shown(day: datetime.date) -> str:
    return f"{day:%B} {day.day}, {day.year}"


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

    def soon(self, days: int) -> list:
        """(when, text) of what is in the calendar from today until ``days`` later."""
        today, entries = datetime.date.today(), self.favorites.dates(self.name)
        found = [(today + datetime.timedelta(n), e[1]) for n in range(days + 1) for e in entries if falls_on(e, today + datetime.timedelta(n))]
        return [({0: "Today", 1: "Tomorrow"}.get((day - today).days, shown(day)), text) for day, text in found]

    def calendar(self, query: dict, own: bool) -> bytes:
        given = lambda name: query.get(name, [""])[0]
        today, note = datetime.date.today(), ""
        day = date_of(given("date"))
        entry = [day.isoformat() if day else "", " ".join(given("text").split())[:MAX_DATE_TEXT], bool(given("yearly"))]
        if own and given("do") == "Add":
            full = len(self.favorites.dates(self.name)) >= MOST_DATES
            note = ("Your calendar is full. Remove something first." if full else "Type a date such as 12/25/2001." if not day
                    else "Type what the date is for." if not entry[1] else "")
            if not note:
                self.favorites.change_date(self.name, entry, True)
                note = f"Added on {shown(day)}."
        elif own and given("do") == "remove" and day:
            self.favorites.change_date(self.name, entry, False)
        first = (date_of(given("month") + "-01") or day or today).replace(day=1)
        entries = self.favorites.dates(self.name)
        rows = "".join(f"<th>{name}</th>" for name in ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"))
        for week in calendar.Calendar(6).monthdatescalendar(first.year, first.month):
            rows += "<tr>"
            for d in week:
                if d.month != first.month:
                    rows += "<td>&nbsp;</td>"
                    continue
                what = "".join(f'<br><font size="1">{html.escape(e[1])}</font>' for e in entries if falls_on(e, d))
                rows += (f'<td valign="top" width="14%" height="42"{" bgcolor=#ffffcc" if d == today else ""}>'
                         f'<font size="2">{sites.link(f"calendar?date={d}", str(d.day)) if d.year in YEARS else d.day}{what}</font></td>')
            rows += "</tr>"
        turn = lambda m, text: sites.link(f"calendar?month={m:%Y-%m}", text) if m.year in YEARS else ""
        months = f'{turn(first - datetime.timedelta(1), "Previous")} | {turn(today, "Today")} | {turn(first + datetime.timedelta(31), "Next")}'
        coming = "".join(f"<li>{when}: {html.escape(text)}" for when, text in self.soon(14)) or "<li>Nothing."
        everything = "".join(f"<li>{shown(datetime.date.fromisoformat(d))}{', every year' if yearly else ''}: {html.escape(text)} <font size=\"1\">("
                             + sites.link("calendar?" + urlencode({"do": "remove", "date": d, "text": text, **({"yearly": 1} if yearly else {})}, encoding="latin-1"), "remove")
                             + ")</font>" for d, text, yearly in entries)
        return sites.page("Calendar", (f"<p><b>{note}</b></p>" if note else "")
                          + f'<p><b>{first:%B %Y}</b> &nbsp; {months}</p><table width="100%" border="1" cellspacing="0" cellpadding="2">{rows}</table>'
                          f'<form action="calendar">Date: <input name="date" size="10" maxlength="10" value="{(day or today):%m/%d/%Y}"> '
                          f'For: <input name="text" size="30" maxlength="{MAX_DATE_TEXT}"> <input type="checkbox" name="yearly" value="1"> every year '
                          '<input type="submit" name="do" value="Add"></form>'
                          f"<p><b>The next two weeks</b></p><ul>{coming}</ul>" + (f"<p><b>All dates</b></p><ul>{everything}</ul>" if everything else "")
                          + "<p>When you sign on, AOL shows what is on for today and tomorrow. The owner of the server can read your calendar.</p>")

    def board_image(self, number: int):
        """The picture of a message this member can see, or None."""
        return self.boards.picture(number) if self.boards.message(number, sorted(self.hub.denied(self.name))) else None

    def board_picture(self, number: int, query: dict, own: bool, sent) -> bytes:
        """The picture of a message on the boards. Its writer can change it here: AOL's own window for a message has no place for a file."""
        note, message = "", self.boards.message(number, sorted(self.hub.denied(self.name)))
        if not message:
            return sites.page("Picture", "<p>This message has been deleted.</p>")
        mine = message.owner == key(self.name)
        if own and mine and sent is not None:
            try:
                self.boards.add_picture(self.name, number, sent)
                note = "The picture was added."
            except boards.Refused as reason:
                note = f"Not added. {reason}"
        elif own and mine and query.get("do") == ["remove"] and self.boards.remove_picture(number, self.name):
            note = "The picture was removed."
        shown = self.boards.picture(number)
        body = f"<p><b>{html.escape(message.title)}</b>, from {html.escape(message.name)}</p>" + (f"<p><b>{html.escape(note)}</b></p>" if note else "")
        body += f'<p><img src="boardimage?message={number}&amp;v={zlib.crc32(shown[1])}"></p>' if shown else "<p>There is no picture.</p>"
        if mine:
            body += (f'<form action="boardpicture?message={number}" method="post" enctype="multipart/form-data">{"Another picture" if shown else "Picture"}: '
                     f'<input type="file" name="picture" size="40"> <input type="submit" value="Add"></form><p>GIF or JPEG, up to {boards.MAX_PICTURE // 1024} KB. '
                     "Members and the server's owner can see it until it is removed.</p>")
            body += f"<p>{sites.link(f'boardpicture?message={number}&do=remove', 'Remove the picture')}</p>" if shown else ""
        return sites.page("Picture", body)

    def mail_controls(self, query: dict, own: bool) -> bytes:
        for action in ("block", "allow"):
            if own and query.get(action):
                self.post.refuse(self.name, query[action][0], action == "block")
        listed = "".join(f'<li>{html.escape(who)} <font size="1">({sites.link("mailcontrols?" + urlencode({"allow": who}, encoding="latin-1"), "remove")})</font>'
                         for who in self.post.refused(self.name)) or "<li>Nobody. You get mail from everyone."
        return sites.page("Mail Controls", f"<p>You get no mail from:</p><ul>{listed}</ul>"
                          '<form action="mailcontrols">Screen name or address: <input name="block" size="30" maxlength="100"> <input type="submit" value="Block"></form>'
                          "<p>To block everyone at one place on the internet, type @ and its name, such as @example.com. Members you block are told that "
                          "you do not accept their mail. This does not stop instant messages: for those, use Setup in the Buddy List.</p>")

    def my_aol(self, query: dict, own: bool) -> bytes:
        """``own`` is False for requests that another web site caused; those change nothing."""
        for action in ("add", "remove"):
            if own and query.get(action):
                self.favorites.change(self.name, query[action][0][:60], action == "add")
        found = sites.directory.load().sites
        mail = "You have new mail." if self.post.unread(self.name) else "No new mail."
        buddies = ", ".join(html.escape(n) for n in self.hub.online(self.name)) or "None of your buddies are online."
        news = "".join(f"<li>{html.escape(pages.title_of(k))}" for k in pages.stories())
        soon = "; ".join(f"{when}: {html.escape(text)}" for when, text in self.soon(7)) or "Nothing this week."
        links = "".join(f'<li>{sites.link(found[k].address, found[k].title)} <font size="1">({sites.link("myaol?remove=" + k, "remove")})</font>'
                        for k in self.favorites.get(self.name) if k in found) or "<li>Nothing yet. Add a keyword below, for example nick."
        return sites.page("My AOL", f"<p>Hello, <b>{html.escape(self.name)}</b>!</p><p><b>Mail:</b> {mail}</p><p><b>Buddies online:</b> {buddies}</p>"
                                    f"<p><b>{sites.link('calendar', 'Calendar')}:</b> {soon}</p><p><b>AOL News</b> (keyword: news)</p><ul>{news}</ul><p><b>My favorites</b></p><ul>{links}</ul>"
                                    '<form action="myaol">Keyword: <input name="add" size="20"> <input type="submit" value="Add"></form>'
                                    f'<hr size="1">{sites.link("keywords", "All keywords")}')
