"""Keywords that open web sites, and the channels that list them. Both come from keywords.txt,
which is read again when it changes.

A channel is a web page of this server's own (START in web.py), so AOL's browser shows it even when the web is off.
"""
import difflib
import html
import re
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

from language import tr

FILE = Path(__file__).with_name("keywords.txt")
FOR_KIDS = ("kids", "learning")  # channels that members with the limit "kids" can open


class Site(NamedTuple):
    keywords: list  # as they are shown
    title: str
    address: str


class Channel(NamedTuple):
    key: str
    title: str
    sites: list


UMLAUTS = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss"})


def key(keyword: str) -> str:
    """Capitals, spaces and punctuation do not matter, nor does "AOL keyword" in front (or "AOL-Stichwort"). Börse is the same as boerse."""
    return re.sub(r"[^a-z0-9]", "", re.sub(r"(?i)^\s*(aol[\s-]+)?(keyword|stichwort)\b[\s:]*(?=\S)", "", keyword).lower().translate(UMLAUTS))


class Directory:
    def __init__(self, file: Path = FILE):
        self.file, self.read = file, None
        self.channels, self.names, self.sites = [], {}, {}  # names: keyword -> Channel; sites: keyword -> Site

    def load(self):
        """Returns itself, up to date."""
        try:
            now = self.file.stat()
            changed = now.st_mtime_ns, now.st_size
        except OSError:
            return self
        if changed != self.read:
            channels, names, sites = [], {}, {}
            for line in self.file.read_text(encoding="utf-8").splitlines():
                if head := re.match(r"\[([^:\]]+):([^\]]+)\]", line):
                    words = [key(w) for w in head[2].split(",")]
                    channels.append(Channel(words[0], head[1].strip(), []))
                    names.update((w, channels[-1]) for w in words if w)
                elif channels and (found := re.match(r"([^#=|][^=|]*)=([^|]+)\|\s*(\S+)\s*$", line)):
                    site = Site([w.strip() for w in found[1].split(",")], found[2].strip(), "http://" + found[3])
                    channels[-1].sites.append(site)
                    sites.update((key(w), site) for w in site.keywords if key(w))
            self.channels, self.names, self.sites, self.read = channels, names, sites, changed
        return self

    def near(self, keyword: str, others=()) -> list:
        """Keywords that look like this one, for somebody who mistyped it."""
        return difflib.get_close_matches(key(keyword), [*self.sites, *self.names, *others], 4, 0.7)

    def for_kids(self, host: str) -> bool:
        """Does this host belong to a site that members with the limit "kids" can open?"""
        for channel in self.channels:
            if channel.key in FOR_KIDS:
                for site in channel.sites:
                    allowed = re.sub(r"^www\d*\.", "", urlsplit(site.address).hostname)
                    if host == allowed or host.endswith("." + allowed):
                        return True
        return False


directory = Directory()


def page(title: str, body: str) -> bytes:
    """A page for a browser from 2001; ``body`` is HTML."""
    return (f'<html><head><title>{html.escape(title)}</title></head><body bgcolor="#ffffff" text="#000000" link="#003399" '
            f'vlink="#663399" topmargin="0" leftmargin="0"><table width="100%" cellpadding="8" cellspacing="0" border="0">'
            f'<tr><td bgcolor="#003399"><font face="Arial" size="5" color="#ffffff"><b>{html.escape(title)}</b></font></td></tr>'
            f'<tr><td><font face="Arial" size="2">{body}</font></td></tr></table></body></html>').encode("ascii", "xmlcharrefreplace")


def link(address: str, text: str) -> str:
    return f'<a href="{html.escape(address)}">{html.escape(text)}</a>'


def board_link(channel: Channel, boards: list) -> str:
    """A link to the message board about the same thing as a channel. ``boards`` have a key and a title."""
    found = directory.load().names
    return "".join(f'<p><b>{link(f"aol://1722:{board.key}board", tr("Talk about it on the {board} board", board=board.title))}</b></p>'
                   for board in boards if found.get(board.key) is channel)


def channel_page(channel: Channel, start: str, note: str, extra: str = "") -> bytes:
    cells = [f'<td width="33%" valign="top"><font face="Arial" size="2"><b>{link(s.address, s.title)}</b><br>'
             f'<font size="1" color="#666666">{tr("Keyword: {keyword}", keyword=html.escape(s.keywords[0]))}</font></font></td>' for s in channel.sites]
    rows = "".join("<tr>" + "".join(cells[i:i + 3]) + "</tr>" for i in range(0, len(cells), 3))
    others = " | ".join(link(start + c.key, tr(c.title)) for c in directory.load().channels if c.key != channel.key)
    return page(tr(channel.title), f'{note}{extra}<table width="100%" cellpadding="4" border="0">{rows}</table><hr size="1">'
                               f'<b>{tr("More channels:")}</b> {others}<br><br>{link(start + "keywords", tr("All keywords"))}')


def keywords_page(start: str, note: str) -> bytes:
    parts = [f"<p><b>{link(start + c.key, tr(c.title))}</b><br>"
             + ", ".join(link(s.address, w) for s in c.sites for w in s.keywords) + "</p>" for c in directory.load().channels]
    return page(tr("Keywords"), note + f"<p>{tr('Press Ctrl+K and type any of these, or click it.')}</p>" + "".join(parts))
