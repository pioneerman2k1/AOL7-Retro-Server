"""Front pages of two AOL services that no longer exist: AOL Anywhere (the menus' "AOL Devices") and the rewards program.

Their sections, names and colors are those of the pages the Internet Archive saved in 2001; the layout is ours. Do not add what no
source shows: a service whose page cannot be found stays "not available yet" (see pages.MISSING). What was behind these pages is
gone, so the links go to a page that says so (DEAD). Never ask for anything here, such as card numbers or passwords.
"""
import html

import sites
from language import tr

DEAD = "notyet"


def _button(start: str, where: str, text: str) -> str:
    """Not a real form: the browser would warn that it sends something."""
    return f'<form><input type="button" value="{html.escape(text)}" onclick="location.href=\'{start}{where}\'"></form>'


def _link(start: str, where: str, text: str) -> str:
    return sites.link(start + where, text)


def _frame(title: str, dark: str, light: str, body: str) -> bytes:
    """A 2001 page: a colored band, a thin line, and the rest in a table 580 wide."""
    return (f'<html><head><title>{html.escape(title)}</title></head><body bgcolor="#ffffff" text="#000000" link="#003399" vlink="#663399" topmargin="0" '
            f'leftmargin="0" marginheight="0" marginwidth="0"><table width="100%" cellpadding="6" cellspacing="0" border="0"><tr><td bgcolor="{dark}">'
            f'<font face="Arial,Helvetica" size="5" color="#ffffff"><b>{html.escape(title)}</b></font></td></tr><tr><td bgcolor="{light}">'
            f'<font size="1">&nbsp;</font></td></tr></table>'
            f'<table width="580" cellpadding="8" cellspacing="0" border="0"><tr><td><font face="Arial,Helvetica" size="2">{body}'
            f'</font></td></tr></table></body></html>').encode("ascii", "xmlcharrefreplace")


def _box(head: str, body: str, color: str, width: str = "100%") -> str:
    return (f'<table width="{width}" cellpadding="1" cellspacing="0" border="0" bgcolor="{color}"><tr><td><table width="100%" cellpadding="5" cellspacing="0" '
            f'border="0"><tr><td bgcolor="{color}"><font face="Arial,Helvetica" size="2" color="#ffffff"><b>{head}</b></font></td></tr><tr><td bgcolor="#ffffff">'
            f'<font face="Arial,Helvetica" size="2">{body}</font></td></tr></table></td></tr></table>')


def _side_by_side(left: str, right: str, first: int = 50) -> str:
    return (f'<table width="100%" cellpadding="4" cellspacing="0" border="0"><tr><td width="{first}%" valign="top"><font face="Arial,Helvetica" size="2">{left}'
            f'</font></td><td width="{100 - first}%" valign="top"><font face="Arial,Helvetica" size="2">{right}</font></td></tr></table>')


def _anywhere(start: str) -> bytes:
    """From www.aol.com/anywhere and www.aoltv.com, saved in 2001. What is known by name only gets no description."""
    things = (("AOLTV", "E-mail, Buddy List, instant messages and chat on your TV", DEAD), ("Handheld", "", DEAD), ("Cell Phone", "", DEAD), ("Work", "", DEAD),
              ("My AOL", "", "myaol"), ("Mobile Communicator", "", DEAD), ("AOLbyPhone", "Your e-mail, news, restaurant reviews and movie listings by voice, from any phone", DEAD))
    rows = "".join(f'<tr><td width="170"><font face="Arial,Helvetica" size="2"><b>{_link(start, where, name)}</b></font></td>'
                   f'<td><font face="Arial,Helvetica" size="2">{tr(about) or "&nbsp;"}</font></td></tr>' for name, about, where in things)
    return _frame("AOL Anywhere", "#00009c", "#0063ce", f'<table width="100%" cellpadding="5" cellspacing="0" border="0">{rows}</table>')


def _rewards(start: str) -> bytes:
    """From webcenter.aolaadvantage.aol.com, saved in 2001."""
    lines = lambda *names: "<br>".join(_link(start, DEAD, name) for name in names)
    return _frame("AOL AAdvantage Rewards Program", "#6666cc", "#333399",
                  _side_by_side(_box("Earn Miles", lines("American Airlines", "Financial Services", "Shopping", "Travel", "AOL Exclusives", "Opinion Place"), "#6666cc"),
                                _box("Spend Miles", lines("AOL Service & More", "AA Travel Awards", "Books", "Videos", "Music", "Software", "Home & Garden", "Electronics",
                                                          "Charitable Donations"), "#6666cc"))
                  + f"<br><center>{_button(start, DEAD, 'Join Now')}<br>{_link(start, DEAD, 'View your mileage balance')}</center>")


def _later(start: str) -> bytes:
    return _frame(tr("Not Available Yet"), "#00009c", "#0063ce", f"<p>{tr('This page is not available yet on this server.')}</p><p>{_link(start, '', tr('Start page'))}</p>")


PAGES = {"anywhere": _anywhere, "rewards": _rewards, DEAD: _later}
KEYWORDS = {"anywhere": "anywhere", "aolanywhere": "anywhere", "rewards": "rewards", "memberrewards": "rewards"}


def page(name: str, start: str) -> bytes:
    return PAGES[name](start)
