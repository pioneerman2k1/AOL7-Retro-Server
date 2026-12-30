"""Ads on saved pages. Most ad addresses held a random number, so the Internet Archive rarely has the
exact answer. A real ad of the same size from 2001 then takes its place, from ads.txt, or nothing at all:
better than an error page in every frame.
"""
import re
import zlib
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote, urlsplit

FILE = Path(__file__).with_name("ads.txt")
HOST = re.compile(r"(^|\.)([a-z]{0,2}ads\d*|ad\d*|ad-\w+|directads|js-adex\d*|adserver|adfarm|altfarm)\.[^.]+\.|"
                  r"(^|\.)(doubleclick\.net|avenuea\.com|atdmt\.com|admonitor\.net|mediaplex\.com|preferences\.com|"
                  r"flycast\.com|247media\.com|enliven\.com)$", re.I)
PATH = re.compile(r"/RealMedia/ads/adstream|/(html|js|image)\.ng/", re.I)
CLICK = re.compile(r"/(jump|click|clk|link|trk|redirect)\b|/event\.ng|click_|adclick|adstream_lx", re.I)  # leads to the advertiser
FRAME = re.compile(r"/adi/|/html\.ng|/html/|/hserver/|frame|adstream_sx", re.I)
SCRIPT = re.compile(r"/adj/|/js\.ng|/js/|/jn?server/|script|adstream_jx", re.I)
PROGRAM = re.compile(r"/js\.ng/|/adstream_m?jx|\.js$|[?&]ctype=application/x-javascript", re.I)  # a script for certain
POPUP = re.compile(r"pop-?_?(under|up)", re.I)  # would only open an empty window: what belongs in it was not saved
SIZE = re.compile(r"(?i)(?:sz|size)=(\d+)[x_](\d+)")
WIDTH, HEIGHT = (re.compile(rf"(?i)[?&]{name}=(\d+)") for name in ("width", "height"))
BLANK = bytes.fromhex("47494638396101000100800000ffffff00000021f90401000000002c00000000010001000002024401003b")  # a clear dot


def is_ad(url: str) -> bool:
    parts = urlsplit(url)
    return bool(HOST.search(parts.hostname or "") or PATH.search(parts.path)) and not CLICK.search(f"{parts.path}?{parts.query}")


@lru_cache(1)
def originals() -> dict:
    """Size -> addresses of pictures that the Internet Archive has."""
    found = {}
    for line in FILE.read_text(encoding="utf-8").splitlines() if FILE.exists() else ():
        if line.strip() and not line.startswith("#"):
            size, address = line.split()
            found.setdefault(size, []).append(address)
    return found


def choose(url: str) -> str:
    """The picture for this place on the page: always the same one, or "" if there is none of its size."""
    url = unquote(url)
    if size := SIZE.search(url):
        width, height = size.groups()
    elif (wide := WIDTH.search(url)) and (high := HEIGHT.search(url)):
        width, height = wide[1], high[1]
    else:
        return ""
    pictures = originals().get(f"{width}x{height}", ())
    return pictures[zlib.crc32(url.encode()) % len(pictures)] if pictures else ""


def stand_in(url: str, picture: str = "") -> tuple:
    """(content type, contents) of what the page expects at this address: a frame, a script or a picture."""
    tag = f'<img src="{picture}" border="0">' if picture else ""
    if FRAME.search(url) and not PROGRAM.search(url):
        return "text/html", f'<html><body topmargin="0" leftmargin="0" marginheight="0" marginwidth="0">{tag}</body></html>'.encode()
    if SCRIPT.search(url) or PROGRAM.search(url):
        return "application/x-javascript", f"document.write('{tag}');".encode() if tag else b""
    return "image/gif", BLANK
