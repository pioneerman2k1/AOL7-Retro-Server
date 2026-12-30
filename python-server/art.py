"""Our own pictures, and how they are sent to AOL. pictures/draw.py draws them."""
import struct
import zlib
from functools import lru_cache
from pathlib import Path

import fdo
import language

PICTURES = Path(__file__).with_name("pictures")
GIF = 5
ART = (16, 14)          # which picture an object shows
ART_SIZE, ART_DATA, ART_END = (27, 9), (27, 5), (27, 13)
PIECE = 600


def _packed(gif: bytes) -> bytes:
    """A GIF with the header AOL keeps in front of every picture."""
    width, height = struct.unpack("<HH", gif[6:10])
    return struct.pack("<HHHIIBBHHHIIIHHH", 1, 1, 1, len(gif) + 36, 1, GIF, 2, width, height, 0, len(gif), 36, 0, 0, 0xFD80, 0) + gif


@lru_cache
def pictures() -> dict:
    """{name, or language/name: (number, data)}. The number is made from the data, because AOL keeps every picture it has seen."""
    packed = {path.relative_to(PICTURES).with_suffix("").as_posix(): _packed(path.read_bytes()) for path in sorted(PICTURES.rglob("*.gif"))}
    return {name: (b"\1" + (0x700000 | zlib.crc32(data) & 0xFFFFF).to_bytes(3, "big"), data) for name, data in packed.items()}


def picture(name: str) -> bytes:
    """Its number. A file that is missing gets one the server has nothing for, and AOL leaves that place empty."""
    found = pictures()
    return found.get(f"{language.now()}/{name}", found.get(name, (b"\1\x70\0\0", b"")))[0]


def answer(number: bytes) -> list:
    """The atoms of an answer that carry a picture, or [] if it is not one of ours."""
    data = next((data for found, data in pictures().values() if found == number), b"")
    if not data:
        return []
    width, height = struct.unpack_from("<HH", data, 16)
    return [fdo.atom(ART_SIZE, struct.pack(">HH", width, height)),
            *(fdo.atom(ART_DATA, data[i:i + PIECE]) for i in range(0, len(data), PIECE)), fdo.atom(ART_END)]
