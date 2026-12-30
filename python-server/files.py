"""Files attached to mail, as AOL's file transfer module (XFER.TOL) sends and takes them.

Sending: "td" asks AOL about the file it has just announced, and it answers with the token given there.
Then the server asks for the file with "tf" (flag UPLOAD). AOL sends numbered "uQ" requests, at most WINDOW
ahead of the "uM" that answers each. "fX" ends it: until then AOL refuses to send another file. The button Cancel
sends "xK", and needs "fX" too. Taking: "tj" describes the file, which makes
AOL save it in its download folder and not at the top of the disk; then the server sends "tf" with name and size, AOL answers
"xG", and gets "F7" blocks; it answers the last of each group, "F8", with another "xG". "F9" ends the file.

In blocks, 5D changes the byte after it by 55, and 5B repeats: value, count, 5B.
AOL looks for those two before it changes a byte back, so 08 and 0E must never be sent changed.

If the member's relay locks the file (sealed.py), its bytes come and go beside AOL's own requests: "uQ" then only
has its number, and blocks hold the locked bytes as they are; the relay changes what needs it.
"""
import struct

ABOUT, INFO = b"td", b"zF"  # the second is our choice: the token for the answer
DESCRIBE = b"tj"
START, BLOCKS, MORE, OVER = b"tf", b"uQ", b"uM", b"fX"
TAKE = b"eD"  # the button Download
GO, STOPPED, FAILED = b"xG", b"xK", b"xA"  # from AOL
BLOCK, GROUP_END, LAST = b"F7", b"F8", b"F9"
UPLOAD, PROGRESS = 0x80, 0x20  # the second shows how far it is, with a button Cancel
LAST_PIECE = 2
WINDOW = 16                # uQ requests AOL may send ahead
SIZE, GROUP = 350, 32      # bytes of the file per block when sending to AOL, blocks per group
MAX_FILE = 10 << 20
ESCAPED = b"\x0d\x5b\x5d\x8d"


class Unreadable(ValueError):
    pass


def announced(raw: bytes) -> int:
    """The size of the file, from AOL's answer INFO."""
    return int.from_bytes(raw[1:5], "little")


def ask(size: int) -> bytes:
    """Asks AOL for the file it has just announced."""
    return START + bytes([UPLOAD | PROGRESS]) + struct.pack("<I", size) + bytes(16)


def over(text: str = "") -> bytes:
    """Ends sending. AOL shows the text, or its own if there is none: "File transfer complete."."""
    return OVER + b"\0" + (text.encode("latin-1", "replace") + b"\0" if text else b"")


def offer(name: str, size: int) -> bytes:
    raw = name.encode("latin-1", "replace")[:100]
    return START + b"\0" + struct.pack("<I", size) + b"\0\0\0" + bytes([len(raw)]) + bytes(10) + raw + b"\0\0"


def describe(number: int, size: int) -> bytes:
    """The title and name in here are not used, because "tf" brings its own."""
    return DESCRIBE + b"\0" + (number & 0xFFFFFF).to_bytes(3, "big") + bytes(4) + struct.pack(">I", size) + b"Mail\0file\0"


def pack(data: bytes) -> bytes:
    return b"".join(bytes([0x5D, byte ^ 0x55]) if byte in ESCAPED else bytes([byte]) for byte in data)


class Unpacker:
    """Undoes the escapes and repeats of a file, block by block."""

    def __init__(self, limit: int):
        self.data, self.limit, self.escape = bytearray(), limit, False

    def feed(self, block: bytes):
        for byte in block:
            if byte == 0x5D:
                self.escape = True
            elif byte == 0x5B:
                if len(self.data) < 2:
                    raise Unreadable("repeat without a value")
                value, count = self.data[-2:]
                self.data[-2:] = bytes([value]) * (count + 1)
            else:
                self.data.append(byte ^ 0x55 if self.escape else byte)
                self.escape = False
        if len(self.data) > self.limit + 2:  # a repeat takes its last two bytes back
            raise Unreadable("more than was announced")


class Upload:
    """``locked`` if a relay gives the bytes, with add(), before the request they belong to."""

    def __init__(self, size: int, locked: bool = False):
        self.locked, self.tag, self.tags = locked, b"", {}
        self.size, self.unpacker = size, Unpacker(size)
        self.expected, self.finished = 1, False

    def add(self, data: bytes):
        self.unpacker.data += data
        if len(self.unpacker.data) > self.size:
            raise Unreadable("more than was announced")

    def feed(self, body: bytes) -> bytes:
        """The data of one uQ request; returns the answer."""
        number = int.from_bytes(body[:4], "big")
        if number != self.expected or self.finished:
            raise Unreadable("out of order")
        self.expected += 1
        at = 4
        while at + 2 <= len(body):
            kind, size = body[at], body[at + 1]
            if size < 2 or at + size > len(body):
                raise Unreadable("piece cut short")
            if not self.locked:
                self.unpacker.feed(body[at + 2:at + size])
            self.finished = self.finished or kind == LAST_PIECE
            at += size
        if self.finished and len(self.unpacker.data) != self.size:
            raise Unreadable(f"{len(self.unpacker.data)} bytes instead of {self.size}")
        return MORE + struct.pack(">II", number, WINDOW)

    @property
    def data(self) -> bytes:
        return bytes(self.unpacker.data)


class Download:
    def __init__(self, name: str, data: bytes, locked: bool = False):
        self.name, self.data, self.locked, self.at = name, data, locked, 0

    def start(self) -> bytes:
        return offer(self.name, len(self.data))

    def next(self) -> list:
        """The next group of requests for AOL, after it said GO; empty when there is nothing left."""
        out = []
        while self.at is not None and len(out) < GROUP:
            block, self.at = self.data[self.at:self.at + SIZE], self.at + SIZE
            if not self.locked:
                block = pack(block)
            if self.at >= len(self.data):
                self.at = None
                return [*out, LAST + block]
            out.append((GROUP_END if len(out) == GROUP - 1 else BLOCK) + block)
        return out
