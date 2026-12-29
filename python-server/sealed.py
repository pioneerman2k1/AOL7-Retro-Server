"""Mail, instant messages and private chat rooms that only their receivers can read, for members whose AOL connects through the relay on their own PC.

The relay (setup-tool/mail98.c) locks subject and text before they leave the PC and opens them
just before AOL shows them. This server only keeps or passes them on, and hands out everyone's public key.
What the records mean is explained there; how messages are locked, in setup-tool/seal.c.
"""
PROTOCOL = "aol7-private"  # offered during the TLS handshake
AOL = b"\0"  # AOL's own traffic
KEY, ASK, MESSAGE, REFUSE = b"P", b"Q", b"M", b"X"  # from the relay
INSTANT, NOT_INSTANT = b"I", b"Y"  # both ways; from the relay
OUTSIDE = b"O"  # from the relay, in place of MESSAGE: subject, name of the file and text of a mail to the internet, readable
ROOMS, LINE, NO_LINE = b"V", b"R", b"W"  # from the relay: it can lock chat rooms, and with a 1 knows styled lines; a line, or why there is none
HEARD = b"L"  # to the relay: a line, just before the frame in which its words are marked
NAME, KEYS, HEAD, TEXT = b"N", b"K", b"S", b"B"     # to the relay
FILE_NAME, FILE, FILE_TAG = b"A", b"F", b"G"  # an attached file: FILE_NAME both ways, FILE from the relay is bytes, to it the tag
ALIVE = b"H"  # to the relay, every BEAT seconds: once it misses a few, it signs AOL off
BEAT = 30

PUBLIC_SIZE, HEAD_SIZE, BOX_SIZE, NAME_SIZE, TAG_SIZE = 1216, 281, 1168, 32, 16
ROOM_SIZE, LINE_SIZE = 8, 256 + 16  # the number of a room; a locked line
FILE_NAME_SIZE, FILE_TAG_SIZE = 128 + 16, 32
MAX_PEOPLE = 51
MAX_RECORD = 512 * 1024
PIECE = 128  # bytes of text per mark; at least the size of a mark
MARK = b"\1AOL7KEY"
SUBJECT = "(Encrypted)"
EXPLAIN = (b"This message is encrypted, and the server cannot read it.<BR><BR>Sign on with Start AOL on the computer "
           b"where you first set up AOL with encryption.")


def record(kind: bytes, data: bytes) -> bytes:
    return kind + len(data).to_bytes(4, "big") + data


def records(buf: bytearray) -> list:
    """Take the complete records off the front of a receive buffer. Raises ValueError."""
    found = []
    while len(buf) >= 5:
        end = 5 + int.from_bytes(buf[1:5], "big")
        if end > MAX_RECORD:
            raise ValueError("record too long")
        if len(buf) < end:
            break
        found.append((bytes(buf[:1]), bytes(buf[5:end])))
        del buf[:end]
    return found


class Instant:
    """The instant messages of one connection whose relay locks them. Each comes just before the frame it belongs to,
    in which the words are blank."""

    def __init__(self, give, tell):
        self.give = give  # called with a record for the relay
        self.tell = tell  # called with the reason a message could not be sent
        self.waiting = {}  # cookie -> (receiver, the record for them) or the reason

    def add(self, cookie: bytes, found):
        self.waiting[cookie] = found
        if len(self.waiting) > 20:
            del self.waiting[next(iter(self.waiting))]

    def locked(self, data: bytes, sender: str, public: bytes):
        """What the relay sent: cookie[8], receiver[32], head, box, text."""
        rest = data[8 + NAME_SIZE:]
        if len(rest) < HEAD_SIZE + BOX_SIZE + TAG_SIZE or not public:
            raise ValueError("incomplete instant message")
        name = data[8:8 + NAME_SIZE].rstrip(b"\0").decode("latin-1")
        sender = sender.encode("latin-1", "replace")[:NAME_SIZE - 1].ljust(NAME_SIZE, b"\0")
        self.add(data[:8], (name, record(INSTANT, data[:8] + sender + public + rest)))


class Outside:
    """A mail to addresses on the internet, which cannot be locked."""

    def __init__(self, data: bytes):
        """Raises ValueError."""
        self.subject, self.file_name, self.text = data.split(b"\0", 2)


class Sealed:
    """One locked message, as the relay sends it."""

    def __init__(self, data: bytes):
        """Raises ValueError if the sizes are wrong; nothing else can be checked here."""
        self.head = data[:HEAD_SIZE]
        count, at = (data[HEAD_SIZE] if len(data) > HEAD_SIZE else 0), HEAD_SIZE + 1
        self.boxes = {}
        for _ in range(count):
            self.boxes[data[at:at + NAME_SIZE].rstrip(b"\0").decode("latin-1")] = data[at + NAME_SIZE:at + NAME_SIZE + BOX_SIZE]
            at += NAME_SIZE + BOX_SIZE
        self.text = data[at:]
        if not 0 < count <= MAX_PEOPLE or len(self.text) <= TAG_SIZE:
            raise ValueError("incomplete message")


def mark(number: int, position: int = 0, size: int = 16) -> bytes:
    """Stands for ``size`` bytes of a message's text, or for its subject."""
    return (MARK + number.to_bytes(4, "big") + position.to_bytes(4, "big")).ljust(size, b"\0")


def marks(number: int, text: bytes) -> list:
    size = len(text) - TAG_SIZE
    return [mark(number, at, min(PIECE, size - at)) for at in range(0, size, PIECE)]
