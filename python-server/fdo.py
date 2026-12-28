"""Atom streams: the small commands AOL's client and server send each other.

Only the plain form is handled: protocol, atom number, length, data. The top 3 bits
of the first byte select the form, which leaves 5 for the protocol; protocols above 31
get one extra byte in front, 111ppaak (pp = protocol's upper bits, aa = the atom
number's, k = "for all that follow"). The client can also pack atoms into shorter
forms; none have been seen from 7.0 yet.
"""
START, END = (0, 1), (0, 2)  # uni_start_stream, uni_end_stream
ADDRESS = (0, 14)            # the keyword or address of a hot key or favorite place
START_WAIT = (0, 17)         # uni_start_stream_wait_on: start, with an hourglass
WAIT_OFF = (0, 16)           # uni_wait_off: stop showing the hourglass
INVOKE_LOCAL = (0, 20)       # uni_invoke_local: open a form stored in the client
DE_DATA = (3, 1)             # de_data: contents of a form field
ASYNC_ONLINE = (13, 4)       # async_online: the client is now signed on
LARGE, LARGE_PART, LARGE_END = (0, 4), (0, 5), (0, 6)  # one long atom in pieces: which it is, then its data
PREFIX = 0b11100000
SCREEN_NAME = (13, 37)       # async_set_screen_name: the name the client shows as its own
BUDDY_ACTION = (73, 0)       # what the Buddy List's own buttons run
BUDDY_CONNECT = (73, 1)      # buddy_connect_string: where the messaging server is


def atom(kind: tuple, data: bytes = b"") -> bytes:
    size = len(data)
    if size > 0x7FFF:
        raise ValueError("atom data too long")
    length = bytes([size]) if size < 0x80 else (0x8000 | size).to_bytes(2, "big")
    protocol, number = kind
    prefix = bytes([PREFIX | protocol >> 5 << 3]) if protocol > 31 else b""
    return prefix + bytes([protocol & 31, number]) + length + data


def stream(*atoms: bytes) -> bytes:
    return atom(START) + b"".join(atoms) + atom(END)


def whole(atoms: list) -> list:
    """Put the long atoms of decode() together. AOL cuts a field of more than about 90 characters."""
    found, kind, data = [], None, b""
    for this, body in atoms:
        if this == LARGE and len(body) >= 2:
            kind, data = tuple(body[:2]), b""
        elif this in (LARGE_PART, LARGE_END) and kind:
            data += body
            if this == LARGE_END:
                found.append((kind, data))
                kind = None
        else:
            found.append((this, body))
    return found


def split(data: bytes, limit: int) -> list:
    """Cut a stream between atoms into pieces of at most ``limit`` bytes, where atoms allow."""
    pieces = [b""]
    for kind, body in decode(data):
        raw = atom(kind, body)
        if pieces[-1] and len(pieces[-1]) + len(raw) > limit:
            pieces.append(b"")
        pieces[-1] += raw
    return pieces


def decode(data: bytes) -> list:
    """Return [((protocol, atom), data), ...]. Raises ValueError if it cannot be read."""
    found, i = [], 0
    while i < len(data):
        above = 0
        if data[i] & 0b11100111 == PREFIX:
            above, i = (data[i] & 0b11000) << 2, i + 1
        if data[i:i + 1] and data[i] >> 5:
            raise ValueError(f"packed atom at byte {i} is not supported")
        head = data[i:i + 4]
        if len(head) < 3 or (head[2] & 0x80 and len(head) < 4):
            raise ValueError("atom header is cut short")
        if head[2] & 0x80:
            size, start = (head[2] & 0x7F) << 8 | head[3], i + 4
        else:
            size, start = head[2], i + 3
        if start + size > len(data):
            raise ValueError("atom data is cut short")
        found.append(((above | head[0], head[1]), data[start:start + size]))
        i = start + size
    return found
