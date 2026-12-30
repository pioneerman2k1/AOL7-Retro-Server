"""P3 link layer.

Frame:  5A | CRC (2, big-endian) | LEN (2, big-endian) | TX | RX | TYPE | payload | 0D
LEN is len(payload) + 3. CRC is CRC-16/ARC over LEN through the end of the payload.

These facts were worked out for the AOL 3.0/4.0 clients by
https://github.com/kachowtowmater/aolserver (re/NOTES.md). A real AOL 7.0 client
accepted this framing (after a FLAP hello, see server.py).
"""
from dataclasses import dataclass

MAGIC, END = 0x5A, 0x0D
DATA, INIT, ACK, NAK, HBEAT = 0x20, 0x23, 0x24, 0x25, 0x26
NAMES = {DATA: "DATA", INIT: "INIT", ACK: "ACK", NAK: "NAK", HBEAT: "HBEAT"}
NO_CRC = b"**"  # sent in place of a CRC over TCP; replies must then use it too
SEQ_MIN, SEQ_MAX = 0x10, 0x7F
MAX_LEN = 0x2000  # larger than any real frame; guards against a false 5A


def crc16(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def next_seq(seq: int) -> int:
    return SEQ_MIN if seq >= SEQ_MAX else seq + 1


@dataclass
class Frame:
    tx: int
    rx: int
    type: int
    payload: bytes = b""
    crc_ok: bool = True
    no_crc: bool = False

    @property
    def kind(self) -> int:
        return self.type & 0x7F  # clients set the high bit, servers do not

    @property
    def name(self) -> str:
        return NAMES.get(self.kind, f"0x{self.type:02X}")


def encode(frame: Frame) -> bytes:
    body = (len(frame.payload) + 3).to_bytes(2, "big")
    body += bytes([frame.tx, frame.rx, frame.type]) + frame.payload
    crc = NO_CRC if frame.no_crc else crc16(body).to_bytes(2, "big")
    return bytes([MAGIC]) + crc + body + bytes([END])


def decode(buf: bytearray):
    """Take one item off the front of a TCP receive buffer.

    Returns a Frame, or the bytes that are not a valid frame, or None when more
    data is needed. Consumed bytes are removed from ``buf``.
    """
    if not buf:
        return None
    if buf[0] != MAGIC:
        start = buf.find(MAGIC)
        return _take(buf, len(buf) if start < 0 else start)
    if len(buf) < 5:
        return None
    length = int.from_bytes(buf[3:5], "big")
    if not 3 <= length <= MAX_LEN:
        return _take(buf, 1)
    total = 5 + length + 1
    if len(buf) < total:
        return None
    if buf[total - 1] != END:
        return _take(buf, 1)
    raw = _take(buf, total)
    no_crc = raw[1:3] == NO_CRC
    crc_ok = no_crc or crc16(raw[3:-1]) == int.from_bytes(raw[1:3], "big")
    return Frame(raw[5], raw[6], raw[7], raw[8:-1], crc_ok, no_crc)


def _take(buf: bytearray, count: int) -> bytes:
    taken = bytes(buf[:count])
    del buf[:count]
    return taken
