"""The other end of the private network AOL runs inside its main connection.

AOL gives its own network adapter an address we choose and sends whole IP packets
through the main connection. This answers two TCP services there, messaging and the web
proxy, with just enough TCP for them. Nothing is ever passed on to a real network.
"""
import secrets
import struct
import time

AOL, SERVER, PORT = bytes([192, 0, 2, 2]), bytes([192, 0, 2, 1]), 5190  # a range reserved for examples
WEB_PORT = 11523  # AOL uses this one for http whatever its settings say
WEB_PORTS = (WEB_PORT, 8080)
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
TCP = 6
WINDOW = 16384
SEGMENT = 536  # every TCP accepts this much; larger sizes would have to be negotiated
RESEND = 3     # seconds without an answer
MAX_RESENDS = 10
MAX_WAITING = 1 << 20  # bytes queued for a client that does not read
MAX_PAGES = 5 << 20    # the same for one connection to the web proxy
MAX_VISITS = 32        # connections to the web proxy at once


def field(kind: int, data: bytes) -> bytes:
    """AOL's y requests are made of these. The length takes two bytes, the first with its top bit set, from 128 on."""
    size = len(data)
    return bytes([kind]) + (bytes([size]) if size < 128 else (size | 0x8000).to_bytes(2, "big")) + data


def fields(raw: bytes) -> list:
    """[(kind, data)] up to the first field that is not whole."""
    found, i = [], 0
    while i + 2 <= len(raw):
        start = i + 2 + (raw[i + 1] >> 7)
        size = raw[i + 1] if raw[i + 1] < 128 else int.from_bytes(raw[i + 1:start], "big") & 0x7FFF
        if start + size > len(raw):
            break
        found.append((raw[i], raw[start:start + size]))
        i = start + size
    return found


def checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def packet(source: tuple, target: tuple, seq: int, ack: int, flags: int, data: bytes = b"") -> bytes:
    """An IP packet holding one TCP segment. ``source`` and ``target`` are (address, port)."""
    head = struct.pack(">HHIIBBHHH", source[1], target[1], seq, ack, 5 << 4, flags, WINDOW, 0, 0)
    ends = source[0] + target[0]
    check = checksum(ends + struct.pack(">HH", TCP, len(head) + len(data)) + head + data)
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(head) + len(data), 0, 0, 64, TCP, 0) + ends
    return ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:] + head[:16] + struct.pack(">H", check) + head[18:] + data


def read(raw: bytes):
    """(source, target, seq, ack, flags, window, data), or None if it is not sound, whole TCP."""
    if len(raw) < 40 or raw[0] >> 4 != 4 or raw[9] != TCP or raw[6] & 0x3F or raw[7]:
        return None
    start, size = (raw[0] & 15) * 4, struct.unpack_from(">H", raw, 2)[0]
    if start < 20 or not start + 20 <= size <= len(raw) or checksum(raw[:start]):
        return None
    segment = raw[start:size]
    if checksum(raw[12:20] + struct.pack(">HH", TCP, len(segment)) + segment):
        return None
    sport, dport, seq, ack, offset, flags, window = struct.unpack_from(">HHIIBBH", segment)
    if not 20 <= (offset := (offset >> 4) * 4) <= len(segment):
        return None
    return (raw[12:16], sport), (raw[16:20], dport), seq, ack, flags, window, segment[offset:]


class Tunnel:
    """One connection at a time to one service. ``connected()`` returns an object with feed() and leave().
    Not thread-safe: use it only from the thread that serves this client."""

    def __init__(self, connected, clock=time.monotonic, port=PORT, most=MAX_WAITING):
        self.connected, self.clock, self.port, self.most = connected, clock, port, most
        self.service = None
        self.session = None   # for the owner: marks what belongs to the current connection
        self.peer = None      # (address, port) of the current connection
        self.out = []         # packets to send
        self.unsent = b""     # data from the first unanswered byte on

    def take(self) -> list:
        out, self.out = self.out, []
        return out

    @property
    def waiting(self) -> bool:
        """True while something may have to be sent again: call tick() now and then."""
        return self.peer is not None and self.next != self.first

    def receive(self, raw: bytes):
        if not (found := read(raw)):
            return
        peer, target, seq, ack, flags, window, data = found
        if target != (SERVER, self.port) or peer[0] != AOL:
            return
        if flags & RST:
            if peer == self.peer:
                self.drop()
        elif flags & SYN:
            if peer != self.peer or seq + 1 & 0xFFFFFFFF != self.expected:
                self._open(peer, seq, window)
            else:
                self._send(self.first, SYN | ACK)  # our answer was lost
        elif peer != self.peer:
            self.out.append(packet(target, peer, ack, 0, RST))
        elif flags & ACK:
            self._answered(ack, window)
            self._data(seq, data, flags & FIN)

    def _open(self, peer, seq, window):
        self.drop()
        self.peer, self.window = peer, window
        self.expected = seq + 1 & 0xFFFFFFFF
        self.first = secrets.randbits(32)       # number of the first unanswered byte
        self.next = self.first + 1 & 0xFFFFFFFF  # number of the next new byte; a SYN counts as one
        self.unsent, self.ending, self.open = b"", False, False
        self.last, self.resends = self.clock(), 0
        self._send(self.first, SYN | ACK)

    def _answered(self, ack, window):
        self.window = window
        count = ack - self.first & 0xFFFFFFFF
        if 0 < count <= (self.next - self.first & 0xFFFFFFFF):
            self.first, self.last, self.resends = ack, self.clock(), 0
            if not self.open:
                self.open, count = True, count - 1  # the SYN
                self.service = self.connected()
            self.unsent = self.unsent[count:]
            if self.ending and self.first == self.next and not self.unsent:
                return self.drop()  # our FIN was answered too
        self._push()

    def _data(self, seq, data, fin):
        if not self.open or not self.peer or not (data or fin):
            return
        if seq == self.expected:
            self.expected = seq + len(data) & 0xFFFFFFFF
            if data and self.service and not self.ending:
                self.service.feed(data)
            if fin:
                self.expected = self.expected + 1 & 0xFFFFFFFF
                self._leave()
                self.close()
        if self.peer:
            self._send(self.next, ACK)  # also when it was a repeat or came too early

    def write(self, data: bytes):
        if not self.peer or not self.open or self.ending:
            return
        if len(self.unsent) + len(data) > self.most:
            return self.drop()
        self.unsent += data
        self._push()

    def close(self):
        """End the connection once everything is sent."""
        if self.peer and self.open and not self.ending:
            self.ending = True
            self._push()

    def _push(self):
        """Send what the client has room for."""
        if not self.open or not self.peer:
            return
        done = self.next - self.first & 0xFFFFFFFF
        if not done:
            self.last = self.clock()  # nothing was waiting, so the time to resend counts from now
        while done < len(self.unsent) and done < self.window:
            piece = self.unsent[done:min(done + SEGMENT, self.window)]
            self._send(self.next, PSH | ACK, piece)
            self.next = self.next + len(piece) & 0xFFFFFFFF
            done += len(piece)
        if self.ending and done == len(self.unsent):
            self._send(self.next, FIN | ACK)
            self.next = self.next + 1 & 0xFFFFFFFF

    def tick(self):
        if not self.waiting or self.clock() - self.last < RESEND:
            return
        self.last, self.resends = self.clock(), self.resends + 1
        if self.resends > MAX_RESENDS:
            return self.drop()
        if not self.open:
            return self._send(self.first, SYN | ACK)
        self.next = self.first
        self._push()

    def _send(self, seq, flags, data=b""):
        self.out.append(packet((SERVER, self.port), self.peer, seq, self.expected, flags, data))

    def _leave(self):
        service, self.service = self.service, None
        if service:
            service.leave()

    def drop(self):
        self.peer = None
        self._leave()


class Network:
    """Everything one client reaches in there: messaging, and the web proxy with many connections at once.
    ``visited(link)`` returns the service for a new connection to the proxy."""

    def __init__(self, connected, visited, clock=time.monotonic):
        self.messaging, self.visited, self.clock = Tunnel(connected, clock), visited, clock
        self.visits = {}  # both ports of the connection -> Tunnel

    def receive(self, raw: bytes):
        if len(raw) < 40 or (there := int.from_bytes(raw[22:24], "big")) not in WEB_PORTS or raw[0] != 0x45:
            return self.messaging.receive(raw)
        port, fresh = raw[20:24], raw[33] & (SYN | ACK | RST) == SYN
        if port not in self.visits:
            link = Tunnel(None, self.clock, there, MAX_PAGES)
            link.connected = lambda: self.visited(link)
            if fresh and len(self.visits) >= MAX_VISITS:
                return  # the client asks again in a few seconds
            self.visits[port] = link
        self.visits[port].receive(raw)

    def take(self) -> list:
        out = self.messaging.take()
        for port, link in list(self.visits.items()):
            out += link.take()
            if link.peer is None:
                del self.visits[port]
        return out

    @property
    def waiting(self) -> bool:
        return any(link.waiting for link in (self.messaging, *self.visits.values()))

    def tick(self):
        for link in (self.messaging, *self.visits.values()):
            link.tick()

    def drop(self):
        for link in (self.messaging, *self.visits.values()):
            link.drop()
        self.visits.clear()
