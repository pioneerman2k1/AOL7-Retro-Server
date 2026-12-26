"""AOL 7.0 server: brings the P3 link up, answers sign-on, records traffic.

Screen names and passwords are managed with accounts.py. The client must first have its security handshake turned off (patch_client.py).

AOL itself sends everything unencrypted. For use beyond one trusted network, give
--cert and --key: the port then speaks TLS only, and each client connects through
relay.py. Passwords are left out of the captures.
"""
import argparse
import json
import os
import socketserver
import ssl
import sys
import time
from pathlib import Path

import accounts
import fdo
import p3
import pages
import windows

FLAP = 0x2A  # AOL 7.0 opens with an OSCAR-style FLAP frame: 2A, channel, seq, length
HELLO, FLAP_DATA = 1, 2  # channels. After the hello, UK builds switch to P3 and US builds stay with FLAP
MAX_TRIES = 3  # wrong passwords per connection
MAX_STREAM = 900  # longer atom streams are sent in numbered pieces
FLAP_VERSION = bytes.fromhex("00000001")


class Link:
    """Protocol state for one connection. No I/O, so it can be tested directly."""

    def __init__(self, record=lambda entry: None, members: accounts.Accounts = None):
        self.members = members or accounts.Accounts()
        self.tries = 0
        self.online = False  # what the client shows; members have a name as well
        self.buf = bytearray()
        self.tx = self.rx = p3.SEQ_MAX  # last DATA seq we sent / accepted
        self.record = record
        self.flap_seq = 0
        self.flap = False  # True once the client sends its requests in FLAP frames
        self.no_crc = False
        self.stream_id = 0
        self.name = None  # screen name, once signed on

    def feed(self, data: bytes) -> bytes:
        self.buf += data
        out = b""
        while len(self.buf) >= 6 and self.buf[0] == FLAP:
            end = 6 + int.from_bytes(self.buf[4:6], "big")
            if len(self.buf) < end:
                return out
            out += self._flap(self.buf[1], bytes(self.buf[6:end]))
            del self.buf[:end]
        if self.buf[:1] == bytes([FLAP]):
            return out  # wait for the rest of the header
        while (item := p3.decode(self.buf)) is not None:
            if isinstance(item, bytes):
                self.record({"dir": "rx-junk", "hex": item.hex()})
                continue
            self.record({"dir": "rx", "type": item.name, "tx": item.tx, "rx": item.rx, "crc_ok": item.crc_ok,
                         "payload": self._loggable(item.payload)})
            out += self._reply(item)
        return out

    @staticmethod
    def _loggable(payload: bytes) -> str:
        if payload[:2] in (b"Dd", windows.SIGN_ON):  # these hold a password
            return payload[:2].decode() + " (not saved)"
        return payload.hex()

    def _flap(self, channel: int, data: bytes) -> bytes:
        self.record({"dir": "rx", "type": f"FLAP{channel}", "payload": self._loggable(data)})
        if channel == HELLO and data == FLAP_VERSION:
            return self._send_flap(HELLO, data)
        if channel == FLAP_DATA:  # holds the same request a P3 DATA frame would
            self.flap = True
            return self._token(data[:2], data[4:])
        return b""

    def _send_flap(self, channel: int, data: bytes) -> bytes:
        raw = bytes([FLAP, channel]) + self.flap_seq.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data
        self.flap_seq = (self.flap_seq + 1) & 0xFFFF
        self.record({"dir": "tx", "type": f"FLAP{channel}", "hex": raw.hex()})
        return raw

    def _reply(self, frame: p3.Frame) -> bytes:
        self.no_crc = self.no_crc or frame.no_crc
        if not frame.crc_ok:
            return self._send(p3.NAK, b"\x01")
        if frame.kind in (p3.INIT, p3.HBEAT):
            return self._send(p3.ACK)
        if frame.kind == p3.DATA:
            if frame.tx != p3.next_seq(self.rx):
                return self._send(p3.NAK, b"\x02")
            self.rx = frame.tx
            return self._send(p3.ACK) + self._token(frame.payload[:2], frame.payload[4:])
        return b""  # ACK, NAK and unknown types need no answer

    def _token(self, token: bytes, body: bytes) -> bytes:
        """Answer one request. Bytes 2-3 of the payload, a stream id, are not needed yet."""
        if token == b"Uz":  # closing AOL: it waits for the server to sign it off
            return self._sign_off()
        if self.name is None:
            if token in (b"Dd", windows.SIGN_ON):
                return self._sign_on(body)
            if not self.online or token == b"Tr":
                return b""
            return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))  # nothing works before sign-on
        if token == b"Kk":
            return self._keyword(body)
        if token == windows.OPEN_PAGE:
            return self._button(body)
        if token == b"Tr":  # sent every minute or so; expects nothing
            return b""
        self.record({"dir": "note", "type": "not supported", "payload": token.decode("latin-1")})
        return self._stream(fdo.stream(fdo.atom(fdo.WAIT_OFF)))

    def _fields(self, body: bytes) -> dict:
        """The last value of each atom kind, plus every form field under "text"."""
        try:
            atoms = fdo.decode(body)
        except ValueError as error:
            self.record({"dir": "note", "type": "unreadable", "payload": str(error)})
            return {"text": []}
        return {**dict(atoms), "text": [d.decode("latin-1").strip(" \0") for k, d in atoms if k == fdo.DE_DATA]}

    def _sign_on(self, body: bytes) -> bytes:
        """AOL sends a name and password, or "New User" and a blank one for "Existing
        Member". Without a correct pair the client gets a form to fill in."""
        if self.tries >= MAX_TRIES:
            return self._sign_off()
        name, password = (self._fields(body)["text"] + ["", ""])[:2]
        out = b"" if self.online else self._stream(fdo.stream(fdo.atom(fdo.ASYNC_ONLINE), fdo.atom(fdo.WAIT_OFF)))
        self.online = True
        message = "Enter your screen name and password."
        if name and password:
            self.name = self.members.check(name, password)
            self.record({"dir": "note", "type": "sign-on" if self.name else "refused", "payload": name[:16]})
            if self.name:
                return out + self._stream(windows.close("signon")) + self._open("welcome")
            self.tries += 1
            if self.tries >= MAX_TRIES:
                return out + self._sign_off()
            message = "That screen name and password do not match an account. Please try again."
        form = windows.sign_on_form(message, 16, accounts.MAX_PASSWORD)
        return out + self._stream(windows.close("signon")) + self._stream(form)

    def _sign_off(self) -> bytes:
        self.name = None
        return self._data(b"XS\0")

    def _keyword(self, body: bytes) -> bytes:
        fields = self._fields(body)
        return self._open((fields["text"] or [""])[0], fields.get(windows.RESPONSE_ID, b""))

    def _button(self, body: bytes) -> bytes:
        fields = self._fields(body)
        number = int.from_bytes(fields.get(fdo.DE_DATA, b""), "big")
        key = next((k for k in pages.keywords() if windows.number(k) == number), "")
        return self._open(key, fields.get(windows.RESPONSE_ID, b""))

    def _open(self, keyword: str, response_id: bytes = b"") -> bytes:
        self.record({"dir": "note", "type": "keyword", "payload": keyword})
        return b"".join(self._stream(s) for s in pages.open_page(keyword, self.name, response_id))

    def _stream(self, atoms: bytes) -> bytes:
        """Run an atom stream on the client: token aT, or numbered at pieces when it is long."""
        if len(atoms) <= MAX_STREAM:
            return self._data(b"aT" + atoms)
        self.stream_id += 1
        head = b"at" + self.stream_id.to_bytes(4, "big")
        return b"".join(self._data(head + piece) for piece in fdo.split(atoms, MAX_STREAM))

    def _data(self, payload: bytes) -> bytes:
        if self.flap:
            return self._send_flap(FLAP_DATA, payload)
        self.tx = p3.next_seq(self.tx)
        return self._send(p3.DATA, payload)

    def _send(self, kind: int, payload: bytes = b"") -> bytes:
        frame = p3.Frame(self.tx, self.rx, kind, payload, no_crc=self.no_crc)
        raw = p3.encode(frame)
        self.record({"dir": "tx", "type": frame.name, "hex": raw.hex()})
        return raw


class Handler(socketserver.BaseRequestHandler):
    def setup(self):
        if self.server.tls:  # here, not on accept, so a slow client cannot hold up the others
            self.request.settimeout(10)
            self.request = self.server.tls.wrap_socket(self.request, server_side=True)
            self.request.settimeout(None)

    def handle(self):
        folder = self.server.captures
        path = folder / f"{time.strftime('%Y%m%d-%H%M%S')}-{self.client_address[1]}.jsonl"
        print(f"connect {self.client_address[0]} -> {path}", flush=True)
        with path.open("a", encoding="utf-8") as log:

            def record(entry):
                log.write(json.dumps({"t": round(time.time(), 3), **entry}) + "\n")
                log.flush()
                print(entry["dir"], entry.get("type", ""), entry.get("payload", entry.get("hex", ""))[:64], flush=True)

            link = Link(record, self.server.members)
            try:
                while data := self.request.recv(4096):
                    if reply := link.feed(data):
                        self.request.sendall(reply)
            except OSError as error:
                print(f"connection lost: {error}", flush=True)
        print("disconnected", flush=True)

    def finish(self):
        self.request.close()  # the TLS socket is a new object the base class does not know


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # restart at once; on Windows this would let two servers share a port

    def __init__(self, address, captures: Path, tls: ssl.SSLContext = None, members: accounts.Accounts = None):
        captures.mkdir(parents=True, exist_ok=True)
        self.captures = captures
        self.tls = tls
        self.members = members or accounts.Accounts()
        super().__init__(address, Handler)

    def handle_error(self, request, client_address):
        print(f"{client_address[0]}: {sys.exc_info()[1]!r}", flush=True)


def tls_context(cert: Path, key: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this PC only)")
    parser.add_argument("--port", type=int, default=5190)
    parser.add_argument("--captures", type=Path, default=Path(__file__).with_name("captures"))
    parser.add_argument("--accounts", type=Path, default=accounts.FILE, help="accounts file (see accounts.py)")
    parser.add_argument("--cert", type=Path, help="certificate file: accept only encrypted connections")
    parser.add_argument("--key", type=Path, help="private key that goes with --cert")
    args = parser.parse_args()
    if bool(args.cert) != bool(args.key):
        parser.error("--cert and --key go together")
    tls = tls_context(args.cert, args.key) if args.cert else None
    members = accounts.Accounts(args.accounts)
    if not members.load():
        print("no accounts yet, so nobody can sign on: python accounts.py add NAME", flush=True)
    with Server((args.host, args.port), args.captures, tls, members) as server:
        print(f"listening on {args.host}:{args.port} ({'TLS' if tls else 'not encrypted'}), Ctrl+C to stop", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
