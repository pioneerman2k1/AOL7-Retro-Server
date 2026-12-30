"""Encrypt the trip between an AOL 7.0 client and the server.

Run this on a modern computer next to the old one (or on the PC hosting the virtual
machine). AOL connects to it as if it were the server; it passes everything on over TLS.

    python relay.py SERVER --cert server.crt --listen <address the old PC can reach>

With more than one SERVER, each sign-on uses the first that answers, in the order given:

    python relay.py SERVER1 SERVER2 --cert server1.crt server2.crt --listen ...

server.crt is the server's certificate, copied from its owner. The relay accepts no
other, so nobody in between can pose as the server. The stretch between AOL and this
relay is NOT encrypted: keep it on the same computer or a network you trust.
"""
import argparse
import asyncio
import socket
import ssl
from pathlib import Path

import p3

PATIENCE = 5  # seconds for a server to answer


def tls_context(cert: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False  # the exact certificate is required instead of a name
    context.load_verify_locations(cert)
    return context


class Watch:
    """Follows what the server says, to sign AOL off if the server disappears: AOL does not notice that by itself."""
    SIGN_OFF = b"XS\0"

    def __init__(self):
        self.buf, self.last, self.over = bytearray(), None, False

    def feed(self, data: bytes):
        self.buf += data
        while self.buf:
            if self.buf[0] == 0x2A:  # FLAP, US builds
                size = 6 + int.from_bytes(self.buf[4:6], "big")
                if len(self.buf) < max(size, 6):
                    return
                self.last, payload = bytes(self.buf[:6]), self.buf[6:size]
                self.over = payload[:2] == b"XS"
                del self.buf[:size]
            else:
                item = p3.decode(self.buf)
                if item is None:
                    return
                if isinstance(item, p3.Frame):
                    self.last = item
                    self.over = self.over or item.payload[:2] == b"XS"

    def goodbye(self) -> bytes:
        if self.last is None or self.over:
            return b""
        if isinstance(self.last, bytes):
            number = int.from_bytes(self.last[2:4], "big") + 1 & 0xFFFF
            return b"\x2a\2" + number.to_bytes(2, "big") + len(self.SIGN_OFF).to_bytes(2, "big") + self.SIGN_OFF
        return p3.encode(p3.Frame(p3.next_seq(self.last.tx), self.last.rx, p3.DATA, self.SIGN_OFF, no_crc=self.last.no_crc))


def keep_alive(writer):
    """Find out within about two minutes that the other computer or the network is gone."""
    s = writer.get_extra_info("socket")
    s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for name, value in (("TCP_KEEPIDLE", 60), ("TCP_KEEPINTVL", 15), ("TCP_KEEPCNT", 4)):
        if hasattr(socket, name):
            s.setsockopt(socket.IPPROTO_TCP, getattr(socket, name), value)


async def pump(reader, writer, watch: Watch = None):
    try:
        while data := await reader.read(4096):
            if watch:
                watch.feed(data)
            writer.write(data)
            await writer.drain()
    except OSError:
        pass  # one side went away; closing below ends the other
    finally:
        if watch and not writer.is_closing():
            writer.write(watch.goodbye())
        writer.close()


async def connect(servers: list):
    """Streams to the first of these (address, port, context) that answers with its certificate, or None."""
    for host, port, context in servers:
        try:
            streams = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=context), PATIENCE)
        except (OSError, asyncio.TimeoutError) as error:  # includes a certificate that does not match
            print(f"cannot reach {host} securely: {error or 'no answer'}", flush=True)
        else:
            print("connected to", host, flush=True)
            return streams
    return None


async def start(servers: list, listen: str, listen_port: int):
    async def handle(reader, writer):
        streams = await connect(servers)
        if not streams:
            writer.close()
            return
        far_reader, far_writer = streams
        keep_alive(far_writer)
        print("encrypted with", far_writer.get_extra_info("cipher")[1], flush=True)
        await asyncio.gather(pump(reader, far_writer), pump(far_reader, writer, Watch()))
        print("disconnected", flush=True)

    return await asyncio.start_server(handle, listen, listen_port)


async def run(args):
    certs = args.cert * len(args.server) if len(args.cert) == 1 else args.cert
    servers = [(host, args.port, tls_context(cert)) for host, cert in zip(args.server, certs)]
    server = await start(servers, args.listen, args.listen_port)
    print(f"AOL can connect to {args.listen}:{args.listen_port}, Ctrl+C to stop", flush=True)
    async with server:
        await server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("server", nargs="+", help="address of the AOL server; more than one: in order of preference")
    parser.add_argument("--port", type=int, default=5191, help="its encrypted port (default 5191), the same for all")
    parser.add_argument("--cert", type=Path, required=True, nargs="+",
                        help="the server's certificate file; one per server, in the same order")
    parser.add_argument("--listen", default="127.0.0.1", help="address AOL connects to (default: this PC only)")
    parser.add_argument("--listen-port", type=int, default=5190)
    args = parser.parse_args()
    if len(args.cert) not in (1, len(args.server)):
        parser.error("give one --cert file for each server")
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
