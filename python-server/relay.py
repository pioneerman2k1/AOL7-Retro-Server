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
import ssl
from pathlib import Path

PATIENCE = 5  # seconds for a server to answer


def tls_context(cert: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False  # the exact certificate is required instead of a name
    context.load_verify_locations(cert)
    return context


async def pump(reader, writer):
    try:
        while data := await reader.read(4096):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass  # one side went away; closing below ends the other
    finally:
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
        print("encrypted with", far_writer.get_extra_info("cipher")[1], flush=True)
        await asyncio.gather(pump(reader, far_writer), pump(far_reader, writer))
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
