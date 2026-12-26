"""Encrypt the trip between an AOL 7.0 client and the server.

Run this on a modern computer next to the old one (or on the PC hosting the virtual
machine). AOL connects to it as if it were the server; it passes everything on over TLS.

    python relay.py SERVER --cert server.crt --listen <address the old PC can reach>

server.crt is the server's certificate, copied from its owner. The relay accepts no
other, so nobody in between can pose as the server. The stretch between AOL and this
relay is NOT encrypted: keep it on the same computer or a network you trust.
"""
import argparse
import asyncio
import ssl
from pathlib import Path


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


async def start(host: str, port: int, context: ssl.SSLContext, listen: str, listen_port: int):
    async def handle(reader, writer):
        try:
            far_reader, far_writer = await asyncio.open_connection(host, port, ssl=context)
        except OSError as error:  # includes a certificate that does not match
            print(f"cannot reach the server securely: {error}", flush=True)
            writer.close()
            return
        print("connected, encrypted with", far_writer.get_extra_info("cipher")[1], flush=True)
        await asyncio.gather(pump(reader, far_writer), pump(far_reader, writer))
        print("disconnected", flush=True)

    return await asyncio.start_server(handle, listen, listen_port)


async def run(args):
    server = await start(args.server, args.port, tls_context(args.cert), args.listen, args.listen_port)
    print(f"AOL can connect to {args.listen}:{args.listen_port}, Ctrl+C to stop", flush=True)
    async with server:
        await server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("server", help="address of the AOL server")
    parser.add_argument("--port", type=int, default=5191, help="its encrypted port (default 5191)")
    parser.add_argument("--cert", type=Path, required=True, help="the server's certificate file")
    parser.add_argument("--listen", default="127.0.0.1", help="address AOL connects to (default: this PC only)")
    parser.add_argument("--listen-port", type=int, default=5190)
    try:
        asyncio.run(run(parser.parse_args()))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
