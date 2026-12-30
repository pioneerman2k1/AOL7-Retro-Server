"""Turn off the security handshake in your own copy of the AOL 7.0 client.

The client will not sign on until a server completes a handshake this server
cannot perform. A flag in tool\\sec.cct decides whether it runs; this sets the
flag to 0, so the client skips it. The client then encrypts nothing itself: use
relay.py when connecting beyond a network you trust.

    python patch_client.py --check <file>     only look, change nothing
    python patch_client.py "C:\\Program Files\\AOL 7.0\\tool\\sec.cct"
    python patch_client.py --undo <file>

The flag is found through two pieces of code that read it, so builds that keep it at
another position can work too. If anything is not as expected, nothing is changed.
"""
import argparse
import hashlib
import re
import struct
from pathlib import Path

TESTED = {  # SHA-1 of the original sec.cct
    "2ed754bbdcc53943703e2ef8ff593b8462074c58": "revision 4114.540, UK",
    "008bcc53b0cbde7e2027a451ae155b00cc7c86d9": "revision 4114.566, US, and version 7.00.000, Germany",
    "7dabfb9862fc329664259a62ba66be083038defe": "revision 4114.68a, Canada",
}
# cmp [flag], eax / je / push the arguments / call the handshake code / ret, then how that code begins
READERS = [re.compile(rb"\x39\x05(.{4})\x74\x0d\xff\x74\x24\x08\xff\x74\x24\x08\xe8.{4}\xc3\x55\x8b\xec", re.S),
           re.compile(rb"\x39\x05(.{4})\x74\x09\xff\x74\x24\x04\xe8.{4}\xc3\x56\x8b\xf1", re.S)]


def file_offset(data: bytes, address: int) -> int:
    """Where a memory address of this Windows program is stored in its file."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[:2] != b"MZ" or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("this is not a Windows program file")
    count, optional_size = struct.unpack_from("<H12xH", data, pe + 6)
    relative = address - struct.unpack_from("<I", data, pe + 24 + 28)[0]
    for i in range(count):
        start, size, raw = struct.unpack_from("<III", data, pe + 24 + optional_size + 40 * i + 12)
        if start <= relative and relative + 4 <= start + size:
            return raw + relative - start
    raise ValueError("the flag is not stored in the file")


def find_flag(data: bytes) -> int:
    """Return the file offset of the flag. Raises ValueError unless it is certain."""
    try:
        found = [reader.findall(data) for reader in READERS]
        if any(len(matches) != 1 for matches in found) or found[0] != found[1]:
            raise ValueError("the security flag was not found; this build is not supported")
        offset = file_offset(data, struct.unpack("<I", found[0][0])[0])
        value = struct.unpack_from("<I", data, offset)[0]
    except struct.error:
        raise ValueError("this file is damaged or not a Windows program file") from None
    if value not in (0, 1):
        raise ValueError("the security flag has an unexpected value")
    return offset


def patch(data: bytes, undo: bool = False) -> bytes:
    """Return the file with the flag off, or on again. Raises ValueError if it cannot be found."""
    offset = find_flag(data)
    return data[:offset] + (b"\x01" if undo else b"\x00") + data[offset + 1:]


def tested_build(data: bytes):
    """The name of the build if it was tried with the server, else None."""
    return TESTED.get(hashlib.sha1(patch(data, undo=True)).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("file", type=Path, help="path to sec.cct (close AOL first)")
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--check", action="store_true", help="say whether the file is supported, change nothing")
    choice.add_argument("--undo", action="store_true", help="put the original byte back")
    args = parser.parse_args()
    try:
        data = args.file.read_bytes()
        offset, build = find_flag(data), tested_build(data)
        if not args.check:
            args.file.write_bytes(patch(data, args.undo))
    except (OSError, ValueError) as error:
        raise SystemExit(f"error: {error}; nothing changed")
    print(f"build: {build}" if build else "build: not tested yet, please report whether it works")
    if args.check:
        print(f"flag found at 0x{offset:X}, handshake is {'on' if data[offset] else 'off (patched)'}")
    else:
        print("restored" if args.undo else "patched", args.file)


if __name__ == "__main__":
    main()
