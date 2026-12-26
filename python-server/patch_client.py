"""Turn off the security handshake in your own copy of the AOL 7.0 client.

The client will not sign on until a server completes a handshake this server
cannot perform. A flag in tool\\sec.cct decides whether it runs; this sets the
flag to 0, so the client skips it. The client then encrypts nothing itself: use
relay.py when connecting beyond a network you trust.

    python patch_client.py "C:\\Program Files\\AOL 7.0\\tool\\sec.cct"
    python patch_client.py --undo <file>
"""
import argparse
import hashlib
from pathlib import Path

ORIGINAL = "2ed754bbdcc53943703e2ef8ff593b8462074c58"  # SHA-1, AOL 7.0 rev. 4114.540
OFFSET = 0x236D4


def patch(data: bytes, undo: bool = False) -> bytes:
    """Return the changed file. Raises ValueError for any file but the known one."""
    restored = data[:OFFSET] + b"\x01" + data[OFFSET + 1:]
    if hashlib.sha1(restored).hexdigest() != ORIGINAL:
        raise ValueError("this is not the sec.cct the patch was made for; nothing changed")
    return restored if undo else data[:OFFSET] + b"\x00" + data[OFFSET + 1:]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("file", type=Path, help="path to sec.cct (close AOL first)")
    parser.add_argument("--undo", action="store_true", help="put the original byte back")
    args = parser.parse_args()
    try:
        args.file.write_bytes(patch(args.file.read_bytes(), args.undo))
    except (OSError, ValueError) as error:
        raise SystemExit(f"error: {error}")
    print("restored" if args.undo else "patched", args.file)


if __name__ == "__main__":
    main()
