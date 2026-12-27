import os
import unittest

import files

DATA = b"\x0d[]\x8d\x08\x0eplain" + bytes(700) + bytes(range(256)) * 9 + b"]" * 40 + os.urandom(5000)


def as_aol_packs(data: bytes) -> bytes:
    """With repeats and escapes, as AOL sends files."""
    out, i = bytearray(), 0
    plain = files.pack
    while i < len(data):
        run = 1
        while run < 200 and data[i:i + 1] == data[i + run:i + run + 1]:
            run += 1
        if run > 3:
            out += plain(data[i:i + 1]) + plain(bytes([run - 1])) + b"\x5b"
        else:
            out += plain(data[i:i + run])
        i += run
    return bytes(out)


def requests(data: bytes, piece: int = 118, pieces: int = 8) -> list:
    """The numbered requests AOL makes of a file."""
    packed = as_aol_packs(data)
    parts = [packed[i:i + piece - 2] for i in range(0, len(packed), piece - 2)]
    records = [bytes([2 * (n == len(parts) - 1), len(part) + 2]) + part for n, part in enumerate(parts)]
    return [(n // pieces + 1).to_bytes(4, "big") + b"".join(records[n:n + pieces]) for n in range(0, len(records), pieces)]


def taken(blocks: list) -> bytes:
    """The file that AOL makes of blocks (kind and contents)."""
    unpacker = files.Unpacker(1 << 30)
    for i, block in enumerate(blocks):
        assert (block[:2] == files.LAST) == (i == len(blocks) - 1)
        unpacker.feed(block[2:])
    return bytes(unpacker.data)


class FileTests(unittest.TestCase):
    def test_from_aol(self):
        for piece, pieces in ((118, 8), (3, 1), (255, 30)):
            upload = files.Upload(len(DATA))
            for number, request in enumerate(requests(DATA, piece, pieces), 1):
                self.assertFalse(upload.finished)
                self.assertEqual(upload.feed(request)[:6], b"uM" + number.to_bytes(4, "big"))
            self.assertTrue(upload.finished)
            self.assertEqual(upload.data, DATA)

    def test_as_aol_sent_it(self):
        self.assertEqual(files.announced(bytes.fromhex("000070010004000007000000000000100b000063616c632e650000")), 94208)
        upload = files.Upload(202)
        upload.feed(bytes.fromhex("00000001" "0207" "4100c75b42"))  # the zero 200 times
        self.assertEqual(upload.data, b"A" + bytes(200) + b"B")

    def test_to_aol(self):
        for data in (DATA, b"x", bytes(files.SIZE), bytes(files.SIZE * files.GROUP), bytes(files.SIZE * files.GROUP + 1)):
            for locked in (False, True):
                download, groups = files.Download("a.bin", data, locked), []
                while group := download.next():
                    groups.append(group)
                blocks = [b for group in groups for b in group]
                self.assertEqual(b"".join(b[2:] for b in blocks) if locked else taken(blocks), data)
                for group in groups[:-1]:  # AOL answers the last block of each group, so there must be exactly one
                    self.assertEqual([b[:2] for b in group], [files.BLOCK] * (files.GROUP - 1) + [files.GROUP_END])
                self.assertTrue(all(len(b) <= 2 + 2 * files.SIZE for group in groups for b in group))

    def test_bytes_that_must_not_be_changed(self):
        self.assertEqual(files.pack(b"\x08\x0e"), b"\x08\x0e")
        with self.assertRaises(files.Unreadable):  # as in AOL, 5B is a repeat even after 5D
            files.Unpacker(9).feed(bytes([0x5D, 0x0E ^ 0x55]))

    def test_damaged(self):
        whole = requests(DATA)
        for bad in ([whole[1]], [whole[0], whole[0]], [whole[0][:4] + b"\0\1"], [whole[0][:4] + b"\0\x50abc"], [b"\0\0\0\1\2\3\x5b"],
                    [whole[0][:4] + b"\2\3A"], [b""]):
            upload = files.Upload(len(DATA))
            with self.assertRaises(files.Unreadable):
                for request in bad:
                    upload.feed(request)
        with self.assertRaises(files.Unreadable):  # tiny until unpacked
            upload = files.Upload(1000)
            for number in range(1, 99):
                upload.feed(number.to_bytes(4, "big") + b"\0\x05A\xff\x5b" * 20)


if __name__ == "__main__":
    unittest.main()
