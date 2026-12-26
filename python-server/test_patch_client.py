import struct
import unittest

import patch_client

BASE, FLAG = 0x10000000, 0x2010  # FLAG is relative to BASE


def program(flag=FLAG, second=None, value=1):
    """A tiny stand-in for sec.cct: AOL's own code is not kept in this repository."""
    def reader(where, middle, after):
        return b"\x39\x05" + struct.pack("<I", BASE + where) + middle + b"\xe8\1\0\0\0\xc3" + after
    code = (reader(flag, b"\x74\x0d\xff\x74\x24\x08\xff\x74\x24\x08", b"\x55\x8b\xec")
            + reader(second or flag, b"\x74\x09\xff\x74\x24\x04", b"\x56\x8b\xf1"))
    head = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0" + struct.pack("<HH12xHH", 0x14C, 2, 0xE0, 0)
    head += bytes(28) + struct.pack("<I", BASE) + bytes(0xE0 - 32)
    for name, start, raw in ((b".text", 0x1000, 0x400), (b".data", 0x2000, 0x600)):
        head += name.ljust(8, b"\0") + struct.pack("<IIII16x", 0x200, start, 0x200, raw)
    data = bytearray(0x200)
    data[0x10:0x14] = struct.pack("<I", value)
    return head.ljust(0x400, b"\0") + code.ljust(0x200, b"\0") + bytes(data)


class PatchTests(unittest.TestCase):
    def test_changes_one_byte_and_undoes_it(self):
        original = program()
        patched = patch_client.patch(original)
        self.assertEqual([i for i, (a, b) in enumerate(zip(original, patched)) if a != b], [0x610])
        self.assertEqual(patch_client.patch(patched), patched)
        self.assertEqual(patch_client.patch(patched, undo=True), original)

    def test_unknown_build_is_reported_as_untested(self):
        self.assertIsNone(patch_client.tested_build(program()))

    def test_refuses_when_not_certain(self):
        cases = {"empty": b"", "text": b"short", "readers disagree": program(second=0x2020),
                 "found twice": program() + program()[0x400:0x600], "odd value": program(value=7),
                 "not in the file": program(flag=0x9000), "cut short": program()[:0x500], "not a program": program()[0x400:]}
        for name, data in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                patch_client.patch(data)


if __name__ == "__main__":
    unittest.main()
