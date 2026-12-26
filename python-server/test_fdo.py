import unittest

import fdo


class Protocols(unittest.TestCase):
    def test_protocol_above_31_gets_a_prefix(self):
        self.assertEqual(fdo.atom(fdo.BUDDY_CONNECT, b"hi"), b"\xf0\x09\x01\x02hi")
        self.assertEqual(fdo.atom((31, 1)), b"\x1f\x01\x00")

    def test_every_protocol_reads_back_and_only_once(self):
        for protocol in range(128):
            atoms = [((protocol, 200), b"x"), (fdo.END, b"")]
            self.assertEqual(fdo.decode(b"".join(fdo.atom(*a) for a in atoms)), atoms)

    def test_prefix_alone_is_refused(self):
        with self.assertRaises(ValueError):
            fdo.decode(b"\xf0")


if __name__ == "__main__":
    unittest.main()
