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

    def test_long_fields_in_pieces(self):
        a = fdo.atom
        atoms = [(fdo.START, b""), ((1, 10), b"\1"), (fdo.LARGE, b"\3\1"), (fdo.LARGE_PART, b"ab"), (fdo.LARGE_PART, b"cd"), (fdo.LARGE_END, b"e"), (fdo.END, b"")]
        self.assertEqual(fdo.whole(fdo.decode(b"".join(a(*x) for x in atoms))), [atoms[0], atoms[1], (fdo.DE_DATA, b"abcde"), atoms[-1]])
        self.assertEqual(fdo.whole([(fdo.LARGE, b""), (fdo.LARGE_END, b"x"), (fdo.LARGE, b"\3\1")]), [(fdo.LARGE, b""), (fdo.LARGE_END, b"x")])


if __name__ == "__main__":
    unittest.main()
