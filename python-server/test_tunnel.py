import os
import unittest

import tunnel
from tunnel import ACK, AOL, FIN, PORT, RST, SERVER, SYN, Tunnel, packet, read


class Echo:
    """Sends back what it gets."""

    def __init__(self, link):
        self.link, self.got, self.left = link, b"", 0

    def feed(self, data):
        self.got += data
        self.link.write(data)

    def leave(self):
        self.left += 1


class Caller:
    """AOL's side of one connection."""

    def __init__(self, link, port=1030, window=8192, there=PORT):
        self.there = SERVER, there
        self.link, self.me, self.window = link, (AOL, port), window
        self.seq, self.expected, self.got, self.flags = 0xFFFFFFF0, 0, b"", 0  # near the wrap on purpose

    def send(self, flags, data=b""):
        raw = bytearray(packet(self.me, self.there, self.seq, self.expected, flags, data))
        raw[34:36] = self.window.to_bytes(2, "big")
        raw[36:38] = b"\0\0"
        raw[36:38] = tunnel.checksum(bytes(raw[12:20]) + b"\0\x06" + (len(raw) - 20).to_bytes(2, "big") + raw[20:]).to_bytes(2, "big")
        self.link.receive(bytes(raw))
        self.seq = self.seq + len(data) + bool(flags & (SYN | FIN)) & 0xFFFFFFFF

    def hear(self, lose=lambda number: False):
        """Take in what the server sends, answering until it is quiet."""
        number = 0
        while packets := self.link.take():
            fresh = False
            for raw in packets:
                number += 1
                source, target, seq, ack, flags, _, data = read(raw)
                assert (source, target) == (self.there, self.me)
                if lose(number):
                    continue
                self.flags |= flags
                if flags & SYN:
                    self.expected = seq
                if seq == self.expected:
                    self.got += data
                    size = len(data) + bool(flags & (SYN | FIN))
                    self.expected = seq + size & 0xFFFFFFFF
                    fresh = fresh or size > 0
            if fresh:
                self.send(ACK)

    def connect(self):
        self.send(SYN)
        self.hear()
        return self


class FieldTests(unittest.TestCase):
    def test_lengths_as_aol_writes_them(self):
        self.assertEqual(tunnel.field(0, bytes(0x50))[:2].hex(), "0050")
        self.assertEqual(tunnel.field(0, bytes(0x9E))[:3].hex(), "00809e")

    def test_round_trip(self):
        for size in (0, 1, 127, 128, 255, 256, 576, 1500):
            data = os.urandom(size)
            self.assertEqual(tunnel.fields(tunnel.field(0, data) + tunnel.field(8, b"")), [(0, data), (8, b"")])

    def test_damaged(self):
        self.assertEqual(tunnel.fields(bytes.fromhex("0304c0000202 0080")), [(3, AOL)])
        for _ in range(2000):
            tunnel.fields(os.urandom(20))


class TunnelTests(unittest.TestCase):
    def setUp(self):
        self.now, self.services = 0, []
        self.link = Tunnel(self.connected, lambda: self.now)

    def connected(self):
        self.services.append(Echo(self.link))
        return self.services[-1]

    def test_real_packet_from_aol(self):
        raw = bytes.fromhex("450000303b00400080063bc4c0000202c00002010402144600020d0e0000000070022000bbb70000020403c001010402")
        self.assertEqual(read(raw), ((AOL, 1026), (SERVER, PORT), 0x20D0E, 0, SYN, 8192, b""))
        self.link.receive(raw)
        [answer] = self.link.take()
        self.assertEqual(read(answer)[3:5], (0x20D0F, SYN | ACK))

    def test_both_ways_and_close(self):
        caller = Caller(self.link).connect()
        caller.send(ACK, b"hello")
        caller.hear()
        self.assertEqual((self.services[0].got, caller.got), (b"hello", b"hello"))
        caller.send(FIN | ACK)
        caller.hear()
        self.assertTrue(caller.flags & FIN)
        self.assertEqual((self.services[0].left, self.link.peer), (1, None))

    def test_long_data_fits_the_window(self):
        for window in (100, 700, 8192):
            caller, data = Caller(self.link, window, window).connect(), os.urandom(20000)
            self.link.write(data)
            self.assertLessEqual(sum(len(p) - 40 for p in self.link.out), window)
            caller.hear()
            self.assertEqual(caller.got, data)

    def test_lost_packets_are_sent_again(self):
        caller, data = Caller(self.link).connect(), os.urandom(9000)
        self.link.write(data)
        caller.hear(lambda number: number % 3 == 0)
        for _ in range(30):
            self.now += tunnel.RESEND
            self.link.tick()
            caller.hear(lambda number: number % 5 == 4)
        self.assertEqual(caller.got, data)
        self.assertFalse(self.link.waiting)

    def test_no_resend_right_after_a_quiet_spell(self):
        Caller(self.link).connect()
        self.now += 100
        self.link.write(b"hello")
        self.link.tick()
        self.assertEqual(len(self.link.take()), 1)
        self.now += tunnel.RESEND
        self.link.tick()
        self.assertEqual(len(self.link.take()), 1)

    def test_repeats_and_gaps_are_not_delivered_twice(self):
        caller = Caller(self.link).connect()
        start = caller.seq
        for seq, data in ((0, b"ab"), (0, b"ab"), (5, b"xx"), (2, b"cd")):
            caller.seq = start + seq & 0xFFFFFFFF
            caller.send(ACK, data)
        self.assertEqual(self.services[0].got, b"abcd")

    def test_silent_client_is_given_up(self):
        Caller(self.link).connect()
        self.link.write(b"hello?")
        for _ in range(tunnel.MAX_RESENDS + 1):
            self.now += tunnel.RESEND
            self.link.tick()
        self.assertEqual((self.services[0].left, self.link.peer), (1, None))

    def test_client_that_does_not_read_is_given_up(self):
        Caller(self.link, window=0).connect()
        for _ in range(20):
            self.link.write(bytes(tunnel.MAX_WAITING // 16))
        self.assertIsNone(self.link.peer)

    def test_server_closes_after_the_last_data(self):
        caller = Caller(self.link).connect()
        self.link.write(b"bye")
        self.link.close()
        self.link.write(b"too late")
        caller.hear()
        self.assertEqual((caller.got, caller.flags & FIN), (b"bye", FIN))
        self.assertIsNone(self.link.peer)

    def test_new_connection_replaces_the_old(self):
        Caller(self.link, 1030).connect()
        caller = Caller(self.link, 1031).connect()
        caller.send(ACK, b"hi")
        self.assertEqual([(s.got, s.left) for s in self.services], [(b"", 1), (b"hi", 0)])
        Caller(self.link, 1030).send(ACK, b"old")
        self.assertTrue(read(self.link.take()[-1])[4] & RST)
        Caller(self.link, 1031).send(RST)
        self.assertEqual(self.services[1].left, 1)

    def test_nothing_else_is_reachable(self):
        ask = lambda source, target: self.link.receive(packet(source, target, 1, 0, SYN))
        ask((AOL, 1030), (SERVER, 80))
        ask((AOL, 1030), (bytes([10, 0, 0, 1]), PORT))
        ask((bytes([10, 0, 0, 1]), 1030), (SERVER, PORT))
        self.link.receive(bytes.fromhex("4500001c3e00000080015adcc0000202e00000020a00f5ff00000000"))  # not TCP
        self.assertEqual((self.link.take(), self.services), ([], []))

    def test_damaged_packets_are_ignored(self):
        good = packet((AOL, 1030), (SERVER, PORT), 1, 0, SYN)
        for i in range(len(good)):
            self.link.receive(good[:i])
            self.link.receive(good[:i] + bytes([good[i] ^ 0x55]) + good[i + 1:])
        for _ in range(2000):
            self.link.receive(os.urandom(60))
        self.assertEqual((self.link.take(), self.services), ([], []))


if __name__ == "__main__":
    unittest.main()
