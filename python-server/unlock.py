"""Opens instant messages that a member's relay has locked for the bot (bot.py), and locks its answers. Other people's cannot be opened here.

How they are locked is described in setup-tool/seal.c: ML-KEM-768 (FIPS 203), X25519, HKDF-SHA256 and ChaCha20-Poly1305.
Python has none of these built in except the hashes, so this is slow, but fast enough to read a chat. It is not meant for
anything else: nothing here hides how long a step takes.
"""
import hashlib
import hmac
import secrets
import struct

from sealed import BOX_SIZE, HEAD_SIZE, TAG_SIZE

SEED_SIZE = 96  # 64 bytes for ML-KEM, 32 for X25519
Q, K, N = 3329, 3, 256
KEM_PUBLIC, KEM_BOX = 1184, 1088
LABEL = b"AOL7 server mail 1\0"
VERSION, HASH_AT, LABEL_SIZE = 2, HEAD_SIZE - 32, 200
BASE = (9).to_bytes(32, "little")


class Locked(Exception):
    """The message is damaged, or was not locked for this key."""


# ML-KEM-768

ZETAS = [pow(17, int(f"{i:07b}"[::-1], 2), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * int(f"{i:07b}"[::-1], 2) + 1, Q) for i in range(128)]


def _ntt(f):
    f, i, size = f[:], 1, 128
    while size >= 2:
        for start in range(0, N, 2 * size):
            z = ZETAS[i]
            i += 1
            for j in range(start, start + size):
                t = z * f[j + size] % Q
                f[j + size], f[j] = (f[j] - t) % Q, (f[j] + t) % Q
        size //= 2
    return f


def _back(f):
    f, i, size = f[:], 127, 2
    while size <= 128:
        for start in range(0, N, 2 * size):
            z = ZETAS[i]
            i -= 1
            for j in range(start, start + size):
                t = f[j]
                f[j], f[j + size] = (t + f[j + size]) % Q, z * (f[j + size] - t) % Q
        size *= 2
    return [x * 3303 % Q for x in f]


def _times(a, b):
    out = []
    for i in range(128):
        a0, a1, b0, b1 = a[2 * i], a[2 * i + 1], b[2 * i], b[2 * i + 1]
        out += [(a0 * b0 + a1 * b1 * GAMMAS[i]) % Q, (a0 * b1 + a1 * b0) % Q]
    return out


def _sum(*lists):
    return [sum(values) % Q for values in zip(*lists)]


def _dot(a, b):
    return _sum(*map(_times, a, b))


def _pack(values, bits):
    return sum(v << (bits * i) for i, v in enumerate(values)).to_bytes(len(values) * bits // 8, "little")


def _unpack(data, bits):
    whole, mask = int.from_bytes(data, "little"), (1 << bits) - 1
    return [whole >> (bits * i) & mask for i in range(N)]


def _squeeze(values, bits):
    return [((v << bits) + Q // 2) // Q % (1 << bits) for v in values]


def _stretch(values, bits):
    return [(v * Q + (1 << (bits - 1))) >> bits for v in values]


def _uniform(seed):
    data, out, i = hashlib.shake_128(seed).digest(1344), [], 0
    while len(out) < N:
        if i + 3 > len(data):
            data = hashlib.shake_128(seed).digest(2 * len(data))
        a, b, c = data[i:i + 3]
        out += [v for v in (a | (b & 15) << 8, b >> 4 | c << 4) if v < Q]
        i += 3
    return out[:N]


def _noise(seed, number):
    whole = int.from_bytes(hashlib.shake_256(seed + bytes([number])).digest(128), "little")
    return [((whole >> 4 * i & 1) + (whole >> 4 * i + 1 & 1) - (whole >> 4 * i + 2 & 1) - (whole >> 4 * i + 3 & 1)) % Q for i in range(N)]


def _matrix(rho):
    return [[_uniform(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


def _parts(data, bits):
    size = 32 * bits
    return [_unpack(data[i:i + size], bits) for i in range(0, K * size, size)]


def _kem_keys(seed):
    """(public key, secret vector)"""
    both = hashlib.sha3_512(seed[:32] + bytes([K])).digest()
    rho, sigma = both[:32], both[32:]
    s = [_ntt(_noise(sigma, i)) for i in range(K)]
    e = [_ntt(_noise(sigma, K + i)) for i in range(K)]
    t = [_sum(_dot(row, s), e[i]) for i, row in enumerate(_matrix(rho))]
    return b"".join(_pack(v, 12) for v in t) + rho, s


def _kem_lock(public, message, coins):
    t, rho = _parts(public, 12), public[-32:]
    y = [_ntt(_noise(coins, i)) for i in range(K)]
    a = _matrix(rho)
    u = [_sum(_back(_dot([a[j][i] for j in range(K)], y)), _noise(coins, K + i)) for i in range(K)]
    v = _sum(_back(_dot(t, y)), _noise(coins, 2 * K), _stretch(_unpack(message, 1), 1))
    return b"".join(_pack(_squeeze(p, 10), 10) for p in u) + _pack(_squeeze(v, 4), 4)


def _kem_open(seed, public, s, box):
    u = [_stretch(p, 10) for p in _parts(box, 10)]
    v = _stretch(_unpack(box[K * 320:], 4), 4)
    inner = _back(_dot(s, [_ntt(p) for p in u]))
    message = _pack(_squeeze([(a - b) % Q for a, b in zip(v, inner)], 1), 1)
    both = hashlib.sha3_512(message + hashlib.sha3_256(public).digest()).digest()
    if hmac.compare_digest(_kem_lock(public, message, both[32:]), box):
        return both[:32]
    return hashlib.shake_256(seed[32:64] + box).digest(32)


# X25519 (RFC 7748)

P = 2 ** 255 - 19


def _x25519(secret, point):
    k = int.from_bytes(secret, "little") & ~7 & (1 << 255) - 1 | 1 << 254
    x1 = int.from_bytes(point, "little") & (1 << 255) - 1
    x2, z2, x3, z3 = 1, 0, x1, 1
    for bit in range(254, -1, -1):
        if k >> bit & 1:
            x2, z2, x3, z3 = x3, z3, x2, z2
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % P, b * b % P, d * a % P, c * b % P
        e = aa - bb
        x3, z3, x2, z2 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P, aa * bb % P, e * (aa + 121665 * e) % P
        if k >> bit & 1:
            x2, z2, x3, z3 = x3, z3, x2, z2
    if not x2 * z2 % P:
        raise Locked  # a key that would make a secret everybody knows
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


# ChaCha20-Poly1305 (RFC 8439), except that the relay's library (cifra) pads what needs no padding with 16 zeros more

def _block(key, count, nonce):
    start = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", key), count, *struct.unpack("<3I", nonce)]
    s = start[:]

    def quarter(a, b, c, d):
        for x, y, z, turn in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & 0xFFFFFFFF
            mixed = s[z] ^ s[x]
            s[z] = (mixed << turn | mixed >> 32 - turn) & 0xFFFFFFFF

    for _ in range(10):
        for i in range(4):
            quarter(i, i + 4, i + 8, i + 12)
        for i in range(4):
            quarter(i, (i + 1) % 4 + 4, (i + 2) % 4 + 8, (i + 3) % 4 + 12)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(s, start)))


def _tag(key, nonce, locked):
    one = _block(key, 0, nonce)
    r, total = int.from_bytes(one[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF, 0
    padded = bytes(16) + locked + bytes(16 - len(locked) % 16) + struct.pack("<QQ", 0, len(locked))
    for i in range(0, len(padded), 16):
        total = (total + int.from_bytes(padded[i:i + 16] + b"\1", "little")) * r % (2 ** 130 - 5)
    return ((total + int.from_bytes(one[16:32], "little")) % 2 ** 128).to_bytes(16, "little")


def _mix(key, nonce, data):
    stream = b"".join(_block(key, 1 + i, nonce) for i in range((len(data) + 63) // 64))
    return bytes(a ^ b for a, b in zip(data, stream))


def _open(key, number, data):
    """Check and decrypt what ``cf_chacha20poly1305_encrypt`` made: the text and its tag."""
    locked, tag, nonce = data[:-TAG_SIZE], data[-TAG_SIZE:], bytes(11) + bytes([number])
    if not hmac.compare_digest(_tag(key, nonce, locked), tag):
        raise Locked
    return _mix(key, nonce, locked)


def _close(key, number, text):
    nonce = bytes(11) + bytes([number])
    locked = _mix(key, nonce, text)
    return locked + _tag(key, nonce, locked)


def _lock_key(shared, box, receiver, head):
    """What locks a message's own key: made from the three secrets and everything it must belong to."""
    info = hashlib.sha256(LABEL + box[:KEM_BOX + 32] + receiver + head).digest()
    return hmac.digest(hmac.digest(LABEL, shared, "sha256"), info + b"\1", "sha256")


class Key:
    """The bot's own key, made from SEED_SIZE random bytes."""

    def __init__(self, seed: bytes):
        self.seed = seed
        kem, self.secret = _kem_keys(seed[:64])
        self.public = kem + _x25519(seed[64:], BASE)

    def open(self, sender: bytes, rest: bytes) -> bytes:
        """The text of a message: ``sender`` is the public key of its writer, ``rest`` the head, box and locked text."""
        head, box, text = rest[:HEAD_SIZE], rest[HEAD_SIZE:HEAD_SIZE + BOX_SIZE], rest[HEAD_SIZE + BOX_SIZE:]
        if len(text) < TAG_SIZE or head[0] != VERSION or sender[KEM_PUBLIC:] != head[1:33]:
            raise Locked
        if hashlib.sha256(sender + text).digest() != head[HASH_AT:]:
            raise Locked
        once = box[KEM_BOX:KEM_BOX + 32]
        shared = (_kem_open(self.seed, self.public[:KEM_PUBLIC], self.secret, box[:KEM_BOX])
                  + _x25519(self.seed[64:], once) + _x25519(self.seed[64:], head[1:33]))
        return _open(_open(_lock_key(shared, box, self.public, head), 0, box[KEM_BOX + 32:]), 2, text)

    def lock(self, receiver: bytes, label: bytes, text: bytes) -> bytes:
        """The head, box and locked text for the owner of the public key ``receiver``. ``label`` says where the message belongs."""
        message_key, once, kem = secrets.token_bytes(32), secrets.token_bytes(32), receiver[:KEM_PUBLIC]
        locked = _close(message_key, 2, text)
        head = (bytes([VERSION]) + self.public[KEM_PUBLIC:] + _close(message_key, 1, label.ljust(LABEL_SIZE, b"\0"))
                + hashlib.sha256(self.public + locked).digest())
        both = hashlib.sha3_512((message := secrets.token_bytes(32)) + hashlib.sha3_256(kem).digest()).digest()
        box = _kem_lock(kem, message, both[32:]) + _x25519(once, BASE)
        shared = both[:32] + _x25519(once, receiver[KEM_PUBLIC:]) + _x25519(self.seed[64:], receiver[KEM_PUBLIC:])
        return head + box + _close(_lock_key(shared, box, receiver, head), 0, message_key) + locked
