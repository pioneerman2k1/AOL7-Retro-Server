"""The sounds of a dial-up call, computed from scratch (no recordings).

    python dialsound.py call.wav       writes a whole call to a file

setup-tool/build.bat puts it in the setup program, which plays it while AOL signs on.

The tones and their order follow the public standards a 33.6k modem call uses: touch-tones
(Q.23), the answer tone and menus (V.8, V.21) and the line test and training of V.34.
Only the sound is imitated; no data is carried in it.
"""
import io
import math
import random
import sys
import wave

RATE = 11025
LOUDNESS = 0.4  # of full scale
KEYS = {key: (low, high)
        for low, row in ((697, "123A"), (770, "456B"), (852, "789C"), (941, "*0#D"))
        for high, key in zip((1209, 1336, 1477, 1633), row)}


def tones(seconds, *frequencies, level=1.0):
    """Steady tones together, eased in and out so they do not click."""
    count = int(seconds * RATE)
    steps = [2 * math.pi * f / RATE for f in frequencies]
    ease = RATE * 0.004
    return [level / len(steps) * min(1, n / ease, (count - n) / ease) * sum(math.sin(s * n) for s in steps)
            for n in range(count)]


def silence(seconds):
    return [0.0] * int(seconds * RATE)


def mix(*parts):
    """Play (start in seconds, samples) parts on top of each other."""
    out = [0.0] * max(int(start * RATE) + len(samples) for start, samples in parts)
    for start, samples in parts:
        for n, value in enumerate(samples, int(start * RATE)):
            out[n] += value
    return out


def answer_tone(seconds):
    """2100 Hz, wavering 15 times a second and flipping over every 450 ms."""
    return [(1 + 0.2 * math.sin(2 * math.pi * 15 * n / RATE)) * (-1) ** int(n / RATE / 0.45)
            * 0.8 * math.sin(2 * math.pi * 2100 * n / RATE) for n in range(int(seconds * RATE))]


def warble(seconds, one, zero, dice):
    """300 bits a second, each bit one of two pitches (V.21)."""
    out, phase = [], 0.0
    while len(out) < seconds * RATE:
        pitch = dice.choice((one, zero))
        for _ in range(RATE // 300):
            phase += 2 * math.pi * pitch / RATE
            out.append(0.7 * math.sin(phase))
    return out


def symbols(seconds, carrier, baud, dice, points):
    """A carrier whose phase and strength jump `baud` times a second: the hiss of fast data."""
    out, last, point = [], -1, points[0]
    for n in range(int(seconds * RATE)):
        if int(n * baud / RATE) != last:
            last, point = int(n * baud / RATE), dice.choice(points)
        angle = 2 * math.pi * carrier * n / RATE
        out.append(0.7 * (point[0] * math.cos(angle) - point[1] * math.sin(angle)))
    return out


def line_test(seconds, level):
    """V.34's probing chord: every 150 Hz up to 3750, with four left out."""
    return tones(seconds, *(f for f in range(150, 3751, 150) if f not in (900, 1200, 1800, 2400)), level=level)


def phone_line(samples, dice):
    """Limit the sound to what a telephone carries and add a little line noise."""
    out, low1, low2, high, before = [], 0.0, 0.0, 0.0, 0.0
    keep = math.exp(-2 * math.pi * 250 / RATE)
    follow = 1 - math.exp(-2 * math.pi * 3400 / RATE)
    for value in samples:
        value += dice.uniform(-0.012, 0.012)
        high = keep * (high + value - before)
        before = value
        low1 += follow * (high - low1)
        low2 += follow * (low1 - low2)
        out.append(low2)
    return out


def dialing(number, answered=True):
    """Dial tone, the number, and one ring (or a busy signal)."""
    out = tones(1.3, 350, 440) + silence(0.1)
    for key in number.upper():
        if key in KEYS:
            out += tones(0.09, *KEYS[key]) + silence(0.07)
        elif key == ",":
            out += silence(2)
    out += silence(0.9)
    if answered:
        out += tones(2.0, 440, 480) + silence(0.7)
    else:
        out += (tones(0.5, 480, 620) + silence(0.5)) * 4
    return phone_line(out, random.Random(1))


def handshake():
    """Two modems agreeing on a speed: the famous screech."""
    dice = random.Random(34)
    four = [(1, 0), (0, 1), (-1, 0), (0, -1)]
    many = [(x / 3, y / 3) for x in (-3, -1, 1, 3) for y in (-3, -1, 1, 3)]
    hello = mix((0, answer_tone(2.7)),
                (1.5, warble(1.5, 980, 1180, dice)),    # the caller's menu
                (2.7, warble(0.9, 1650, 1850, dice)))   # the answer to it
    test = (symbols(0.15, 1200, 600, dice, four) + symbols(0.15, 2400, 600, dice, four)
            + tones(0.25, 2400) + tones(0.2, 1200, 2400)
            + line_test(0.16, 4) + line_test(0.5, 2) + tones(0.2, 1200)
            + line_test(0.16, 4) + line_test(0.5, 2)
            + symbols(0.2, 2400, 600, dice, four) + symbols(0.2, 1200, 600, dice, four))
    train = (tones(0.08, 229, 3429) + symbols(1.1, 1829, 3200, dice, four) + silence(0.06)
             + tones(0.08, 229, 3429) + symbols(1.1, 1829, 3200, dice, four)
             + mix((0, symbols(2.2, 1829, 3200, dice, many)), (0.1, symbols(2.1, 1829, 3200, dice, many))))
    return phone_line(silence(0.3) + hello + silence(0.08) + test + silence(0.08) + train, dice)


def wav(samples):
    """Samples as the bytes of a .wav file (8 bits each, which keeps the setup program small)."""
    out = io.BytesIO()
    with wave.open(out, "wb") as file:
        file.setnchannels(1)
        file.setsampwidth(1)
        file.setframerate(RATE)
        file.writeframes(bytes(128 + round(max(-1, min(1, value * LOUDNESS)) * 127) for value in samples))
    return out.getvalue()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python dialsound.py FILE.wav")
    with open(sys.argv[1], "wb") as target:
        target.write(wav(dialing("5550100") + handshake()))
