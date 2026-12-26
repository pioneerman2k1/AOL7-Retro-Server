import io
import math
import unittest
import wave

import dialsound


def strength(samples, pitch):
    """How much of one pitch is in the sound."""
    step = 2 * math.pi * pitch / dialsound.RATE
    return math.hypot(sum(v * math.cos(step * n) for n, v in enumerate(samples)),
                      sum(v * math.sin(step * n) for n, v in enumerate(samples))) / len(samples)


class DialSoundTests(unittest.TestCase):
    def test_touch_tones(self):
        pitches = (697, 770, 852, 941, 1209, 1336, 1477, 1633)
        start = int(1.3 * dialsound.RATE) + int(0.1 * dialsound.RATE)
        tone, gap = int(0.09 * dialsound.RATE), int(0.07 * dialsound.RATE)
        sound = dialsound.dialing("5550100*#")
        for place, key in enumerate("5550100*#"):
            part = sound[start + place * (tone + gap):][:tone]
            heard = sorted(sorted(pitches, key=lambda p: -strength(part, p))[:2])
            self.assertEqual(tuple(heard), dialsound.KEYS[key], key)

    def test_answer_tone(self):
        sound, rate = dialsound.handshake(), dialsound.RATE
        start = sound[int(0.35 * rate):int(0.7 * rate)]
        self.assertGreater(strength(start, 2100), 10 * strength(start, 1000))

    def test_wav(self):
        samples = dialsound.dialing("5550100") + dialsound.handshake()
        self.assertTrue(17 < len(samples) / dialsound.RATE < 18)  # the script in dialup.c waits for it
        with wave.open(io.BytesIO(dialsound.wav(samples))) as file:
            self.assertEqual((file.getframerate(), file.getnframes()), (dialsound.RATE, len(samples)))
            values = file.readframes(len(samples))
        self.assertTrue(0 < min(values) < 64 and 192 < max(values) < 255)  # loud, but not distorted


if __name__ == "__main__":
    unittest.main()
