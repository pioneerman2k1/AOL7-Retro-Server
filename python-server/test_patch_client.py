import hashlib
import unittest
from unittest import mock

import patch_client


class PatchTests(unittest.TestCase):
    def setUp(self):
        # stand-in file: AOL's own code is not kept in this repository
        self.original = bytes(patch_client.OFFSET) + b"\x01rest"
        digest = hashlib.sha1(self.original).hexdigest()
        patcher = mock.patch.object(patch_client, "ORIGINAL", digest)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_changes_one_byte_and_undoes_it(self):
        patched = patch_client.patch(self.original)
        self.assertEqual([i for i, (a, b) in enumerate(zip(self.original, patched)) if a != b], [patch_client.OFFSET])
        self.assertEqual(patch_client.patch(patched), patched)
        self.assertEqual(patch_client.patch(patched, undo=True), self.original)

    def test_refuses_any_other_file(self):
        for data in (b"", b"short", self.original + b"x"):
            with self.assertRaises(ValueError):
                patch_client.patch(data)


if __name__ == "__main__":
    unittest.main()
