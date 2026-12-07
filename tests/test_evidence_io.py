"""Adversarial tests for bounded no-follow archived engine evidence reads."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from sim.evidence_io import read_bounded_regular_bytes


class BoundedEvidenceReadTests(unittest.TestCase):
    def test_exact_bytes_and_hard_read_limit(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/"evidence.sca"
            path.write_bytes(b"engine-evidence")
            self.assertEqual(read_bounded_regular_bytes(path,15),b"engine-evidence")
            with self.assertRaisesRegex(ValueError,"bounded byte limit"):
                read_bounded_regular_bytes(path,14)

    def test_symlink_and_fifo_cannot_substitute_regular_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            original=root/"original"
            original.write_bytes(b"raw")
            link=root/"alias"
            link.symlink_to(original)
            with self.assertRaises(OSError):
                read_bounded_regular_bytes(link,100)
            fifo=root/"named-pipe"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(ValueError,"not a regular file"):
                read_bounded_regular_bytes(fifo,100)

    def test_missing_and_invalid_source_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(OSError):
                read_bounded_regular_bytes(Path(temporary)/"missing",20)
            with self.assertRaises(ValueError):
                read_bounded_regular_bytes(Path(temporary),-1)
            with self.assertRaises(ValueError):
                read_bounded_regular_bytes("not-a-path",20)


if __name__=="__main__":
    unittest.main()
