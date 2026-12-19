"""Adversarial tests for bounded no-follow archived engine evidence reads."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from sim.evidence_io import read_bounded_regular_bytes, hash_regular_run_files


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

    def test_hash_run_evidence_matches_exact_raw_regular_bytes(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "native"
            (root / "results").mkdir(parents=True)
            data = root / "results" / "run.sca"
            data.write_bytes(b"native-raw-bytes")
            nested_manifest = root / "results" / "manifest.json"
            nested_manifest.write_bytes(b"nested raw metadata")
            (root / "manifest.json").write_bytes(b"published later")
            self.assertEqual(
                hash_regular_run_files(root),
                {
                    "results/run.sca": hashlib.sha256(b"native-raw-bytes").hexdigest(),
                    "results/manifest.json": hashlib.sha256(b"nested raw metadata").hexdigest(),
                },
            )

    def test_native_hashing_refuses_external_link_directory_link_and_fifo(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            root = home / "native"
            root.mkdir()
            outside = home / "outside"
            outside.mkdir()
            original = outside / "secret.vec"
            original.write_bytes(b"must-not-be-read")
            file_link = root / "escaped.vec"
            file_link.symlink_to(original)
            with self.assertRaisesRegex(ValueError, "link or nonregular"):
                hash_regular_run_files(root)
            file_link.unlink()
            dir_link = root / "linked-directory"
            dir_link.symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "unsafe directory"):
                hash_regular_run_files(root)
            dir_link.unlink()
            os.mkfifo(root / "fifo")
            with self.assertRaisesRegex(ValueError, "link or nonregular"):
                hash_regular_run_files(root)

    def test_native_hashing_exact_limits_and_no_partial_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "one.vec").write_bytes(b"ab")
            (root / "two.vci").write_bytes(b"xyz")
            self.assertEqual(len(hash_regular_run_files(
                root, max_files=2, max_bytes=5)), 2)
            with self.assertRaisesRegex(ValueError, "file-count or byte"):
                hash_regular_run_files(root, max_files=1, max_bytes=5)
            with self.assertRaisesRegex(ValueError, "file-count or byte"):
                hash_regular_run_files(root, max_files=2, max_bytes=4)

    def test_runner_never_verifies_native_status_after_raw_hash_failure(self):
        import inspect
        from tools import run_scenario
        source = inspect.getsource(run_scenario.main)
        self.assertIn("raw_hashes = hash_regular_run_files(run_root)", source)
        self.assertIn("raw_artifact_error = str(error)", source)
        self.assertIn('elif raw_artifact_error is not None:\n        status = "NOT_OBSERVABLE"', source)
        self.assertLess(source.index('elif raw_artifact_error is not None:'),
                        source.index('    archived_document_path = run_root / "document.json"'))


    def test_native_runner_validates_raw_files_before_interpreting_results(self):
        import inspect
        from tools import run_scenario
        source = inspect.getsource(run_scenario.main)
        hash_position = source.index("raw_hashes = hash_regular_run_files(run_root)")
        scalar_position = source.index('sca_files = sorted(result_dir.glob("*.sca"))')
        self.assertLess(hash_position, scalar_position)
        self.assertIn('if raw_artifact_error is None else []', source)
        self.assertIn('if args.record_pcap and raw_artifact_error is None:', source)
        self.assertIn('if args.record_wifi_pcap and raw_artifact_error is None:', source)
        self.assertIn('raise ValueError("unsafe native raw evidence: "', source)

if __name__=="__main__":
    unittest.main()
