"""Deterministic, engine-free source bundle packaging tests."""
import hashlib
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from tools.package_offline import create_bundle


class OfflineBundleTests(unittest.TestCase):
    def test_two_archives_are_byte_identical_and_have_complete_hashes(self):
        with tempfile.TemporaryDirectory() as temporary:
            output_a = Path(temporary) / "a.tar.gz"
            output_b = Path(temporary) / "b.tar.gz"
            first = create_bundle(output_a, "a" * 40)
            second = create_bundle(output_b, "a" * 40)
            self.assertEqual(first["sha256"], second["sha256"])
            self.assertFalse(first["engineIncluded"])
            with tarfile.open(output_a, "r:gz") as archive:
                manifest = json.load(archive.extractfile("package-manifest.json"))
                self.assertFalse(manifest["engineIncluded"])
                self.assertTrue({"sim/app.py", "sim/semantic.py", "webapp/app.js",
                                 "tools/run_local.py", "tools/source_only_manifest.json",
                                 "sim/runner_protocol.py", "tests/fixtures/g2/direct-hosts.json"}.issubset(manifest["filesSha256"]))
                self.assertEqual(manifest["sourceAllowlistSha256"], manifest["filesSha256"]["tools/source_only_manifest.json"])
                names = archive.getnames()
                self.assertFalse(any(name.startswith("docs/evidence/") for name in names))
                self.assertFalse(any(name.endswith((".tar", ".tar.gz", ".tar.xz", ".so", ".dll", ".dylib")) for name in names))
                for path, digest in manifest["filesSha256"].items():
                    self.assertEqual(hashlib.sha256(archive.extractfile(path).read()).hexdigest(), digest)
                self.assertNotIn("inet-4.7.0/src/libINET.so", archive.getnames())


if __name__ == "__main__":
    unittest.main()
