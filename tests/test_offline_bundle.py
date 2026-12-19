"""Deterministic, engine-free source bundle packaging tests."""
import hashlib
import json
import os
import subprocess
import sys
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
                self.assertTrue({"sim/app.py", "sim/semantic_v3.py", "sim/engine_readiness.py", "webapp/legacy/sim-ui.js",
                                 "webapp/legacy/sim-native-workbench.js",
                                 "tools/run_local.py", "tools/source_only_manifest.json",
                                 "tools/run_probe_source_acceptance.py",
                                 "sim/runner_protocol.py", "tests/fixtures/v3/scenarios/g2/direct-hosts.json"}.issubset(manifest["filesSha256"]))
                self.assertEqual(manifest["sourceAllowlistSha256"], manifest["filesSha256"]["tools/source_only_manifest.json"])
                names = archive.getnames()
                self.assertFalse(any(name.startswith("docs/evidence/") for name in names))
                self.assertFalse(any(name.endswith((".tar", ".tar.gz", ".tar.xz", ".so", ".dll", ".dylib")) for name in names))
                for path, digest in manifest["filesSha256"].items():
                    self.assertEqual(hashlib.sha256(archive.extractfile(path).read()).hexdigest(), digest)
                self.assertNotIn("inet-4.7.0/src/libINET.so", archive.getnames())

    def test_archive_launches_app_from_clean_extraction_without_git_checkout(self):
        # The source allowlist previously omitted sim.engine_artifacts.py and
        # only failed after distributing a 230 MB Linux archive. Import the
        # real entry point outside the checkout to catch future omissions.
        with tempfile.TemporaryDirectory() as temporary:
            archive_path = Path(temporary) / "portable-source.tar.gz"
            extracted = Path(temporary) / "extracted"
            extracted.mkdir()
            create_bundle(archive_path, "b" * 40)
            with tarfile.open(archive_path, "r:gz") as archive:
                archive.extractall(path=extracted, filter="data")
            env = dict(os.environ)
            env.pop("PYTHONPATH", None)
            proc = subprocess.run(
                [sys.executable, "-c",
                 "from sim.app import main; "
                 "from tools.typed_v3_fault_fixture import parallel_link_document; "
                 "print('portable-import-ok')"],
                cwd=extracted, env=env, capture_output=True, text=True, timeout=40,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("portable-import-ok", proc.stdout)

    def test_manifest_includes_all_runtime_python_modules(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "tools/source_only_manifest.json").read_text())
        all_python = {
            p.relative_to(root).as_posix()
            for package in ("sim", "tools")
            for p in (root / package).glob("*.py")
        }
        self.assertTrue(all_python.issubset(manifest["files"]),
                        sorted(all_python - set(manifest["files"])))


if __name__ == "__main__":
    unittest.main()
