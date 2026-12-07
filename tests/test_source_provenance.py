"""Adversarial local source-identity tests; no engine/network is simulated."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sim.source_provenance import REQUIRED_SOURCES, source_provenance

SHA = "b" * 40


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fake_bundle(root: Path) -> dict:
    for dirname in ("sim", "tools", "webapp", "packaging"):
        (root / dirname).mkdir(parents=True, exist_ok=True)
    names = sorted(REQUIRED_SOURCES)
    for name in names:
        if name == "tools/source_only_manifest.json":
            continue
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("test bytes for " + name, encoding="utf-8")
    listing = {"schemaVersion": 1, "type": "sim-offline-source", "files": names}
    path = root / "tools/source_only_manifest.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(listing, sort_keys=True), encoding="utf-8")
    meta = {
        "schemaVersion": 1, "type": "sim-offline-source",
        "sourceCommit": SHA,
        "filesSha256": {name: digest(root / name) for name in names},
    }
    (root / "package-manifest.json").write_text(json.dumps(meta), encoding="utf-8")
    (root / "build-info.json").write_text(
        json.dumps({"schemaVersion": 1, "sourceCommit": SHA}), encoding="utf-8",
    )
    return meta


class SourceProvenanceTests(unittest.TestCase):
    def test_hash_verified_release_is_not_mislabeled_as_clean_git(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fake_bundle(root)
            found = source_provenance(root)
            self.assertEqual(found["provenanceMode"], "VERIFIED_LINUX_BUNDLE")
            self.assertEqual(found["commitSha"], SHA)
            self.assertTrue(found["sourceStateVerified"])
            self.assertFalse(found["workingTreeClean"])
            self.assertEqual(found["sourceManifestSha256"],
                             digest(root / "package-manifest.json"))

    def test_package_modified_source_is_never_executable(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fake_bundle(root)
            (root / "tools/run_scenario.py").write_text("modified source", encoding="utf-8")
            self.assertFalse(source_provenance(root)["sourceStateVerified"])

    def test_package_rejects_missing_or_symlinked_source(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fake_bundle(root)
            item = root / "sim/app.py"
            item.unlink()
            self.assertFalse(source_provenance(root)["sourceStateVerified"])
            item.symlink_to(root / "tools/run_scenario.py")
            self.assertFalse(source_provenance(root)["sourceStateVerified"])

    def test_package_rejects_unhashed_bytecode_and_injected_source(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fake_bundle(root)
            cache = root / "sim/__pycache__"
            cache.mkdir()
            (cache / "app.cpython-312.pyc").write_bytes(b"untracked bytecode")
            self.assertFalse(source_provenance(root)["sourceStateVerified"])
            (cache / "app.cpython-312.pyc").unlink()
            cache.rmdir()
            (root / "tools/injected.py").write_text("print('untrusted')", encoding="utf-8")
            self.assertFalse(source_provenance(root)["sourceStateVerified"])

    def test_package_rejects_forged_hash_listing_and_mismatched_commit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            meta = fake_bundle(root)
            meta["filesSha256"]["../escape.py"] = "0" * 64
            (root / "package-manifest.json").write_text(json.dumps(meta), encoding="utf-8")
            self.assertFalse(source_provenance(root)["sourceStateVerified"])
            fake_bundle(root)
            (root / "build-info.json").write_text(
                json.dumps({"schemaVersion": 1, "sourceCommit": "a" * 40}),
                encoding="utf-8",
            )
            self.assertFalse(source_provenance(root)["sourceStateVerified"])

    def test_git_provenance_does_not_fall_back_to_bundle_on_dirty_tree(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fake_bundle(root)
            def dirty_git(command, **_kwargs):
                if "--show-toplevel" in command:
                    return str(root) + "\n"
                if "rev-parse" in command:
                    return SHA + "\n"
                if "--show-current" in command:
                    return "feature/protocol-neutral-domain-v3\n"
                return " M sim/app.py\n"
            with mock.patch("sim.source_provenance.subprocess.check_output",
                            side_effect=dirty_git):
                found = source_provenance(root)
            self.assertEqual(found["provenanceMode"], "GIT_CHECKOUT")
            self.assertFalse(found["sourceStateVerified"])
            self.assertFalse(found["workingTreeClean"])

    def test_clean_git_provenance_is_explicit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            def clean_git(command, **_kwargs):
                if "--show-toplevel" in command:
                    return str(root) + "\n"
                if "rev-parse" in command:
                    return SHA + "\n"
                if "--show-current" in command:
                    return "feature/protocol-neutral-domain-v3\n"
                return ""
            with mock.patch("sim.source_provenance.subprocess.check_output",
                            side_effect=clean_git):
                found = source_provenance(root)
            self.assertEqual(found["provenanceMode"], "GIT_CHECKOUT")
            self.assertEqual(found["commitSha"], SHA)
            self.assertTrue(found["sourceStateVerified"])
            self.assertTrue(found["workingTreeClean"])
            self.assertIsNone(found["sourceManifestSha256"])


if __name__ == "__main__":
    unittest.main()
