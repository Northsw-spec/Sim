"""Adversarial local source-identity tests; no engine/network is simulated."""
from __future__ import annotations

import hashlib
import os
import json
import py_compile
import struct
import subprocess
import sys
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

    def test_package_schema_versions_must_be_integer_json_values(self):
        for field in ("package", "build", "listing"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                meta = fake_bundle(root)
                if field == "package":
                    meta["schemaVersion"] = 1.0
                elif field == "build":
                    build_path = root / "build-info.json"
                    build = json.loads(build_path.read_text(encoding="utf-8"))
                    build["schemaVersion"] = 1.0
                    build_path.write_text(json.dumps(build), encoding="utf-8")
                else:
                    listing_path = root / "tools/source_only_manifest.json"
                    listing = json.loads(listing_path.read_text(encoding="utf-8"))
                    listing["schemaVersion"] = True
                    listing_path.write_text(json.dumps(listing), encoding="utf-8")
                    meta["filesSha256"]["tools/source_only_manifest.json"] = digest(listing_path)
                (root / "package-manifest.json").write_text(
                    json.dumps(meta), encoding="utf-8",
                )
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
                if "ls-files" in command:
                    return b""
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
                if "ls-files" in command:
                    return b""
                return ""
            with mock.patch("sim.source_provenance.subprocess.check_output",
                            side_effect=clean_git):
                found = source_provenance(root)
            self.assertEqual(found["provenanceMode"], "GIT_CHECKOUT")
            self.assertEqual(found["commitSha"], SHA)
            self.assertTrue(found["sourceStateVerified"])
            self.assertTrue(found["workingTreeClean"])
            self.assertIsNone(found["sourceManifestSha256"])

    def test_clean_git_status_with_ignored_bytecode_is_not_verified(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "sim").mkdir()
            (root / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
            (root / "sim/__init__.py").write_text("", encoding="utf-8")
            (root / "sim/worker.py").write_text("VALUE = 'source'\n", encoding="utf-8")

            def git(*args: str) -> str:
                return subprocess.run(
                    ["git", "-C", str(root), *args], check=True,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True,
                ).stdout

            git("init", "-q")
            git("config", "user.name", "provenance test")
            git("config", "user.email", "provenance@example.invalid")
            git("add", ".gitignore", "sim")
            git("commit", "-qm", "tracked source")
            cache = root / "sim/__pycache__"
            cache.mkdir()
            (cache / "worker.cpython-313.pyc").write_bytes(b"replacement bytecode")

            self.assertEqual(git("status", "--porcelain"), "")
            found = source_provenance(root)
            self.assertEqual(found["provenanceMode"], "GIT_CHECKOUT")
            self.assertTrue(found["gitWorkingTreeClean"])
            self.assertFalse(found["workingTreeClean"])
            self.assertEqual(found["ignoredBytecodeCount"], 1)
            self.assertFalse(found["sourceStateVerified"])

    def test_git_hidden_source_changes_are_not_verified(self):
        for hidden in ("assume-unchanged", "skip-worktree", "ignored-source", "ignored-root-source"):
            with self.subTest(hidden=hidden), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                (root / "sim").mkdir()
                source = root / "sim/worker.py"
                source.write_text("VALUE = 'original'\n", encoding="utf-8")

                def git(*args: str) -> str:
                    return subprocess.run(
                        ["git", "-C", str(root), *args], check=True,
                        capture_output=True, text=True,
                    ).stdout

                git("init", "-q")
                git("config", "user.name", "provenance test")
                git("config", "user.email", "provenance@example.invalid")
                git("add", "sim/worker.py")
                git("commit", "-qm", "tracked source")
                self.assertTrue(source_provenance(root)["sourceStateVerified"])
                if hidden.startswith("ignored"):
                    relative = "sim/injected.py" if hidden == "ignored-source" else "injected.py"
                    (root / ".git/info/exclude").write_text(relative + "\n", encoding="utf-8")
                    (root / relative).write_text("VALUE = 'injected'\n", encoding="utf-8")
                else:
                    git("update-index", "--" + hidden, "sim/worker.py")
                    source.write_text("VALUE = 'modified'\n", encoding="utf-8")
                self.assertEqual(git("status", "--porcelain"), "")
                found = source_provenance(root)
                self.assertTrue(found["gitWorkingTreeClean"])
                self.assertFalse(found["sourceStateVerified"])
                self.assertEqual(found["hiddenIndexEntryCount"], int(not hidden.startswith("ignored")))
                self.assertEqual(found["ignoredSourceCount"], int(hidden.startswith("ignored")))

    def test_source_launch_mode_cannot_load_ignored_pyc_shadow(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            module = root / "shadow.py"
            module.write_text("VALUE = 'other'\n", encoding="utf-8")
            cache = root / "__pycache__" / f"shadow.{sys.implementation.cache_tag}.pyc"
            py_compile.compile(str(module), cfile=str(cache), doraise=True)
            timestamp, size = struct.unpack("<II", cache.read_bytes()[8:16])
            module.write_text("VALUE = 'clean'\n", encoding="utf-8")
            os.utime(module, (timestamp, timestamp))
            self.assertEqual(len("VALUE = 'other'\n"), len("VALUE = 'clean'\n"))
            self.assertEqual(size, module.stat().st_size)

            script = (
                "import os,sys; sys.path.insert(0,sys.argv[1]); "
                "sys.dont_write_bytecode=True; sys.pycache_prefix=os.devnull; "
                "import shadow; print(shadow.VALUE)"
            )
            test_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
            test_env.pop("PYTHONPYCACHEPREFIX", None)
            result = subprocess.run(
                [sys.executable, "-c", script, str(root)], check=True,
                capture_output=True, text=True,
                env=test_env,
            )
            self.assertEqual(result.stdout.strip(), "clean")

            # The cache is a real timestamp-valid shadow, so ordinary imports
            # execute it even though a later Git status can be clean.
            ordinary = subprocess.run(
                [sys.executable, "-c",
                 "import sys; sys.path.insert(0,sys.argv[1]); import shadow; print(shadow.VALUE)",
                 str(root)], check=True, capture_output=True, text=True,
                env=test_env,
            )
            self.assertEqual(ordinary.stdout.strip(), "other")

    def test_supported_entrypoints_disable_local_bytecode_reads(self):
        root = Path(__file__).resolve().parents[1]
        for name in ("tools/run_local.py", "tools/run_scenario.py", "tools/verify_evidence.py"):
            with self.subTest(name=name):
                self.assertIn("sys.pycache_prefix = os.devnull", (root / name).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
