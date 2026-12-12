"""Thin Linux packages retain pinned engine metadata but no binary chunks."""
from __future__ import annotations

import hashlib
import json
import runpy
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
_verifier = runpy.run_path(str(ROOT / "packaging/linux/verify_bundle.py"))
verify_engine_payload = _verifier["verify_engine_payload"]
verify_package_inventory = _verifier["verify_package_inventory"]
release_files = _verifier["release_files"]


class ThinLinuxEnginePayloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.engine = self.root / "third_party/sim_engine_linux_x86_64"
        self.engine.mkdir(parents=True)
        self.payloads = [
            ("engine.tar.xz.part%03d" % n, ("pinned-engine-part-%d" % n).encode())
            for n in range(6)
        ]
        self.manifest = {
            "archive": {
                "partCount": 6,
                "sizeBytes": sum(len(payload) for _, payload in self.payloads),
                "parts": [{
                    "path": "chunks/" + name,
                    "sizeBytes": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                } for name, payload in self.payloads],
            },
        }
        (self.engine / "manifest.json").write_text(
            json.dumps(self.manifest), encoding="utf-8"
        )
        self.write_sums()

    def write_sums(self):
        (self.engine / "SHA256SUMS").write_text(
            "".join(
                hashlib.sha256(payload).hexdigest() + "  chunks/" + name + "\n"
                for name, payload in self.payloads
            ), encoding="utf-8"
        )

    def populate(self):
        (self.engine / "chunks").mkdir()
        for name, payload in self.payloads:
            (self.engine / "chunks" / name).write_bytes(payload)

    def test_exactly_declared_external_release_requires_no_embedded_chunks(self):
        verify_engine_payload(self.root, "EXTERNAL_PINNED_CHUNKS")
        with self.assertRaisesRegex(ValueError, "missing"):
            verify_engine_payload(self.root, "EMBEDDED_CHUNKS")
        self.populate()
        with self.assertRaisesRegex(ValueError, "must not include"):
            verify_engine_payload(self.root, "EXTERNAL_PINNED_CHUNKS")
        verify_engine_payload(self.root, "EMBEDDED_CHUNKS")

    def test_bad_embedded_bytes_and_wrong_size_are_rejected(self):
        self.populate()
        first = self.engine / "chunks" / self.payloads[0][0]
        first.write_bytes(b"corrupted")
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify_engine_payload(self.root, "EMBEDDED_CHUNKS")
        first.write_bytes(self.payloads[0][1] + b"x")
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify_engine_payload(self.root, "EMBEDDED_CHUNKS")

    def test_external_contract_does_not_accept_checksum_manifest_conflicts(self):
        first = self.manifest["archive"]["parts"][0]
        first["sha256"] = "0" * 64
        (self.engine / "manifest.json").write_text(
            json.dumps(self.manifest), encoding="utf-8"
        )
        with self.assertRaisesRegex(ValueError, "conflicts"):
            verify_engine_payload(self.root, "EXTERNAL_PINNED_CHUNKS")

    def test_missing_duplicate_reordered_parts_and_invalid_modes_fail_closed(self):
        sums = self.engine / "SHA256SUMS"
        original = sums.read_text(encoding="utf-8")
        for altered in (
            original.splitlines(keepends=True)[1:],
            [original.splitlines(keepends=True)[0]] * 6,
            list(reversed(original.splitlines(keepends=True))),
            [original.replace("chunks/engine", "../engine", 1)],
        ):
            with self.subTest(altered=altered):
                sums.write_text("".join(altered), encoding="utf-8")
                with self.assertRaises(ValueError):
                    verify_engine_payload(self.root, "EXTERNAL_PINNED_CHUNKS")
        sums.write_text(original, encoding="utf-8")
        for mode in (None, "", "EXTERNAL", "EMBEDDED", "latest"):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                verify_engine_payload(self.root, mode)

    def test_thin_release_rejects_injected_chunk_directory_or_symlink(self):
        (self.engine / "chunks").mkdir()
        with self.assertRaisesRegex(ValueError, "must not include"):
            verify_engine_payload(self.root, "EXTERNAL_PINNED_CHUNKS")
        (self.engine / "chunks").rmdir()
        (self.engine / "chunks").symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "must not include"):
            verify_engine_payload(self.root, "EXTERNAL_PINNED_CHUNKS")


class ClosedLinuxReleaseInventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = {"sim/app.py", "tools/source_only_manifest.json"}
        self.mode = "EXTERNAL_PINNED_CHUNKS"
        self.expected = release_files(self.source, self.mode)
        for name in self.expected:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture")

    def test_exact_thin_and_full_distributions_are_accepted(self):
        verify_package_inventory(self.root, self.source, self.mode)
        embedded = release_files(self.source, "EMBEDDED_CHUNKS") - self.expected
        for name in embedded:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"part")
        verify_package_inventory(self.root, self.source, "EMBEDDED_CHUNKS")
        with self.assertRaisesRegex(ValueError, "undeclared release"):
            verify_package_inventory(self.root, self.source, "EXTERNAL_PINNED_CHUNKS")

    def test_unlisted_code_and_data_are_rejected_in_any_directory(self):
        for name in ("sim/plugin.zip", "tools/extra.pyc", "sim/loader.pth",
                     "third_party/sim_engine_linux_x86_64/loader.so",
                     "docs/undocumented.txt", "unlisted.bin", ".hidden"):
            with self.subTest(extra=name):
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"not declared")
                with self.assertRaisesRegex(ValueError, "undeclared release"):
                    verify_package_inventory(self.root, self.source, self.mode)
                path.unlink()

    def test_unlisted_empty_directories_symlinks_and_missing_files_fail(self):
        extra = self.root / "sim/unlisted-empty"
        extra.mkdir()
        with self.assertRaisesRegex(ValueError, "undeclared release directory"):
            verify_package_inventory(self.root, self.source, self.mode)
        extra.rmdir()
        alias = self.root / "sim/alias"
        alias.symlink_to(self.root / "sim/app.py")
        with self.assertRaisesRegex(ValueError, "symlink"):
            verify_package_inventory(self.root, self.source, self.mode)
        alias.unlink()
        missing = self.root / "sim/app.py"
        missing.unlink()
        with self.assertRaisesRegex(ValueError, "incomplete release inventory"):
            verify_package_inventory(self.root, self.source, self.mode)

    def test_duplicate_launcher_must_be_identical(self):
        (self.root / "Sim").write_bytes(b"replaced wrapper")
        with self.assertRaisesRegex(ValueError, "launcher copies differ"):
            verify_package_inventory(self.root, self.source, self.mode)


if __name__ == "__main__":
    unittest.main()
