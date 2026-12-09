from __future__ import annotations

import hashlib
import tempfile
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch
from pathlib import Path

from third_party.sim_engine_linux_x86_64 import restore_engine


class RestoreEngineArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.package = Path(self.temporary.name)
        self.old_package_root = restore_engine.PACKAGE_ROOT
        restore_engine.PACKAGE_ROOT = self.package
        (self.package / "chunks").mkdir()

    def tearDown(self):
        restore_engine.PACKAGE_ROOT = self.old_package_root
        self.temporary.cleanup()

    def test_complete_archive_part_is_verified_and_joined(self):
        payload = b"known archive bytes"
        part = self.package / "chunks/part000"
        part.write_bytes(payload)
        manifest = {
            "archive": {
                "partCount": 1,
                "sizeBytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "parts": [{
                    "path": "chunks/part000",
                    "sizeBytes": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }],
            }
        }
        with tempfile.TemporaryFile() as joined:
            restore_engine.verify_and_join(manifest, joined)
            self.assertEqual(joined.read(), payload)

    def test_changed_part_is_rejected(self):
        (self.package / "chunks/part000").write_bytes(b"corrupt!")
        manifest = {
            "archive": {
                "partCount": 1,
                "sizeBytes": 8,
                "sha256": hashlib.sha256(b"original").hexdigest(),
                "parts": [{"path": "chunks/part000", "sizeBytes": 8,
                           "sha256": hashlib.sha256(b"original").hexdigest()}],
            }
        }
        with tempfile.TemporaryFile() as joined, self.assertRaisesRegex(restore_engine.RestoreError, "SHA-256 mismatch"):
            restore_engine.verify_and_join(manifest, joined)

    def test_missing_part_is_rejected(self):
        manifest = {
            "archive": {
                "partCount": 1, "sizeBytes": 1, "sha256": "0" * 64,
                "parts": [{"path": "chunks/part000", "sizeBytes": 1, "sha256": "0" * 64}],
            }
        }
        with tempfile.TemporaryFile() as joined, self.assertRaisesRegex(restore_engine.RestoreError, "missing archive part"):
            restore_engine.verify_and_join(manifest, joined)

    def test_explicit_external_chunks_verify_without_embedded_git_blob(self):
        payload=b"external preprovisioned engine bytes"
        external=self.package / "external"
        external.mkdir()
        (external/"part000").write_bytes(payload)
        manifest={
            "archive":{
                "partCount":1,"sizeBytes":len(payload),
                "sha256":hashlib.sha256(payload).hexdigest(),
                "parts":[{
                    "path":"chunks/part000","sizeBytes":len(payload),
                    "sha256":hashlib.sha256(payload).hexdigest(),
                }],
            },
        }
        # The default Git chunk path is absent, by design. The exact
        # pre-provisioned external bytes still restore successfully.
        self.assertFalse((self.package/"chunks/part000").exists())
        with tempfile.TemporaryFile() as joined:
            restore_engine.verify_and_join(manifest,joined,chunks_dir=external)
            self.assertEqual(joined.read(),payload)
        with tempfile.TemporaryFile() as joined,self.assertRaisesRegex(
                restore_engine.RestoreError,"missing archive part"):
            restore_engine.verify_and_join(manifest,joined)

        # The repository may contain a good fallback, but explicit external
        # provisioning must NEVER silently use it when the external bytes
        # are tampered with, missing, or truncated.
        (self.package/"chunks/part000").write_bytes(payload)
        for replacement in (b"tampered external engine payload",
                            payload[:-1],None):
            with self.subTest(replacement=replacement):
                if replacement is None:
                    (external/"part000").unlink(missing_ok=True)
                else:
                    (external/"part000").write_bytes(replacement)
                with tempfile.TemporaryFile() as joined,self.assertRaises(
                        restore_engine.RestoreError):
                    restore_engine.verify_and_join(manifest,joined,chunks_dir=external)

    def test_external_engine_provisioning_refuses_symlink_root_or_part(self):
        payload=b"original engine data"
        external=self.package/"external"
        external.mkdir()
        manifest={"archive":{
            "partCount":1,"sizeBytes":len(payload),
            "sha256":hashlib.sha256(payload).hexdigest(),
            "parts":[{
                "path":"chunks/part000","sizeBytes":len(payload),
                "sha256":hashlib.sha256(payload).hexdigest(),
            }],
        }}
        (external/"part000").write_bytes(payload)
        alias=self.package/"linked-external"
        alias.symlink_to(external, target_is_directory=True)
        for invalid in (alias,external/"part000",self.package/"not-present",
                        Path("relative-chunks")):
            with self.subTest(invalid=str(invalid)):
                with tempfile.TemporaryFile() as joined,self.assertRaises(
                        restore_engine.RestoreError):
                    restore_engine.verify_and_join(manifest,joined,chunks_dir=invalid)
        (external/"part000").unlink()
        (external/"part000").symlink_to(self.package/"chunks"/"part000")
        with tempfile.TemporaryFile() as joined,self.assertRaisesRegex(
                restore_engine.RestoreError,"not a regular file"):
            restore_engine.verify_and_join(manifest,joined,chunks_dir=external)

    def test_external_chunk_path_must_follow_pinned_manifest_structure(self):
        external=self.package/"external"
        external.mkdir()
        payload=b"known data"
        (external/"part000").write_bytes(payload)
        for path in ("../part000","chunks/../../part000","other/part000",
                     "/tmp/part000","chunks/a/b/part000"):
            with self.subTest(path=path):
                manifest={"archive":{
                    "partCount":1,"sizeBytes":len(payload),
                    "sha256":hashlib.sha256(payload).hexdigest(),
                    "parts":[{
                        "path":path,"sizeBytes":len(payload),
                        "sha256":hashlib.sha256(payload).hexdigest(),
                    }],
                }}
                with tempfile.TemporaryFile() as joined,self.assertRaises(
                        restore_engine.RestoreError):
                    restore_engine.verify_and_join(manifest,joined,chunks_dir=external)

    def test_archive_path_traversal_and_escaping_symlink_are_rejected(self):
        for value in ("../escape", "/absolute", "a//b", "a/./b", "a\\b"):
            with self.subTest(value=value), self.assertRaises(restore_engine.RestoreError):
                restore_engine.safe_relative(value, "test path")
        with self.assertRaisesRegex(restore_engine.RestoreError, "escapes engine root"):
            restore_engine.normalize_link(restore_engine.PurePosixPath("root/link"), "../../../outside")

    def test_dependency_resolution_with_spaces_and_ampersand_in_engine_path(self):
        # Reproduces Parrot/Linux path: /home/daniel/Documents & Files/IT/Dan proj/...
        root = self.package / "Documents & Files" / "IT" / "Dan proj" / "Sim"
        library = root / "omnetpp-6.4.0" / "lib" / "liboppcmdenv.so"
        library.parent.mkdir(parents=True)
        library.write_bytes(b"stub dependency path")
        ldd_output = f"liboppcmdenv.so => {library} (0x00007f0123456789)\n"
        fake = CompletedProcess(args=["ldd"], returncode=0, stdout=ldd_output, stderr="")
        with patch.object(restore_engine.subprocess, "run", return_value=fake) as run:
            report = restore_engine.check_dependencies(root)
        self.assertEqual(len(report), 3)
        self.assertEqual(run.call_count, 3)

    def test_dependency_resolution_rejects_external_path_with_similar_prefix(self):
        root = self.package / "Documents & Files" / "Sim"
        external = root.with_name("Sim-sibling") / "liboppcmdenv.so"
        external.parent.mkdir(parents=True)
        external.write_bytes(b"external")
        fake = CompletedProcess(args=["ldd"], returncode=0,
                                stdout=f"liboppcmdenv.so => {external} (0x00007777)\n", stderr="")
        with patch.object(restore_engine.subprocess, "run", return_value=fake):
            with self.assertRaisesRegex(restore_engine.RestoreError, "resolved outside"):
                restore_engine.check_dependencies(root)

    def test_dependency_resolution_rejects_unstructured_ldd_output(self):
        root = self.package / "Documents & Files" / "Sim"
        fake = CompletedProcess(args=["ldd"], returncode=0,
                                stdout=f"liboppcmdenv.so => {root}/liboppcmdenv.so garbage\n", stderr="")
        with patch.object(restore_engine.subprocess, "run", return_value=fake):
            with self.assertRaisesRegex(restore_engine.RestoreError, "unrecognized ldd"):
                restore_engine.check_dependencies(root)


if __name__ == "__main__":
    unittest.main()
