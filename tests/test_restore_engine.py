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

    def test_runtime_checks_keep_engine_bytecode_read_only(self):
        completed = CompletedProcess([], 0, stdout="Version: 6.4.0, build: 260506-2cf25223fe",
                                     stderr="")
        with patch.dict("os.environ", {"PYTHONDONTWRITEBYTECODE": "",
                                       "PYTHONPATH": "/unrelated"}, clear=True):
            with patch.object(restore_engine.subprocess, "run", return_value=completed) as execute:
                restore_engine.verify_runtime(self.package)
        self.assertEqual(execute.call_count, 3)
        for call in execute.call_args_list:
            self.assertEqual(call.kwargs["env"]["PYTHONDONTWRITEBYTECODE"], "1")
            self.assertNotIn("PYTHONPATH", call.kwargs["env"])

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

    def test_installed_engine_rechecks_all_original_files_not_a_local_receipt(self):
        root = self.package / "installed"
        (root / "bin").mkdir(parents=True)
        (root / "bin").chmod(0o755)
        executable = root / "bin/opp_run"
        original = b"ELF pinned bytes"
        executable.write_bytes(original)
        executable.chmod(0o755)
        (root / "bin/alias").symlink_to("opp_run")
        manifest = {"tree": {"entryCount": 3, "entries": [
            {"path": "bin", "type": "directory", "mode": 0o755},
            {"path": "bin/opp_run", "type": "file", "mode": 0o755,
             "sizeBytes": len(original), "sha256": hashlib.sha256(original).hexdigest()},
            {"path": "bin/alias", "type": "symlink", "target": "opp_run"},
        ]}, "relocations": []}
        self.assertEqual(
            restore_engine.verify_installed_engine(root, manifest)["filesVerified"], 1)
        for replacement in (b"tampered engine", b"ELF pinned byte!", b""):
            with self.subTest(payload=replacement):
                executable.write_bytes(replacement)
                with self.assertRaisesRegex(restore_engine.RestoreError, "differs"):
                    restore_engine.verify_installed_engine(root, manifest)
        executable.write_bytes(original)
        executable.chmod(0o644)
        with self.assertRaisesRegex(restore_engine.RestoreError, "mode differs"):
            restore_engine.verify_installed_engine(root, manifest)
        executable.chmod(0o755)
        (root / "bin/alias").unlink()
        (root / "bin/alias").symlink_to("/tmp/non-pinned-executable")
        with self.assertRaisesRegex(restore_engine.RestoreError, "symlink differs"):
            restore_engine.verify_installed_engine(root, manifest)
        (root / "bin/alias").unlink()
        (root / "bin/alias").symlink_to("opp_run")
        self.assertEqual(
            restore_engine.verify_installed_engine(root, manifest)["entriesVerified"], 3)
        (root / "bin").rename(root / "old-bin")
        (root / "bin").symlink_to(root / "old-bin", target_is_directory=True)
        with self.assertRaisesRegex(restore_engine.RestoreError, "directory differs"):
            restore_engine.verify_installed_engine(root, manifest)

    def test_installed_engine_rejects_all_unmanifested_runtime_paths(self):
        root = self.package / "closed-inventory"
        (root / "bin").mkdir(parents=True)
        (root / "bin").chmod(0o755)
        executable = root / "bin/opp_run"
        original = b"pinned native binary"
        executable.write_bytes(original)
        executable.chmod(0o755)
        manifest = {"tree": {"entryCount": 2, "entries": [
            {"path": "bin", "type": "directory", "mode": 0o755},
            {"path": "bin/opp_run", "type": "file", "mode": 0o755,
             "sizeBytes": len(original), "sha256": hashlib.sha256(original).hexdigest()},
        ]}, "relocations": []}
        self.assertEqual(
            restore_engine.verify_installed_engine(root, manifest)["pathsInventoried"], 2)
        # Changing declared files is not necessary to exploit an open inventory.
        # All injected objects must fail closed even when the pinned executable
        # and its SHA-256 remain byte-for-byte unchanged.
        for relative in ("bin/loader.py", "bin/loader.pyc",
                         "bin/libInjected.so", "bin/extra.txt", "extra/start.sh"):
            with self.subTest(extra=relative):
                target = root / relative
                target.parent.mkdir(exist_ok=True)
                target.write_bytes(b"malicious but not in manifest")
                with self.assertRaisesRegex(
                        restore_engine.RestoreError, "undeclared installed engine entry"):
                    restore_engine.verify_installed_engine(root, manifest)
                target.unlink()
                if target.parent != root / "bin":
                    target.parent.rmdir()
        injection = root / "bin/unlisted-dir"
        injection.mkdir()
        with self.assertRaisesRegex(
                restore_engine.RestoreError, "undeclared installed engine entry"):
            restore_engine.verify_installed_engine(root, manifest)
        injection.rmdir()
        alias = root / "bin/unlisted-link"
        alias.symlink_to("/tmp/rogue-library.so")
        with self.assertRaisesRegex(
                restore_engine.RestoreError, "undeclared installed engine entry"):
            restore_engine.verify_installed_engine(root, manifest)
        alias.unlink()
        self.assertEqual(
            restore_engine.verify_installed_engine(root, manifest)["pathsInventoried"], 2)

    def test_installed_engine_reverses_only_declared_relocations_before_hashing(self):
        root = self.package / "restored"
        (root / "config").mkdir(parents=True)
        (root / "config").chmod(0o755)
        originals = {
            "config/python.cfg": b"home=@ENGINE_ROOT@\ninclude=@ENGINE_ROOT@\n",
            "config/desktop.txt": b"prefix=/workspace/Sim-engine\n",
        }
        records = [
            {"kind": "engine-root-token", "path": "config/python.cfg",
             "token": "@ENGINE_ROOT@", "expectedOccurrences": 2},
            {"kind": "prefix-replacement", "path": "config/desktop.txt",
             "token": "/workspace/Sim-engine", "prefix": "/workspace/Sim-engine",
             "expectedOccurrences": 1},
        ]
        for name, raw in originals.items():
            token = b"@ENGINE_ROOT@" if name.endswith(".cfg") else b"/workspace/Sim-engine"
            path = root / name
            path.write_bytes(raw.replace(token, str(root).encode("utf-8")))
            path.chmod(0o644)
        entries = [{"path": "config", "type": "directory", "mode": 0o755}]
        for name, raw in originals.items():
            entries.append({"path": name, "type": "file", "mode": 0o644,
                            "sizeBytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        manifest = {"tree": {"entryCount": len(entries), "entries": entries},
                    "relocations": records}
        self.assertEqual(
            restore_engine.verify_installed_engine(root, manifest)["relocationsVerified"], 2)
        target = root / "config/python.cfg"
        target.write_bytes(target.read_bytes().replace(b"home=", b"evil="))
        with self.assertRaisesRegex(restore_engine.RestoreError, "SHA-256 differs"):
            restore_engine.verify_installed_engine(root, manifest)
        target.write_bytes(b"home=@ENGINE_ROOT@\ninclude=@ENGINE_ROOT@\n")
        with self.assertRaisesRegex(restore_engine.RestoreError, "size differs"):
            restore_engine.verify_installed_engine(root, manifest)

    def test_parent_segments_use_one_relocation_identity_and_keep_symlinks_forbidden(self):
        spelled_parent = self.package / "intermediate"
        spelled_parent.mkdir()
        root = self.package / "restored-noncanonical"
        root.mkdir()
        alias = spelled_parent / ".." / root.name
        original = b"home=@ENGINE_ROOT@/bin\n"
        target = root / "python.cfg"
        target.write_bytes(original)
        target.chmod(0o644)
        manifest = {"tree": {"entryCount": 1, "entries": [
            {"path": "python.cfg", "type": "file", "mode": 0o644,
             "sizeBytes": len(original), "sha256": hashlib.sha256(original).hexdigest()},
        ]}, "relocations": [
            {"kind": "engine-root-token", "path": "python.cfg",
             "token": "@ENGINE_ROOT@", "expectedOccurrences": 1},
        ]}
        restore_engine.apply_relocations(alias, manifest)
        self.assertEqual(target.read_bytes(), original.replace(
            b"@ENGINE_ROOT@", str(root).encode("utf-8")))
        for spelling in (root, alias):
            self.assertEqual(restore_engine.verify_installed_engine(
                spelling, manifest)["relocationsVerified"], 1)

        # The alias/.. spelling appears lexically harmless, but resolving
        # first would cross a symlink. Neither restore nor reuse may do so.
        linked = self.package / "linked"
        linked.symlink_to(spelled_parent, target_is_directory=True)
        invalid = linked / ".." / root.name
        with self.assertRaisesRegex(restore_engine.RestoreError, "symlinks"):
            restore_engine.verify_installed_engine(invalid, manifest)
        with self.assertRaisesRegex(restore_engine.RestoreError, "symlinks"):
            restore_engine.canonical_engine_path(linked / ".." / "new-engine")

    def test_generated_extension_manifest_must_match_pinned_template(self):
        root = self.package / "rendered"
        (root / "ext").mkdir(parents=True)
        (root / "ext").chmod(0o755)
        template = b'{"schemaVersion":1,"extensions":[],"library":"@ENGINE_ROOT@"}\n'
        (root / "ext/template.json").write_bytes(template)
        (root / "ext/template.json").chmod(0o644)
        model = {"tree": {"entryCount": 2, "entries": [
            {"path": "ext", "type": "directory", "mode": 0o755},
            {"path": "ext/template.json", "type": "file", "mode": 0o644,
             "sizeBytes": len(template), "sha256": hashlib.sha256(template).hexdigest()},
        ]}, "relocations": [{
            "kind": "render-extension-manifest", "path": "ext/template.json",
            "outputPath": "ext/manifest.json", "token": "@ENGINE_ROOT@",
            "expectedOccurrences": 1,
        }], "components": {"omnetpp": {"version": "6.4.0"},
                           "inet": {"version": "4.7.0"}},
            "sha256": {"libINET.so": "a" * 64}}
        rendered = {"schemaVersion": 1, "extensions": [], "library": str(root),
                    "engine": {"omnetpp": "6.4.0", "inet": "4.7.0",
                               "inetLibrarySha256": "a" * 64}}
        import json
        generated = root / "ext/manifest.json"
        generated.write_text(json.dumps(rendered, indent=2, sort_keys=True) + "\n")
        generated.chmod(0o644)
        self.assertEqual(
            restore_engine.verify_installed_engine(root, model)["generatedManifestsVerified"], 1)
        generated.write_text(generated.read_text().replace("6.4.0", "6.4.1"))
        with self.assertRaisesRegex(restore_engine.RestoreError, "manifest differs"):
            restore_engine.verify_installed_engine(root, model)
        generated.unlink()
        with self.assertRaisesRegex(restore_engine.RestoreError, "missing"):
            restore_engine.verify_installed_engine(root, model)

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
