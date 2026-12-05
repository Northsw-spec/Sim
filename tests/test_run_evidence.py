from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tools.run_scenario import build_engine_command
from tools.verify_evidence import EvidenceVerificationError, verify_engine_identity, verify_raw_artifacts


ROOT = Path(__file__).resolve().parents[1]
INVENTORY_TEMPLATE = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_engine_fixture(engine_root: Path) -> dict:
    inventory = json.loads(json.dumps(INVENTORY_TEMPLATE))
    pin = inventory["engineArtifacts"]
    relative_paths = {
        "library": Path("inet-4.7.0") / inventory["inet"]["sharedLibrary"]["path"],
        "oppRun": Path(pin["oppRunPath"]),
        "oppEnv": Path(pin["oppEnvPath"]),
        "activate": Path("activate.sh"),
    }
    for label, relative in relative_paths.items():
        path = engine_root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f"fixture artifact: {label}".encode("utf-8"))
    (engine_root / relative_paths["oppRun"]).chmod(0o700)
    hashes = {label: sha256(engine_root / relative) for label, relative in relative_paths.items()}
    pin.update({
        "inetLibrarySha256": hashes["library"],
        "oppRunSha256": hashes["oppRun"],
        "oppEnvSha256": hashes["oppEnv"],
        "activateScriptSha256": hashes["activate"],
    })
    inventory["inet"]["sharedLibrary"]["sha256"] = hashes["library"]
    return inventory


def make_engine_manifest(engine_root: Path, inventory: dict, declared_root: Path | None = None) -> dict:
    pin = inventory["engineArtifacts"]
    declared_root = (declared_root or engine_root).resolve()
    relative_paths = {
        "inetLibrary": Path("inet-4.7.0") / inventory["inet"]["sharedLibrary"]["path"],
        "oppRun": Path(pin["oppRunPath"]),
        "oppEnv": Path(pin["oppEnvPath"]),
        "activateScript": Path("activate.sh"),
    }
    library_hash = sha256(engine_root / relative_paths["inetLibrary"])
    opp_run_hash = sha256(engine_root / relative_paths["oppRun"])
    opp_env_hash = sha256(engine_root / relative_paths["oppEnv"])
    activate_hash = sha256(engine_root / relative_paths["activateScript"])
    identity = {
        "inetLibrarySha256": library_hash,
        "omnetppBuild": pin["omnetppBuild"],
        "omnetppVersion": pin["omnetppVersion"],
        "oppEnvSha256": opp_env_hash,
        "oppRunSha256": opp_run_hash,
        "activateScriptSha256": activate_hash,
    }
    return {
        "engineRoot": str(declared_root),
        "inetLibrary": str(declared_root / relative_paths["inetLibrary"]),
        "inetLibrarySha256": library_hash,
        "loadedInetLibrary": str(declared_root / relative_paths["inetLibrary"]),
        "loadedInetLibrarySha256": library_hash,
        "oppRun": str(declared_root / relative_paths["oppRun"]),
        "oppRunSha256": opp_run_hash,
        "oppEnv": str(declared_root / relative_paths["oppEnv"]),
        "oppEnvSha256": opp_env_hash,
        "activateScript": str(declared_root / relative_paths["activateScript"]),
        "activateScriptSha256": activate_hash,
        "omnetppVersion": pin["omnetppVersion"],
        "omnetppBuild": pin["omnetppBuild"],
        "engineIdentitySha256": hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest(),
    }


class RunEvidenceTests(unittest.TestCase):
    def test_fake_opp_run_on_path_cannot_replace_the_pinned_executable(self):
        engine_root = Path("/tmp/sim-engine-fixture")
        command = build_engine_command(
            engine_root,
            Path("/tmp/generated"),
            Path("/tmp/results"),
            [engine_root / "inet-4.7.0/src/libINET.so"],
            [engine_root / "inet-4.7.0/src"],
        )
        self.assertIn(str(engine_root / "omnetpp-6.4.0/bin/opp_run"), command)
        self.assertNotIn(" opp_run ", command)

    def test_fake_engine_identity_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            engine_root = Path(temporary) / "engine"
            inventory = make_engine_fixture(engine_root)
            manifest = make_engine_manifest(engine_root, inventory)
            manifest["oppRunSha256"] = "0" * 64
            with self.assertRaisesRegex(EvidenceVerificationError, "opp_run"):
                verify_engine_identity(manifest, inventory, engine_root)

    def test_tampered_environment_launcher_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            engine_root = Path(temporary) / "engine"
            inventory = make_engine_fixture(engine_root)
            manifest = make_engine_manifest(engine_root, inventory)
            manifest["oppEnvSha256"] = "0" * 64
            with self.assertRaisesRegex(EvidenceVerificationError, "opp_env"):
                verify_engine_identity(manifest, inventory, engine_root)

    def test_wrong_inet_library_is_rejected_against_inventory_pin(self):
        with tempfile.TemporaryDirectory() as temporary:
            engine_root = Path(temporary) / "engine"
            inventory = make_engine_fixture(engine_root)
            manifest = make_engine_manifest(engine_root, inventory)
            manifest["loadedInetLibrarySha256"] = "0" * 64
            with self.assertRaisesRegex(EvidenceVerificationError, "INET"):
                verify_engine_identity(manifest, inventory, engine_root)

    def test_wrong_on_disk_inet_library_is_rejected_even_when_manifest_claims_pin(self):
        with tempfile.TemporaryDirectory() as temporary:
            engine_root = Path(temporary) / "engine"
            inventory = make_engine_fixture(engine_root)
            manifest = make_engine_manifest(engine_root, inventory)
            library = engine_root / "inet-4.7.0" / inventory["inet"]["sharedLibrary"]["path"]
            library.write_bytes(b"not the pinned INET library")
            with self.assertRaisesRegex(EvidenceVerificationError, "INET"):
                verify_engine_identity(manifest, inventory, engine_root)

    def test_engine_identity_is_portable_to_a_relocated_engine_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary_root = Path(temporary)
            engine_root = temporary_root / "relocated-engine"
            declared_root = temporary_root / "original-engine"
            inventory = make_engine_fixture(engine_root)
            manifest = make_engine_manifest(engine_root, inventory, declared_root=declared_root)
            verify_engine_identity(manifest, inventory, engine_root)

    def test_modified_raw_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            run_root = Path(temporary)
            raw = run_root / "results" / "run.sca"
            raw.parent.mkdir()
            raw.write_text("original raw result\n", encoding="utf-8")
            digest = sha256(raw)
            manifest = {"rawFilesSha256": {"results/run.sca": digest}}
            verify_raw_artifacts(run_root, manifest)
            raw.write_text("manipulated raw result\n", encoding="utf-8")
            with self.assertRaisesRegex(EvidenceVerificationError, "hash"):
                verify_raw_artifacts(run_root, manifest)

    def test_omitted_raw_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            run_root = Path(temporary)
            scalar = run_root / "results" / "run.sca"
            vector = run_root / "results" / "run.vec"
            scalar.parent.mkdir()
            scalar.write_text("scalar evidence\n", encoding="utf-8")
            vector.write_text("vector evidence\n", encoding="utf-8")
            manifest = {"rawFilesSha256": {"results/run.sca": sha256(scalar)}}
            with self.assertRaisesRegex(EvidenceVerificationError, "incomplete"):
                verify_raw_artifacts(run_root, manifest)

    def test_scalar_parser_handles_engine_quoting_but_rejects_malformed_and_oversized_input(self):
        from unittest import mock
        from sim.sca import parse_scalars
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "one.sca"
            path.write_text('version 2\nscalar "sim.net.host-a" "sent:count" 12\n', encoding="utf-8")
            self.assertEqual(parse_scalars(path), [{
                "module": "sim.net.host-a", "name": "sent:count",
                "rawValue": "12", "line": 2,
            }])
            path.write_text("scalar n sent 1\nscalar n received 2\n")
            with mock.patch("sim.sca.MAX_SCALAR_RECORDS", 1):
                with self.assertRaisesRegex(ValueError, "too many scalar"):
                    parse_scalars(path)
            path.write_text("scalar n x " + "9" * 100 + "\n")
            with mock.patch("sim.sca.MAX_SCA_LINE_LENGTH", 60):
                with self.assertRaisesRegex(ValueError, "line is too long"):
                    parse_scalars(path)
            with mock.patch("sim.sca.MAX_SCA_BYTES", 1):
                with self.assertRaisesRegex(ValueError, "file-size limit"):
                    parse_scalars(path)
            path.write_text("scalar n unclosed 'string\n")
            with self.assertRaises(ValueError):
                parse_scalars(path)

    def test_raw_evidence_archive_has_bounded_file_count_and_bytes(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "1.sca").write_bytes(b"one")
            (root / "2.vec").write_bytes(b"two")
            manifest = {"rawFilesSha256": {"1.sca": sha256(root / "1.sca"), "2.vec": sha256(root / "2.vec")}}
            with mock.patch("tools.verify_evidence.MAX_RAW_ARTIFACTS", 1):
                with self.assertRaisesRegex(EvidenceVerificationError, "file-count or byte limit"):
                    verify_raw_artifacts(root, manifest)
            with mock.patch("tools.verify_evidence.MAX_EVIDENCE_BYTES", 5):
                with self.assertRaisesRegex(EvidenceVerificationError, "file-count or byte limit"):
                    verify_raw_artifacts(root, manifest)
            verify_raw_artifacts(root, manifest)


if __name__ == "__main__":
    unittest.main()
