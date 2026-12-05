from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from tools.run_scenario import build_engine_command
from tools.verify_evidence import EvidenceVerificationError, verify_engine_identity, verify_raw_artifacts


ROOT = Path(__file__).resolve().parents[1]
ENGINE_ROOT = Path("/workspace/Sim-engine")
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class RunEvidenceTests(unittest.TestCase):
    def test_fake_opp_run_on_path_cannot_replace_the_pinned_executable(self):
        command = build_engine_command(
            ENGINE_ROOT,
            Path("/tmp/generated"),
            Path("/tmp/results"),
            [ENGINE_ROOT / "inet-4.7.0/src/libINET.so"],
            [ENGINE_ROOT / "inet-4.7.0/src"],
        )
        self.assertIn(str(ENGINE_ROOT / "omnetpp-6.4.0/bin/opp_run"), command)
        self.assertNotIn(" opp_run ", command)

    def test_fake_engine_identity_is_rejected(self):
        expected = INVENTORY["engineArtifacts"]
        manifest = {
            "engineRoot": str(ENGINE_ROOT),
            "inetLibrary": str(ENGINE_ROOT / "inet-4.7.0/src/libINET.so"),
            "inetLibrarySha256": expected["inetLibrarySha256"],
            "loadedInetLibrary": str(ENGINE_ROOT / "inet-4.7.0/src/libINET.so"),
            "loadedInetLibrarySha256": expected["inetLibrarySha256"],
            "oppRun": str(ENGINE_ROOT / "omnetpp-6.4.0/bin/opp_run"),
            "oppRunSha256": "0" * 64,
        }
        with self.assertRaisesRegex(EvidenceVerificationError, "opp_run"):
            verify_engine_identity(manifest, INVENTORY, ENGINE_ROOT)

    def test_engine_identity_is_portable_to_a_relocated_engine_root(self):
        inventory = json.loads(json.dumps(INVENTORY))
        pin = inventory["engineArtifacts"]
        with tempfile.TemporaryDirectory() as temporary:
            engine_root = Path(temporary) / "relocated-engine"
            declared_root = Path(temporary) / "original-engine"
            paths = {
                "library": Path("inet-4.7.0/src/libINET.so"),
                "opp_run": Path(pin["oppRunPath"]),
                "opp_env": Path(pin["oppEnvPath"]),
                "activate": Path("activate.sh"),
            }
            content = {name: f"test artifact {name}".encode("utf-8") for name in paths}
            for name, relative in paths.items():
                path = engine_root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content[name])
            hashes = {name: hashlib.sha256(value).hexdigest() for name, value in content.items()}
            pin["inetLibrarySha256"] = hashes["library"]
            pin["oppRunSha256"] = hashes["opp_run"]
            pin["oppEnvSha256"] = hashes["opp_env"]
            pin["activateScriptSha256"] = hashes["activate"]
            inventory["inet"]["sharedLibrary"]["sha256"] = hashes["library"]
            manifest = {
                "engineRoot": str(declared_root),
                "inetLibrary": str(declared_root / paths["library"]),
                "inetLibrarySha256": hashes["library"],
                "loadedInetLibrary": str(declared_root / paths["library"]),
                "loadedInetLibrarySha256": hashes["library"],
                "oppRun": str(declared_root / paths["opp_run"]),
                "oppRunSha256": hashes["opp_run"],
                "oppEnv": str(declared_root / paths["opp_env"]),
                "oppEnvSha256": hashes["opp_env"],
                "activateScript": str(declared_root / paths["activate"]),
                "activateScriptSha256": hashes["activate"],
                "omnetppVersion": pin["omnetppVersion"],
                "omnetppBuild": pin["omnetppBuild"],
            }
            identity = {"inetLibrarySha256": hashes["library"], "omnetppBuild": pin["omnetppBuild"], "omnetppVersion": pin["omnetppVersion"], "oppEnvSha256": hashes["opp_env"], "oppRunSha256": hashes["opp_run"], "activateScriptSha256": hashes["activate"]}
            manifest["engineIdentitySha256"] = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            verify_engine_identity(manifest, inventory, engine_root)

    def test_tampered_environment_launcher_is_rejected(self):
        expected = INVENTORY["engineArtifacts"]
        manifest = {
            "engineRoot": str(ENGINE_ROOT),
            "inetLibrary": str(ENGINE_ROOT / "inet-4.7.0/src/libINET.so"),
            "inetLibrarySha256": expected["inetLibrarySha256"],
            "loadedInetLibrary": str(ENGINE_ROOT / "inet-4.7.0/src/libINET.so"),
            "loadedInetLibrarySha256": expected["inetLibrarySha256"],
            "oppRun": str(ENGINE_ROOT / expected["oppRunPath"]),
            "oppRunSha256": expected["oppRunSha256"],
            "oppEnv": str(ENGINE_ROOT / expected["oppEnvPath"]),
            "oppEnvSha256": "0" * 64,
            "activateScript": str(ENGINE_ROOT / "activate.sh"),
            "activateScriptSha256": expected["activateScriptSha256"],
            "omnetppVersion": expected["omnetppVersion"],
            "omnetppBuild": expected["omnetppBuild"],
        }
        with self.assertRaisesRegex(EvidenceVerificationError, "opp_env"):
            verify_engine_identity(manifest, INVENTORY, ENGINE_ROOT)

    def test_wrong_inet_library_is_rejected_against_inventory_pin(self):
        expected = INVENTORY["engineArtifacts"]
        manifest = {
            "engineRoot": str(ENGINE_ROOT),
            "inetLibrary": str(ENGINE_ROOT / "inet-4.7.0/src/libINET.so"),
            "inetLibrarySha256": expected["inetLibrarySha256"],
            "loadedInetLibrary": str(ENGINE_ROOT / "inet-4.7.0/src/libINET.so"),
            "loadedInetLibrarySha256": "0" * 64,
            "oppRun": str(ENGINE_ROOT / "omnetpp-6.4.0/bin/opp_run"),
            "oppRunSha256": expected["oppRunSha256"],
        }
        with self.assertRaisesRegex(EvidenceVerificationError, "INET"):
            verify_engine_identity(manifest, INVENTORY, ENGINE_ROOT)

    def test_wrong_on_disk_inet_library_is_rejected_even_when_manifest_claims_pin(self):
        expected = INVENTORY["engineArtifacts"]
        with tempfile.TemporaryDirectory() as temporary:
            engine_root = Path(temporary)
            library = engine_root / "inet-4.7.0" / INVENTORY["inet"]["sharedLibrary"]["path"]
            opp_run = engine_root / expected["oppRunPath"]
            opp_env = engine_root / expected["oppEnvPath"]
            activate = engine_root / "activate.sh"
            library.parent.mkdir(parents=True)
            opp_run.parent.mkdir(parents=True)
            opp_env.parent.mkdir(parents=True)
            library.write_bytes(b"not the pinned INET library")
            opp_run.write_bytes(b"fake opp_run")
            shutil.copyfile(ENGINE_ROOT / expected["oppEnvPath"], opp_env)
            shutil.copyfile(ENGINE_ROOT / "activate.sh", activate)
            manifest = {
                "engineRoot": str(engine_root),
                "inetLibrary": str(library),
                "inetLibrarySha256": expected["inetLibrarySha256"],
                "loadedInetLibrary": str(library),
                "loadedInetLibrarySha256": expected["inetLibrarySha256"],
                "oppRun": str(opp_run),
                "oppRunSha256": expected["oppRunSha256"],
                "oppEnv": str(opp_env),
                "oppEnvSha256": expected["oppEnvSha256"],
                "activateScript": str(activate),
                "activateScriptSha256": expected["activateScriptSha256"],
                "omnetppVersion": expected["omnetppVersion"],
                "omnetppBuild": expected["omnetppBuild"],
            }
            with self.assertRaisesRegex(EvidenceVerificationError, "INET"):
                verify_engine_identity(manifest, INVENTORY, engine_root)

    def test_modified_raw_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            run_root = Path(temporary)
            raw = run_root / "results" / "run.sca"
            raw.parent.mkdir()
            raw.write_text("original raw result\n", encoding="utf-8")
            digest = hashlib.sha256(raw.read_bytes()).hexdigest()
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
            manifest = {"rawFilesSha256": {"results/run.sca": hashlib.sha256(scalar.read_bytes()).hexdigest()}}
            with self.assertRaisesRegex(EvidenceVerificationError, "incomplete"):
                verify_raw_artifacts(run_root, manifest)


if __name__ == "__main__":
    unittest.main()
