from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from sim.sca import expectations_require_packet_activity, inspect_result_set, inspect_vector_results
from tools.run_scenario import build_engine_command
from tools.verify_evidence import (
    EvidenceVerificationError, verify_evidence, verify_engine_identity,
    verify_input_snapshots, verify_raw_artifacts, verify_resource_limits,
    verify_scalar_manifest, verify_source_provenance,
)
from sim.compiler import OUTPUT_VECTOR_BUFFER_BYTES, OUTPUT_VECTOR_MEMORY_LIMIT_BYTES


ROOT = Path(__file__).resolve().parents[1]
INVENTORY_TEMPLATE = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_vci(path: Path, vector_path: Path, *, vector_id: int, module: str, name: str,
              value: int, sample_count: int = 1) -> None:
    text = (
        f"file {vector_path.stat().st_size} 1\nversion 3\n"
        f"vector {vector_id} {module} {name} ETV\n"
        f"{vector_id}\t0\t1\t0\t0\t0.1\t0.1\t{sample_count}\t{value}\t{value}\t{value * sample_count}\t{value * value * sample_count}\n"
    )
    path.write_text(text, encoding="utf-8")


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
    def test_compact_scalar_manifest_preserves_raw_replay_and_legacy_fail_closed(self):
        scalars = [
            {"module": "net.hostA.app[0]", "name": "Pings sent",
             "value": 4.0, "rawValue": "4"},
            {"module": "net.hostA.app[0]", "name": "pingRxSeq:count",
             "value": 4.0, "rawValue": "4"},
        ]
        # New manifests carry one copy, old published archives may have two.
        verify_scalar_manifest(scalars, {"scalars": scalars})
        verify_scalar_manifest(scalars, {"scalars": scalars, "observations": scalars})
        for altered in (
            {}, {"scalars": []},
            {"scalars": scalars[:-1]},
            {"observations": scalars},
            {"scalars": scalars, "observations": scalars[:-1]},
            {"scalars": scalars, "observations": None},
        ):
            with self.subTest(altered=altered):
                with self.assertRaises(EvidenceVerificationError):
                    verify_scalar_manifest(scalars, altered)
        # Keep the publisher compact; only the raw .sca file is an
        # authoritative source of every scalar record.
        publisher = (ROOT / "tools/run_scenario.py").read_text(encoding="utf-8")
        self.assertIn('"scalars": scalars,', publisher)
        self.assertNotIn('"observations": scalars,', publisher)

    def test_replay_comparisons_reject_boolean_integer_aliases(self):
        with self.assertRaisesRegex(EvidenceVerificationError, "scalar observations"):
            verify_scalar_manifest([{"matches": 1}], {"scalars": [{"matches": True}]})

    def test_archived_input_snapshots_reject_boolean_integer_aliases(self):
        verify_input_snapshots(
            {"revision": 1}, {"revision": 1},
            {"assertions": [{"value": 1}]},
            {"assertions": [{"value": 1}]},
        )
        with self.assertRaisesRegex(EvidenceVerificationError, "archived input files"):
            verify_input_snapshots(
                {"revision": True}, {"revision": 1},
                {"assertions": [{"value": 1}]},
                {"assertions": [{"value": 1}]},
            )
        with self.assertRaisesRegex(EvidenceVerificationError, "archived input files"):
            verify_input_snapshots(
                {"revision": 1}, {"revision": 1},
                {"assertions": [{"value": True}]},
                {"assertions": [{"value": 1}]},
            )

    def test_source_provenance_rejects_boolean_integer_aliases(self):
        expected = {
            "commitSha": "abc", "workingTreeClean": True,
            "sourceStateVerified": True, "provenanceMode": "source",
            "sourceManifestSha256": None,
        }
        verify_source_provenance(expected, expected)
        with self.assertRaisesRegex(EvidenceVerificationError, "workingTreeClean"):
            verify_source_provenance({**expected, "workingTreeClean": 1}, expected)

    def test_resource_limits_require_exact_json_number_types(self):
        expected = {
            "outputVectorBufferBytes": OUTPUT_VECTOR_BUFFER_BYTES,
            "outputVectorsMemoryLimitBytes": OUTPUT_VECTOR_MEMORY_LIMIT_BYTES,
        }
        verify_resource_limits(expected)
        with self.assertRaisesRegex(EvidenceVerificationError, "memory policy"):
            verify_resource_limits({
                **expected,
                "outputVectorBufferBytes": float(OUTPUT_VECTOR_BUFFER_BYTES),
            })

    def test_evidence_exit_code_must_be_an_integer_zero(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "manifest.json"
            path.write_text(json.dumps({
                "schemaVersion": 3,
                "verifierVersion": "r0-5",
                "status": "ENGINE_TESTED",
                "exitCode": False,
            }), encoding="utf-8")
            with self.assertRaisesRegex(
                    EvidenceVerificationError, "independently verifiable completed engine result"):
                verify_evidence(
                    path, ROOT / "capabilities/inet-4.7.0.json",
                    Path(temp) / "missing-engine",
                )


    def test_strict_manifest_parser_rejects_duplicate_and_nonfinite_json(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"manifest.json"
            for raw in (b'{"schemaVersion":2,"schemaVersion":2}',
                        b'{"schemaVersion":NaN}',
                        b'{"schemaVersion":Infinity}',
                        b'{"schemaVersion":1e400}',
                        b'{"schemaVersion":1e-4000}'):
                with self.subTest(raw=raw):
                    path.write_bytes(raw)
                    with self.assertRaisesRegex(
                            EvidenceVerificationError,"invalid or ambiguous JSON"):
                        verify_evidence(path, ROOT/"capabilities/inet-4.7.0.json",
                                        Path(temp)/"missing-engine")

    def test_product_replay_requires_the_exact_manifest_run_id(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "manifest.json"
            cases = (
                ({"schemaVersion": 3, "verifierVersion": "r0-5"},
                 "expected product run"),
                ({"schemaVersion": 3, "verifierVersion": "r0-5",
                  "runId": "a" * 32}, "expected product run"),
                ({"schemaVersion": 3, "verifierVersion": "r0-5",
                  "runId": "not-a-run"}, "malformed"),
                ({"schemaVersion": 2, "verifierVersion": "r0-4"},
                 "unsupported evidence manifest"),
                ({"schemaVersion": 3.0, "verifierVersion": "r0-5"},
                 "unsupported evidence manifest"),
            )
            for manifest, message in cases:
                with self.subTest(run_id=manifest.get("runId")):
                    path.write_text(json.dumps(manifest), encoding="utf-8")
                    with self.assertRaisesRegex(EvidenceVerificationError, message):
                        verify_evidence(
                            path, ROOT / "capabilities/inet-4.7.0.json",
                            Path(temp) / "missing-engine", expected_run_id="b" * 32,
                        )

    def test_packet_signal_recognition_is_generic_and_never_arp_specific(self):
        from sim.sca import is_packet_vector_signal
        self.assertTrue(is_packet_vector_signal("arpRequestSent:vector(packetBytes)"))
        self.assertTrue(is_packet_vector_signal("arpReplySent:vector(packetBytes)"))
        self.assertTrue(is_packet_vector_signal("ipv4DatagramSent:vector(packetBytes)"))
        self.assertTrue(is_packet_vector_signal("rxPkOk:vector"))
        for candidate in ("arpResolutionInitiated:count", "temperature:vector",
                          "applicationLatency:vector", "packetMeasurement:vector"):
            self.assertFalse(is_packet_vector_signal(candidate))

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

    def test_nested_manifest_must_be_named_in_raw_hash_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            run_root = Path(temporary)
            results = run_root / "results"
            results.mkdir()
            scalar = results / "run.sca"
            nested_manifest = results / "manifest.json"
            scalar.write_text("scalar evidence\n", encoding="utf-8")
            nested_manifest.write_text("unlisted raw metadata\n", encoding="utf-8")
            manifest = {"rawFilesSha256": {"results/run.sca": sha256(scalar)}}
            with self.assertRaisesRegex(EvidenceVerificationError, "incomplete"):
                verify_raw_artifacts(run_root, manifest)

    def test_external_symlink_in_raw_evidence_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            external = root / "outside.sca"
            external.write_text("raw data\n", encoding="utf-8")
            run_root = root / "run"
            run_root.mkdir()
            (run_root / "result.sca").symlink_to(external)
            manifest = {"rawFilesSha256": {"result.sca": sha256(external)}}
            with self.assertRaisesRegex(EvidenceVerificationError, "symlink"):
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

    def test_engine_result_set_requires_scalar_vector_and_matching_index_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            results = Path(temporary)
            (results / "run.sca").write_text("version 3\n", encoding="utf-8")
            vector = results / "run.vec"
            vector.write_text(
                "version 3\nvector 4 net.host.eth txPk:vector(packetBytes) ETV\n"
                "4\t0\t0.1\t64\n",
                encoding="utf-8",
            )
            index = results / "run.vci"
            write_vci(index, vector, vector_id=4, module="net.host.eth",
                      name="txPk:vector(packetBytes)", value=64)

            scalar, parsed_vector, parsed_index, observation = inspect_result_set(results)

            self.assertEqual((scalar.name, parsed_vector.name, parsed_index.name), ("run.sca", "run.vec", "run.vci"))
            self.assertEqual(observation["positivePacketSamples"], 1)
            index.unlink()
            with self.assertRaisesRegex(ValueError, "exactly one"):
                inspect_result_set(results)

    def test_packet_rubric_cannot_use_an_empty_or_zero_vector_as_traffic(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            vector = root / "run.vec"
            vector.write_text(
                "version 3\nvector 4 net.host.app[0] pingTxSeq:vector ETV\n"
                "4\t0\t0.1\t0\n",
                encoding="utf-8",
            )
            index = root / "run.vci"
            write_vci(index, vector, vector_id=4, module="net.host.app[0]",
                      name="pingTxSeq:vector", value=0)
            observation = inspect_vector_results(vector, index)
            expectations = {"assertions": [{"scalar": "Pings sent", "operator": ">=", "value": 1}]}

            self.assertTrue(expectations_require_packet_activity(expectations))
            self.assertEqual(observation["positivePacketSamples"], 0)
            vector.write_text(
                "version 3\nvector 4 net.host.app[0] pingTxSeq:vector ETV\n"
                "4\t0\t0.1\tNaN\n",
                encoding="utf-8",
            )
            write_vci(index, vector, vector_id=4, module="net.host.app[0]",
                      name="pingTxSeq:vector", value=0)
            with self.assertRaisesRegex(ValueError, "not finite"):
                inspect_vector_results(vector, index)

    def test_vector_index_cannot_be_paired_with_another_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            vector = root / "run.vec"
            vector.write_text(
                "version 3\nvector 1 host.eth txPk:vector(packetBytes) ETV\n"
                "1\t0\t0.1\t64\n",
                encoding="utf-8",
            )
            index = root / "run.vci"
            index.write_text(
                "file 999 1\nversion 3\n"
                "vector 1 host.eth txPk:vector(packetBytes) ETV\n"
                "1\t0\t1\t0\t0\t0.1\t0.1\t1\t64\t64\t64\t4096\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "does not match"):
                inspect_vector_results(vector, index)

    def test_changed_vector_samples_cannot_reuse_old_index_aggregates(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            vector = root / "run.vec"
            vector.write_text(
                "version 3\nvector 1 host.eth txPk:vector(packetBytes) ETV\n"
                "1\t0\t0.1\t64\n",
                encoding="utf-8",
            )
            index = root / "run.vci"
            write_vci(index, vector, vector_id=1, module="host.eth",
                      name="txPk:vector(packetBytes)", value=64)
            vector.write_text(
                "version 3\nvector 1 host.eth txPk:vector(packetBytes) ETV\n"
                "1\t0\t0.1\t00\n",
                encoding="utf-8",
            )
            self.assertEqual(vector.stat().st_size, int(index.read_text().split()[1]))
            with self.assertRaisesRegex(ValueError, "does not match"):
                inspect_vector_results(vector, index)


if __name__ == "__main__":
    unittest.main()
