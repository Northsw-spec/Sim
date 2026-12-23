#!/usr/bin/env python3
"""Independently verify one archived Sim real-engine evidence directory."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

# Read evidence-verifier dependencies from source, never ignored bytecode.
# Also avoid creating new Git-ignored caches in the source tree.
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True
sys.pycache_prefix = os.devnull

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.assess import classify_assertion_result, evaluate_assertions, evaluate_log_assertions, validate_expectations  # noqa: E402
from sim.compiler import (  # noqa: E402
    OUTPUT_VECTOR_BUFFER_BYTES,
    OUTPUT_VECTOR_MEMORY_LIMIT_BYTES,
    compile_document,
)
from sim.domain import document_seed  # noqa: E402
from sim.verified_isolated_probe import (  # noqa: E402
    MAX_PROBE_SOURCE_BYTES, validate_probe_source_binding,
)
from sim.scenario_provenance import EVIDENCE_SOURCE_FILES, bind_scenario_sources, bind_verified_status  # noqa: E402
from sim.sca import expectations_require_packet_activity, inspect_result_set, parse_scalars  # noqa: E402
from sim.runner_protocol import VERIFIABLE_RUN_STATUSES  # noqa: E402
from sim.repair import validate_repair_candidate  # noqa: E402
from sim.engine_artifacts import engine_hash_is_pinned  # noqa: E402
from sim.json_contract import canonical_json_sha256, loads_strict, same_json_value  # noqa: E402
from sim.evidence_io import read_bounded_regular_bytes  # noqa: E402
from sim.pcap import verify_pcap_capture_set  # noqa: E402
from sim.pcap_wifi import verify_native_wifi_captures  # noqa: E402
from sim.source_provenance import source_provenance  # noqa: E402


class EvidenceVerificationError(ValueError):
    pass


MAX_RAW_ARTIFACTS = 5000
MAX_EVIDENCE_BYTES = 256 * 1024 * 1024
MAX_MANIFEST_BYTES = 32 * 1024 * 1024


from sim.live_network import profile
from sim.live_control import MAX_JOURNAL, SCHEDULER, verify_completed_journal

def verify_scalar_manifest(scalars: list[dict[str, Any]], manifest: dict[str, Any]) -> None:
    """Compare original .sca records with the sole canonical scalar claim.

    Pre-compaction archives may still carry an 'observations' alias. Accept
    that legacy alias only if it matches the independently parsed source,
    never let it override the canonical 'scalars' claim.
    """
    if not scalars or not same_json_value(scalars, manifest.get("scalars")):
        raise EvidenceVerificationError("parsed scalar observations do not match the manifest")
    if ("observations" in manifest
            and not same_json_value(scalars, manifest["observations"])):
        raise EvidenceVerificationError("legacy scalar observation alias contradicts raw .sca")


def verify_source_provenance(manifest: dict[str, Any], actual_source: dict[str, Any]) -> None:
    """Require exact JSON types for replayed source identity fields."""
    for field in ("commitSha", "workingTreeClean", "sourceStateVerified",
                  "provenanceMode", "sourceManifestSha256"):
        if not same_json_value(manifest.get(field), actual_source.get(field)):
            raise EvidenceVerificationError("source provenance mismatch: " + field)


def verify_input_snapshots(
    source_document: Any, document: Any,
    source_expectations: Any, expectations: Any,
) -> None:
    """Ensure archived and compiled JSON inputs match without type aliases."""
    if (not same_json_value(source_document, document)
            or not same_json_value(source_expectations, expectations)):
        raise EvidenceVerificationError(
            "archived input files do not match the compiled document and expectations",
        )


def verify_resource_limits(resource_limits: Any) -> None:
    """Bind declared resource budgets to their exact integer policy values."""
    expected = {
        "outputVectorBufferBytes": OUTPUT_VECTOR_BUFFER_BYTES,
        "outputVectorsMemoryLimitBytes": OUTPUT_VECTOR_MEMORY_LIMIT_BYTES,
    }
    if (not isinstance(resource_limits, dict)
            or not all(same_json_value(resource_limits.get(key), value)
                       for key, value in expected.items())):
        raise EvidenceVerificationError(
            "output-vector memory policy does not match the compiled runner policy",
        )


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_raw_artifacts(run_root: Path, manifest: dict[str, Any]) -> None:
    hashes = manifest.get("rawFilesSha256")
    if not isinstance(hashes, dict) or not hashes:
        raise EvidenceVerificationError("raw-file hash manifest is missing")
    resolved_root = run_root.resolve(strict=True)
    actual_files: set[str] = set()
    total_bytes = 0
    for candidate in run_root.rglob("*"):
        if candidate.is_symlink():
            raise EvidenceVerificationError(f"evidence directory contains a symlink: {candidate.relative_to(run_root)}")
        relative = candidate.relative_to(run_root).as_posix()
        if candidate.is_file() and relative != "manifest.json":
            actual_files.add(relative)
            total_bytes += candidate.stat().st_size
            if len(actual_files) > MAX_RAW_ARTIFACTS or total_bytes > MAX_EVIDENCE_BYTES:
                raise EvidenceVerificationError("evidence archive exceeds its file-count or byte limit")
    if actual_files != set(hashes):
        raise EvidenceVerificationError("raw-file hash manifest is incomplete or lists files that are not present")
    for relative, expected in hashes.items():
        if not isinstance(relative, str) or not relative or Path(relative).is_absolute() or ".." in Path(relative).parts:
            raise EvidenceVerificationError("raw-file manifest contains an unsafe path")
        path = run_root / relative
        if path.is_symlink() or not path.is_file():
            raise EvidenceVerificationError(f"raw file is missing or is a symlink: {relative}")
        try:
            path.resolve(strict=True).relative_to(resolved_root)
        except ValueError as error:
            raise EvidenceVerificationError(f"raw file escapes its evidence directory: {relative}") from error
        if not isinstance(expected, str) or sha256(path) != expected:
            raise EvidenceVerificationError(f"raw-file hash mismatch: {relative}")


def verify_compile_manifest(
    path: Path, expected_sha256: str, raw_hashes: dict[str, Any],
    expected_replay_bytes: bytes,
) -> dict[str, Any]:
    """Bind the archived compile plan to both the run hashes and fresh replay."""
    if (not isinstance(expected_sha256, str)
            or raw_hashes.get("compile-manifest.json") != expected_sha256):
        raise EvidenceVerificationError(
            "compile manifest is not bound to raw-file and run provenance",
        )
    try:
        raw = read_bounded_regular_bytes(path, 32 * 1024 * 1024)
    except (OSError, ValueError) as error:
        raise EvidenceVerificationError("compile manifest is missing, unsafe or oversized") from error
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise EvidenceVerificationError("compile manifest hash disagrees with run provenance")
    try:
        parsed = loads_strict(raw)
    except ValueError as error:
        raise EvidenceVerificationError("compile manifest has invalid or ambiguous JSON") from error
    if raw != expected_replay_bytes:
        raise EvidenceVerificationError(
            "compile manifest differs from independent source, adapter and EngineIR replay",
        )
    return parsed


def verify_engine_identity(manifest: dict[str, Any], inventory: dict[str, Any], engine_root: Path) -> None:
    pin = inventory.get("engineArtifacts")
    if not isinstance(pin, dict):
        raise EvidenceVerificationError("inventory has no pinned engine artifact identity")
    root = engine_root.resolve(strict=True)
    library_relative = Path("inet-4.7.0") / inventory["inet"]["sharedLibrary"]["path"]
    expected_library = (root / library_relative).resolve(strict=True)
    expected_opp_run = (root / pin["oppRunPath"]).resolve(strict=True)
    expected_opp_env = (root / pin["oppEnvPath"]).resolve(strict=True)
    expected_activate = (root / "activate.sh").resolve(strict=True)
    declared_root = Path(str(manifest.get("engineRoot", ""))).resolve()
    declared_library = Path(str(manifest.get("inetLibrary", ""))).resolve()
    loaded_library = Path(str(manifest.get("loadedInetLibrary", ""))).resolve()
    declared_opp_run = Path(str(manifest.get("oppRun", ""))).resolve()
    declared_opp_env = Path(str(manifest.get("oppEnv", ""))).resolve()
    declared_activate = Path(str(manifest.get("activateScript", ""))).resolve()
    if declared_library != declared_root / library_relative or loaded_library != declared_library:
        raise EvidenceVerificationError("loaded INET library path does not match the pinned engine")
    if declared_opp_run != declared_root / pin["oppRunPath"]:
        raise EvidenceVerificationError("opp_run path does not match the pinned engine")
    actual_library_hash = sha256(expected_library)
    actual_opp_run_hash = sha256(expected_opp_run)
    expected_library_hash = pin.get("inetLibrarySha256")
    expected_opp_run_hash = pin.get("oppRunSha256")
    if (
        actual_library_hash != expected_library_hash
        or actual_library_hash != inventory["inet"]["sharedLibrary"]["sha256"]
        or manifest.get("inetLibrarySha256") != expected_library_hash
        or manifest.get("loadedInetLibrarySha256") != expected_library_hash
    ):
        raise EvidenceVerificationError("INET library hash does not match the pinned INET binary")
    if actual_opp_run_hash != expected_opp_run_hash or manifest.get("oppRunSha256") != expected_opp_run_hash:
        raise EvidenceVerificationError("opp_run hash does not match the pinned engine executable")
    actual_opp_env_hash = sha256(expected_opp_env)
    actual_activate_hash = sha256(expected_activate)
    if (declared_opp_env != declared_root / pin["oppEnvPath"]
            or not engine_hash_is_pinned(pin, "oppEnvSha256", actual_opp_env_hash)
            or manifest.get("oppEnvSha256") != actual_opp_env_hash):
        raise EvidenceVerificationError("opp_env launcher does not match the pinned engine setup")
    if (declared_activate != declared_root / "activate.sh"
            or not engine_hash_is_pinned(pin, "activateScriptSha256", actual_activate_hash)
            or manifest.get("activateScriptSha256") != actual_activate_hash):
        raise EvidenceVerificationError("activate.sh does not match the pinned engine setup")
    if manifest.get("omnetppVersion") != pin.get("omnetppVersion") or manifest.get("omnetppBuild") != pin.get("omnetppBuild"):
        raise EvidenceVerificationError("OMNeT++ version/build does not match the pinned engine")
    engine_identity = {
        "inetLibrarySha256": actual_library_hash,
        "omnetppBuild": pin.get("omnetppBuild"),
        "omnetppVersion": pin.get("omnetppVersion"),
        "oppEnvSha256": actual_opp_env_hash,
        "oppRunSha256": actual_opp_run_hash,
        "activateScriptSha256": actual_activate_hash,
    }
    expected_identity = hashlib.sha256(json.dumps(engine_identity, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    if manifest.get("engineIdentitySha256") != expected_identity:
        raise EvidenceVerificationError("engine identity fingerprint does not match the pinned binaries")


def verify_evidence(manifest_path: Path, inventory_path: Path, engine_root: Path,
                    *, expected_run_id: str | None = None) -> dict[str, Any]:
    if manifest_path.is_symlink():
        raise EvidenceVerificationError("evidence manifest cannot be a symlink")
    manifest_path = manifest_path.resolve(strict=True)
    run_root = manifest_path.parent
    # Keep an immutable exact-byte identity of the manifest this independent
    # verifier actually interpreted. API readers must reject a different
    # manifest substituted after verification (check-to-use race).
    try:
        manifest_raw = read_bounded_regular_bytes(manifest_path, MAX_MANIFEST_BYTES)
    except ValueError as error:
        raise EvidenceVerificationError("evidence manifest exceeds size or is not regular") from error
    try:
        manifest = loads_strict(manifest_raw, validate_complexity=False)
    except ValueError as error:
        raise EvidenceVerificationError("evidence manifest has invalid or ambiguous JSON") from error
    if not isinstance(manifest, dict):
        raise EvidenceVerificationError("evidence manifest must be a JSON object")
    manifest_sha256 = hashlib.sha256(manifest_raw).hexdigest()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    if (type(manifest.get("schemaVersion")) is not int
            or manifest["schemaVersion"] != 3
            or manifest.get("verifierVersion") != "r0-5"):
        raise EvidenceVerificationError("unsupported evidence manifest schema or verifier version")
    run_id = manifest.get("runId")
    if run_id is not None and (not isinstance(run_id, str)
                               or not re.fullmatch(r"[a-f0-9]{32}", run_id)):
        raise EvidenceVerificationError("evidence run ID is malformed")
    if expected_run_id is not None and (
            not re.fullmatch(r"[a-f0-9]{32}", expected_run_id)
            or run_id != expected_run_id):
        raise EvidenceVerificationError("evidence run ID does not match the expected product run")
    status = manifest.get("status")
    exit_code = manifest.get("exitCode")
    if (not isinstance(status, str) or status not in VERIFIABLE_RUN_STATUSES
            or type(exit_code) is not int or exit_code != 0):
        raise EvidenceVerificationError("evidence is not an independently verifiable completed engine result")
    if manifest.get("timedOut") or manifest.get("cancelled"):
        raise EvidenceVerificationError("run has timeout or cancellation")
    # Never conflate a clean Git worktree with a hash-verified packaged
    # installation; distinguish these source provenance modes in evidence.
    actual_source = source_provenance(ROOT)
    if not actual_source["sourceStateVerified"]:
        raise EvidenceVerificationError("source checkout/package cannot be authenticated locally")
    verify_source_provenance(manifest, actual_source)
    source_hashes = manifest.get("sourceSha256")
    if not isinstance(source_hashes, dict) or set(source_hashes) != set(EVIDENCE_SOURCE_FILES):
        raise EvidenceVerificationError("source-file hash provenance is missing")
    for relative in EVIDENCE_SOURCE_FILES:
        source = ROOT / relative
        if not source.is_file() or sha256(source) != source_hashes[relative]:
            raise EvidenceVerificationError(f"source-file hash mismatch: {relative}")
    verify_raw_artifacts(run_root, manifest)
    verify_engine_identity(manifest, inventory, engine_root)
    verify_resource_limits(manifest.get("resourceLimits"))
    raw_names = set(manifest["rawFilesSha256"])
    if not any(name.endswith(".vec") for name in raw_names) or not any(name.endswith(".vci") for name in raw_names):
        raise EvidenceVerificationError("raw vector and index files are missing from the evidence package")

    def checked_file(relative: str, expected_hash: str | None) -> Path:
        path = run_root / relative
        if path.is_symlink() or not path.is_file() or path.resolve().parent != run_root.resolve() and run_root.resolve() not in path.resolve().parents:
            raise EvidenceVerificationError(f"required evidence file is missing or unsafe: {relative}")
        if expected_hash is None or sha256(path) != expected_hash:
            raise EvidenceVerificationError(f"evidence file hash does not match its manifest field: {relative}")
        return path

    document_path = checked_file("document.json", manifest.get("documentSha256"))
    expectations_path = checked_file("expectations.json", manifest.get("expectationsSha256"))
    source_document_path = checked_file("source-document.json", manifest.get("sourceDocumentSha256"))
    source_expectations_path = checked_file("source-expectations.json", manifest.get("sourceExpectationsSha256"))
    ini_path = checked_file("omnetpp.ini", manifest.get("iniSha256"))
    compile_manifest_sha = manifest.get("compileManifestSha256")
    if not isinstance(compile_manifest_sha, str):
        raise EvidenceVerificationError("compile manifest hash is missing from run provenance")
    compile_manifest_path = checked_file("compile-manifest.json", compile_manifest_sha)
    ned_paths = [path for path in run_root.rglob("*.ned") if not path.is_symlink() and sha256(path) == manifest.get("nedSha256")]
    if len(ned_paths) != 1:
        raise EvidenceVerificationError("generated NED file is missing, duplicated, or changed")
    document = json.loads(document_path.read_text(encoding="utf-8"))
    expectations = json.loads(expectations_path.read_text(encoding="utf-8"))
    source_document = json.loads(source_document_path.read_text(encoding="utf-8"))
    source_expectations = json.loads(source_expectations_path.read_text(encoding="utf-8"))
    verify_input_snapshots(
        source_document, document, source_expectations, expectations,
    )
    probe_binding = manifest.get("probeSourceBinding")
    probe_source_sha = manifest.get("probeSourceDocumentSha256")
    probe_source_name = "probe-source-document.json"
    if probe_binding is None:
        if probe_source_sha is not None or probe_source_name in raw_names:
            raise EvidenceVerificationError("probe source archive has no typed transformation receipt")
    else:
        if not isinstance(probe_binding, dict):
            raise EvidenceVerificationError("probe source transformation receipt is malformed")
        raw_probe_sha = manifest["rawFilesSha256"].get(probe_source_name)
        if not isinstance(raw_probe_sha, str) or raw_probe_sha != probe_source_sha:
            raise EvidenceVerificationError("probe source archive hash is not bound to raw-file evidence")
        if (probe_binding.get("kernelEventlogRequested") is not True
                or manifest.get("kernelEventlogRequested") is not True
                or probe_binding.get("pcapCaptureRequested")
                is not manifest.get("pcapCaptureRequested", False)):
            raise EvidenceVerificationError("probe source receipt differs from native capture options")
        probe_source_path = checked_file(probe_source_name, probe_source_sha)
        try:
            probe_source = loads_strict(read_bounded_regular_bytes(
                probe_source_path, MAX_PROBE_SOURCE_BYTES))
            validate_probe_source_binding(probe_source, document, inventory, probe_binding)
        except (ValueError, TypeError, KeyError) as error:
            raise EvidenceVerificationError(
                "probe source cannot reproduce the engine candidate: " + str(error)
            ) from error
    scenario_binding = bind_scenario_sources(
        document.get("id"),
        manifest.get("sourceDocumentSha256"),
        manifest.get("sourceExpectationsSha256"),
        root=ROOT,
    )
    if not same_json_value(manifest.get("scenarioBinding"), scenario_binding):
        raise EvidenceVerificationError("scenario provenance does not match the trusted catalogue binding")
    repair_constraints = None
    if scenario_binding is not None and scenario_binding.get("mode") == "REPAIR":
        catalogue = json.loads((ROOT / "capabilities/scenarios.json").read_text(encoding="utf-8"))
        definition = next(s for s in catalogue["scenarios"] if s["id"] == scenario_binding["catalogId"])
        try:
            repair_constraints = validate_repair_candidate(
                definition, document, root=ROOT, inventory=inventory,
            )
        except (ValueError, KeyError, TypeError) as error:
            raise EvidenceVerificationError("repair constraints did not replay: " + str(error)) from error
    if not same_json_value(manifest.get("repairConstraints"), repair_constraints):
        raise EvidenceVerificationError("repair constraint report does not match independent v3 replay")
    if (not same_json_value(document_seed(document), manifest.get("seed"))
            or not same_json_value(document.get("revision"), manifest.get("documentRevision"))):
        raise EvidenceVerificationError("scenario seed does not match the archived document")
    if document.get("id") != manifest.get("scenarioId") or manifest.get("runStatus") != manifest.get("status") or manifest.get("simCommit") != manifest.get("commitSha"):
        raise EvidenceVerificationError("scenario or source revision aliases disagree")
    expected_definition = hashlib.sha256(f"{manifest.get('documentSha256')}:{manifest.get('expectationsSha256')}".encode("ascii")).hexdigest()
    if manifest.get("scenarioDefinitionSha256") != expected_definition or manifest.get("expectedSha256") != manifest.get("expectationsSha256"):
        raise EvidenceVerificationError("scenario definition or expected-output hash is inconsistent")
    if manifest.get("inetSourceCommit") != inventory.get("inet", {}).get("sourceCommit"):
        raise EvidenceVerificationError("INET source revision does not match the inventory")
    validate_expectations(expectations)
    if manifest["status"] == "SCENARIO_VERIFIED" and (scenario_binding is None or scenario_binding.get("mode") != "REFERENCE" or not expectations["assertions"]):
        raise EvidenceVerificationError("scenario verification requires a catalogue binding and scalar assertions")
    if manifest["status"] == "CUSTOM_ASSERTIONS_PASSED" and (scenario_binding is not None or not expectations["assertions"]):
        raise EvidenceVerificationError("custom assertion success requires unbound inputs and explicit assertions")
    if manifest["status"] == "CUSTOM_ASSERTIONS_FAILED" and (scenario_binding is not None or not expectations["assertions"]):
        raise EvidenceVerificationError("custom assertion failure requires unbound inputs and explicit assertions")
    if manifest["status"] == "SCENARIO_REJECTED" and (scenario_binding is None or scenario_binding.get("mode") != "REFERENCE" or not expectations["assertions"]):
        raise EvidenceVerificationError("scenario rejection requires a reference catalogue binding and scalar assertions")
    if manifest["status"] in {"REPAIR_OUTCOME_PASSED", "REPAIR_OUTCOME_FAILED"} and (
        scenario_binding is None or scenario_binding.get("mode") != "REPAIR" or not expectations["assertions"]
    ):
        raise EvidenceVerificationError("repair outcome requires a catalogue-bound repair rubric and scalar assertions")
    if manifest["status"] == "ENGINE_TESTED" and expectations["assertions"]:
        raise EvidenceVerificationError("ENGINE_TESTED cannot bypass supplied scalar assertions")
    results_dir = run_root / "results"
    result_paths = {
        suffix: sorted(run_root.rglob(f"*{suffix}"))
        for suffix in (".sca", ".vec", ".vci")
    }
    if any(len(paths) != 1 or paths[0].parent != results_dir for paths in result_paths.values()):
        raise EvidenceVerificationError("evidence must contain exactly one .sca, .vec, and .vci under results/")
    if manifest.get("resultSetError") is not None:
        raise EvidenceVerificationError("runner reported incomplete or invalid engine result files")
    try:
        scalar_path, _vector_path, _index_path, vector_observation = inspect_result_set(results_dir)
    except (OSError, ValueError, UnicodeError) as error:
        raise EvidenceVerificationError(f"engine result set is invalid: {error}") from error
    if (scalar_path != result_paths[".sca"][0]
            or not same_json_value(vector_observation, manifest.get("vectorObservation"))):
        raise EvidenceVerificationError("vector activity replay differs from the evidence manifest")
    if expectations_require_packet_activity(expectations) and vector_observation["positivePacketSamples"] == 0:
        raise EvidenceVerificationError("scenario rubric requires traffic but vector output has no packet activity")
    sca_paths = result_paths[".sca"]
    scalars = parse_scalars(sca_paths[0])
    verify_scalar_manifest(scalars, manifest)
    if manifest.get("networkNedSha256") != manifest.get("nedSha256") or manifest.get("configIniSha256") != manifest.get("iniSha256"):
        raise EvidenceVerificationError("generated configuration hashes disagree")
    eventlog_flag = manifest.get("kernelEventlogRequested", False)
    if type(eventlog_flag) is not bool:
        raise EvidenceVerificationError("kernel eventlog request flag has invalid type")
    eventlog_files = sorted(results_dir.glob("*.elog"))
    if eventlog_flag:
        if (len(eventlog_files) != 1
                or eventlog_files[0].name != "sim-kernel.elog"
                or eventlog_files[0].stat().st_size > 16 * 1024 * 1024
                or "results/sim-kernel.elog" not in manifest["rawFilesSha256"]):
            raise EvidenceVerificationError("requested kernel eventlog absent or not bounded")
        checked_file("results/sim-kernel.elog",
                     manifest["rawFilesSha256"]["results/sim-kernel.elog"])
    elif eventlog_files:
        raise EvidenceVerificationError("unrequested kernel eventlog is not source-bound")
    pcap_requested = manifest.get("pcapCaptureRequested", False)
    if type(pcap_requested) is not bool:
        raise EvidenceVerificationError("PCAP capture request must be a boolean")
    if pcap_requested and not eventlog_flag:
        raise EvidenceVerificationError("PCAP capture needs explicit kernel eventlog")
    if manifest.get("permitEmptyEthernetRecorderOutput", False) is not False:
        raise EvidenceVerificationError("zero-byte recorder output can never be accepted as packet evidence")
    wifi_requested = manifest.get("wifiPcapCaptureRequested", False)
    if type(wifi_requested) is not bool:
        raise EvidenceVerificationError("Wi-Fi PCAP request must be a boolean")
    generated = compile_document(
        document, inventory, record_eventlog=eventlog_flag,
        record_pcap=pcap_requested, record_wifi_pcap=wifi_requested)
    archived_compile_manifest = verify_compile_manifest(
        compile_manifest_path, compile_manifest_sha,
        manifest["rawFilesSha256"], generated.compile_manifest_bytes,
    )
    if not same_json_value(generated.compile_manifest, archived_compile_manifest):
        raise EvidenceVerificationError("compile manifest parsed object differs from independent replay")
    if not same_json_value(manifest.get("wifiPcapCaptures", []),
                           list(generated.wifi_pcap_captures)):
        raise EvidenceVerificationError("Wi-Fi PCAP capture sources differ from the compiled network")
    if manifest.get("wifiPcapError") is not None:
        raise EvidenceVerificationError("runner reported invalid native Wi-Fi capture")
    try:
        wifi_replayed = verify_native_wifi_captures(
            run_root, generated.wifi_pcap_captures, manifest["rawFilesSha256"])
    except (ValueError, OSError, UnicodeError) as error:
        raise EvidenceVerificationError("native Wi-Fi PCAP raw replay failed: " + str(error)) from error
    if not same_json_value(wifi_replayed, manifest.get("wifiPcapObservations", [])):
        raise EvidenceVerificationError("native Wi-Fi PCAP observations differ from independent replay")
    if not same_json_value(manifest.get("pcapCaptures", []),
                           list(generated.pcap_captures)):
        raise EvidenceVerificationError("PCAP capture sources differ from the compiled network")
    if manifest.get("pcapError") is not None:
        raise EvidenceVerificationError("runner reported invalid native PCAP evidence")
    try:
        pcap_replayed = verify_pcap_capture_set(
            run_root, generated.pcap_captures, manifest["rawFilesSha256"],
            allowed_wifi_paths=tuple(
                item["relativePath"] for item in generated.wifi_pcap_captures))
    except (ValueError, OSError, UnicodeError) as error:
        raise EvidenceVerificationError("native Ethernet PCAP replay failed: " + str(error)) from error
    if not same_json_value(pcap_replayed, manifest.get("pcapObservations", [])):
        raise EvidenceVerificationError("native PCAP observations differ from independent replay")
    if ned_paths[0].relative_to(run_root).as_posix() != generated.ned_path or ned_paths[0].read_text(encoding="utf-8") != generated.ned_source or ini_path.read_text(encoding="utf-8") != generated.ini_source:
        raise EvidenceVerificationError("generated model is not reproducible from archived document")
    recomputed = evaluate_assertions(expectations, generated.module_names, scalars)
    if (not same_json_value(recomputed, manifest.get("assertions"))
            or not same_json_value(recomputed, manifest.get("assertionResults"))):
        raise EvidenceVerificationError("scalar assertions differ from independent replay")
    log_path = checked_file("run.log", manifest.get("rawFilesSha256", {}).get("run.log"))
    log = log_path.read_text(encoding="utf-8", errors="replace")
    live = manifest.get("liveControl")
    if {"native-control.tsv", "libSimLiveScheduler.so"} & raw_names or live is not None:
        if not isinstance(live, dict) or manifest.get("liveControlError") is not None:
            raise EvidenceVerificationError("incomplete native live control evidence")
        journal = checked_file("native-control.tsv", manifest["rawFilesSha256"].get("native-control.tsv"))
        library = checked_file("libSimLiveScheduler.so", live.get("librarySha256"))
        network = profile(document, generated, live.get("runId"))
        if "SIM_LIVE_BINDING=" + network["binding"] + " " not in manifest["command"]:
            raise EvidenceVerificationError("live run identity differs from launch")
        expected = {"scheduler": SCHEDULER, "runId": live.get("runId"),
                    "librarySha256": sha256(library),
                    **verify_completed_journal(read_bounded_regular_bytes(journal, MAX_JOURNAL), network)}
        if (not same_json_value(live, expected) or not isinstance(live.get("runId"), str)
                or not re.fullmatch(r"[a-f0-9]{32}", live["runId"])
                or "--scheduler-class=" + SCHEDULER not in manifest["command"]
                or not re.search(r"calling init: [^\n]+/libSimLiveScheduler\.so\s*$",
                                 log, re.MULTILINE)):
            raise EvidenceVerificationError("native live control observations differ from the journal")

    recomputed_log = evaluate_log_assertions(expectations, log)
    expected_status = bind_verified_status(classify_assertion_result(expectations, recomputed, recomputed_log), scenario_binding)
    if (not same_json_value(recomputed_log, manifest.get("logAssertions"))
            or expected_status != manifest["status"]):
        raise EvidenceVerificationError("engine assertions or observed status do not match independent replay")
    if manifest.get("omnetppVersion") not in log or manifest.get("loadedInetLibrary") not in log:
        raise EvidenceVerificationError("engine log does not identify the pinned runtime and loaded INET library")
    if manifest.get("extensionManifestSha256") is not None:
        checked_file("extension-manifest.json", manifest["extensionManifestSha256"])
    products = {item["type"]: item for item in inventory.get("productModules", [])}
    for extension in manifest.get("productExtensions", []):
        if extension.get("loaded") is not True:
            raise EvidenceVerificationError(f"product extension was not observed as loaded: {extension.get('name')}")
        library_value = extension.get("library")
        ned_root_value = extension.get("nedRoot")
        if not isinstance(library_value, str) or not library_value or not isinstance(ned_root_value, str) or not ned_root_value:
            raise EvidenceVerificationError("product extension paths are missing")
        library_relative = Path(library_value)
        ned_root_relative = Path(ned_root_value)
        if (
            library_relative.is_absolute()
            or not library_relative.parts
            or ".." in library_relative.parts
            or ned_root_relative.is_absolute()
            or (not ned_root_relative.parts and ned_root_value != ".")
            or ".." in ned_root_relative.parts
        ):
            raise EvidenceVerificationError("product extension paths must be safe paths inside the evidence directory")
        library = run_root / library_relative
        ned_root = run_root / ned_root_relative
        try:
            library.resolve(strict=True).relative_to(run_root.resolve())
            ned_root.resolve(strict=True).relative_to(run_root.resolve())
        except (OSError, ValueError) as error:
            raise EvidenceVerificationError("product extension artifacts are outside the evidence directory") from error
        if library.is_symlink() or not library.is_file() or sha256(library) != extension.get("librarySha256"):
            raise EvidenceVerificationError("product extension library hash does not match the evidence manifest")
        for ned_type in manifest.get("productModules", []):
            product = products.get(ned_type)
            if product is None or product.get("extension") != extension.get("name"):
                continue
            source_hashes = extension.get("sourceSha256", {})
            graph_header = ROOT / "sim/observers/cpp/ForwardingGraph.h"
            if (not graph_header.is_file() or
                source_hashes.get(graph_header.name) != sha256(graph_header)):
                raise EvidenceVerificationError("product observer graph dependency hash mismatch")
            cpp_source = ROOT / product["cppSource"]
            if not cpp_source.is_file() or sha256(cpp_source) != product.get("cppSourceSha256") or source_hashes.get(cpp_source.name) != product.get("cppSourceSha256"):
                raise EvidenceVerificationError(f"product extension source hash mismatch: {cpp_source.name}")
            ned_file = ned_root / (ned_type.replace(".", "/") + ".ned")
            try:
                ned_file.resolve(strict=True).relative_to(run_root.resolve())
            except (OSError, ValueError) as error:
                raise EvidenceVerificationError("product extension NED source is outside the evidence directory") from error
            if sha256(ned_file) != product.get("nedSourceSha256") or source_hashes.get(Path(product["nedSource"]).name) != product.get("nedSourceSha256"):
                raise EvidenceVerificationError(f"product extension NED source hash mismatch: {ned_type}")
    return {
        "manifestSha256": manifest_sha256,
        "sourceDocumentContentSha256": canonical_json_sha256(source_document),
        "assertionResultsSha256": canonical_json_sha256(recomputed),
        "verified": True,
        "status": manifest["status"],
        "runId": manifest.get("runId"),
        "commitSha": manifest["commitSha"],
        "seed": manifest["seed"],
        "inetLibrarySha256": manifest["inetLibrarySha256"],
        "oppRunSha256": manifest["oppRunSha256"],
        "rawFiles": len(manifest["rawFilesSha256"]),
        "assertions": len(manifest["assertions"]),
        "generatedIni": str(ini_path.name),
        "scenario": document.get("id"),
        "expectationCount": len(expectations.get("assertions", [])),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="scenario run manifest.json")
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities" / "inet-4.7.0.json")
    parser.add_argument("--engine-root", type=Path, default=Path(os.environ["SIM_ENGINE_ROOT"]) if os.environ.get("SIM_ENGINE_ROOT") else Path("/workspace/Sim-engine"))
    parser.add_argument("--run-id", help="Expected owning product run ID for run-bound replay.")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(verify_evidence(
            args.manifest, args.inventory, args.engine_root,
            expected_run_id=args.run_id), indent=2, ensure_ascii=False))
    except (EvidenceVerificationError, OSError, KeyError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as error:
        print(f"Evidence rejected: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
