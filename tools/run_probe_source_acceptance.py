#!/usr/bin/env python3
"""Exercise source-bound probes with pinned native INET and independent replay.

This acceptance test proves that probe candidates and their archived source
receipts survive the real runner and verifier. It does not assert packet
delivery, route state, or protocol success.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.domain import validate_document  # noqa: E402
from sim.icmp_probes import prepare_icmp_probe  # noqa: E402
from sim.link_fault_probes import prepare_link_fault_probe  # noqa: E402
from sim.verified_isolated_probe import validate_probe_source_binding  # noqa: E402
from tools.typed_v3_fault_fixture import direct_link_document  # noqa: E402
from tools.verify_evidence import EvidenceVerificationError, verify_evidence  # noqa: E402

INVENTORY_PATH = ROOT / "capabilities" / "inet-4.7.0.json"


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(value, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    path.write_bytes(data)


def _binding(kind: str, receipt: dict[str, Any]) -> dict[str, Any]:
    common = ("sourceDocumentId", "sourceRevision", "sourceDocumentSha256", "claim")
    fields = {
        "ICMP": common + (
            "probeSourceId", "probeSourceInterfaceId", "probeSourceIPv4",
            "probeDestinationIPv4", "excludedExistingTrafficFacts", "ttlApplied",
            "packetPathObservable",
        ),
        "LINK_FAULT": common + (
            "linkId", "sourcePortId", "targetPortId", "downAt", "restoreAt",
            "temporaryScenarioManagerAdded", "originalNetworkModified",
            "physicalTransitionObserved", "packetLossObserved", "recoveryVerified",
        ),
    }[kind]
    return {
        "kind": kind, **{key: receipt[key] for key in fields},
        "kernelEventlogRequested": True, "pcapCaptureRequested": False,
    }


def _assert_manifest_receipt_mutation_rejected(
        manifest_path: Path, field: str, inventory_path: Path,
        engine_root: Path) -> None:
    original_bytes = manifest_path.read_bytes()
    manifest = json.loads(original_bytes)
    binding = manifest.get("probeSourceBinding")
    if not isinstance(binding, dict) or type(binding.get(field)) is not bool:
        raise RuntimeError(f"probe manifest lacks boolean receipt field {field}")
    mutated = dict(manifest)
    mutated_binding = dict(binding)
    mutated_binding[field] = not mutated_binding[field]
    mutated["probeSourceBinding"] = mutated_binding
    if mutated.get("rawFilesSha256") != manifest.get("rawFilesSha256"):
        raise RuntimeError("manifest receipt mutation unexpectedly changed raw-file hashes")
    _write_json(manifest_path, mutated)
    try:
        try:
            verify_evidence(manifest_path, inventory_path, engine_root)
        except EvidenceVerificationError as error:
            if "probe source cannot reproduce the engine candidate" not in str(error):
                raise RuntimeError(
                    f"receipt tampering was rejected for an unexpected reason: {error}") from error
        else:
            raise RuntimeError(f"offline replay accepted mutated probe receipt field {field}")
    finally:
        manifest_path.write_bytes(original_bytes)


def _run_case(kind: str, source: dict[str, Any], candidate: dict[str, Any],
              binding: dict[str, Any], engine_root: Path, output_root: Path) -> dict[str, Any]:
    case_root = output_root / kind.lower()
    inputs = case_root / "inputs"
    source_path = inputs / "probe-source-document.json"
    binding_path = inputs / "probe-source-binding.json"
    candidate_path = inputs / "document.json"
    expectations_path = inputs / "expectations.json"
    _write_json(source_path, validate_document(source, json.loads(
        INVENTORY_PATH.read_text(encoding="utf-8"))))
    _write_json(binding_path, binding)
    _write_json(candidate_path, candidate)
    _write_json(expectations_path, {"schemaVersion": 1, "assertions": []})
    validate_probe_source_binding(source, candidate,
                                  json.loads(INVENTORY_PATH.read_text(encoding="utf-8")),
                                  binding)
    engine_output = case_root / "engine-evidence"
    command = [
        sys.executable, str(ROOT / "tools" / "run_scenario.py"),
        str(candidate_path), str(expectations_path),
        "--engine-root", str(engine_root),
        "--inventory", str(INVENTORY_PATH),
        "--output", str(engine_output),
        "--timeout", "60",
        "--record-eventlog",
        "--probe-source-document", str(source_path),
        "--probe-source-binding", str(binding_path),
    ]
    completed = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, timeout=100,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"{kind} native runner failed ({completed.returncode}): "
            + (completed.stderr + completed.stdout)[-5000:])
    manifests = sorted(engine_output.glob("scenario-*/manifest.json"))
    if len(manifests) != 1:
        raise RuntimeError(f"{kind} produced {len(manifests)} engine manifests")
    manifest = json.loads(manifests[0].read_text(encoding="utf-8"))
    replay = verify_evidence(manifests[0], INVENTORY_PATH, engine_root)
    if replay.get("verified") is not True or replay.get("status") != "ENGINE_TESTED":
        raise RuntimeError(f"{kind} replay did not remain ENGINE_TESTED: {replay}")
    archived_source = manifests[0].parent / "probe-source-document.json"
    raw_hash = manifest.get("rawFilesSha256", {}).get("probe-source-document.json")
    archived_sha = hashlib.sha256(archived_source.read_bytes()).hexdigest()
    if (manifest.get("probeSourceBinding") != binding
            or manifest.get("probeSourceDocumentSha256") != archived_sha
            or raw_hash != archived_sha):
        raise RuntimeError(f"{kind} source receipt is not bound to raw engine evidence")
    mutation_field = "ttlApplied" if kind == "ICMP" else "recoveryVerified"
    _assert_manifest_receipt_mutation_rejected(
        manifests[0], mutation_field, INVENTORY_PATH, engine_root)
    return {
        "kind": kind, "status": replay["status"],
        "semanticReceiptTamperingRejected": mutation_field,
        "manifestSha256": replay["manifestSha256"],
        "sourceDocumentSha256": binding["sourceDocumentSha256"],
        "probeSourceArchiveSha256": archived_sha,
        "rawFileCount": len(manifest["rawFilesSha256"]),
        "engineManifest": str(manifests[0].relative_to(output_root)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    inventory = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
    source = direct_link_document(broken=False)
    source = validate_document(source, inventory)

    icmp_candidate, icmp_receipt = prepare_icmp_probe({
        "document": source,
        "sourceInterfaceId": "if-host-a-eth0",
        "sourceIPv4": "192.168.42.1",
        "destinationIPv4": "192.168.42.2",
        "requestTtl": 8, "replyTtl": 64,
        "acknowledgeUnboundTtl": True,
    }, inventory)
    icmp_binding = _binding("ICMP", icmp_receipt)

    link_candidate, link_receipt = prepare_link_fault_probe({
        "document": source, "linkId": "access-cable",
        "downAt": "39s", "restoreAt": "41s",
    }, inventory)
    link_binding = _binding("LINK_FAULT", link_receipt)

    results = [
        _run_case("ICMP", source, icmp_candidate, icmp_binding,
                  args.engine_root.resolve(), args.output.resolve()),
        _run_case("LINK_FAULT", source, link_candidate, link_binding,
                  args.engine_root.resolve(), args.output.resolve()),
    ]
    print(json.dumps({
        "nativeEngine": "OMNeT++ 6.4.0 / INET 4.7.0",
        "claim": "ENGINE_TESTED_SOURCE_BOUND_TRANSFORM_AND_INDEPENDENT_REPLAY",
        "packetDeliveryClaimed": False,
        "results": results,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
