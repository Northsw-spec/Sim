#!/usr/bin/env python3
"""Measure bounded real-engine topology scaling with reproducible evidence.

Runs one-switch and two-switch Ethernet networks through the production runner,
then independently replays each result. The suite varies host count and traffic
and reports OMNeT++ vector registrations separately from process memory samples.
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

from sim.runner_protocol import evidence_directory_relative_to_output  # noqa: E402


# The canonical v3 builder is shared with the separately verified native
# scale suite. Historical probe sizes and evidence oracles stay unchanged.
from tools.run_v3_scale_integration import (  # noqa: E402
    build_typed_scale_document, scale_host_address,
)


def build_topology(
    host_count: int, *, topology: str, traffic: bool, label: str,
    inventory: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Construct the historical scale workload directly as NetworkDocument v3.

    No legacy NED/INI XML, v1/v2 projection, or synthetic packet output.
    This suite retains its distinct 11-case size/repetition matrix, raw engine
    assertions and independent replay.
    """
    if inventory is None:
        inventory = json.loads(
            (ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8")
        )
    document, expectations = build_typed_scale_document(
        host_count, topology=topology, traffic=traffic, inventory=inventory,
    )
    document["id"] = f"scale-{label}-{topology}-{host_count}"
    return document, expectations


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_case(name: str, document: dict[str, Any], expectations: dict[str, Any], *, engine_root: Path,
             inventory: Path, output: Path, timeout: int) -> dict[str, Any]:
    input_dir = output / "inputs"
    document_path, expected_path = input_dir / f"{name}.document.json", input_dir / f"{name}.expectations.json"
    _write(document_path, document)
    _write(expected_path, expectations)
    run_root = output / "runs" / name
    run_root.mkdir(parents=True, exist_ok=True)
    run = subprocess.run([
        sys.executable, str(ROOT / "tools/run_scenario.py"), str(document_path), str(expected_path),
        "--engine-root", str(engine_root), "--inventory", str(inventory), "--output", str(run_root),
        "--timeout", str(timeout),
    ], cwd=ROOT, text=True, capture_output=True, timeout=timeout + 90)
    manifests = sorted(run_root.glob("scenario-*/manifest.json"))
    if len(manifests) != 1:
        raise RuntimeError(f"{name}: expected exactly one run manifest, found {len(manifests)}: {run.stderr[-2000:]}")
    manifest_path = manifests[0]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_status = "CUSTOM_ASSERTIONS_PASSED" if expectations["assertions"] else "ENGINE_TESTED"
    if run.returncode != 0 or manifest.get("status") != expected_status:
        raise RuntimeError(
            f"{name}: expected {expected_status}, got {manifest.get('status')}: "
            f"{run.stderr[-2000:]}\n{run.stdout[-2000:]}"
        )
    replay = subprocess.run([
        sys.executable, str(ROOT / "tools/verify_evidence.py"), str(manifest_path),
        "--inventory", str(inventory), "--engine-root", str(engine_root),
    ], cwd=ROOT, text=True, capture_output=True, timeout=timeout + 30)
    if replay.returncode != 0:
        raise RuntimeError(f"{name}: independent evidence replay failed: {replay.stderr[-3000:]}")
    vec_index = next((path for path in (manifest_path.parent / "results").glob("*.vci")), None)
    if vec_index is None:
        raise RuntimeError(f"{name}: OMNeT++ produced no vector index")
    vector_count = sum(1 for line in vec_index.read_text(encoding="utf-8").splitlines() if line.startswith("vector "))
    return {
        "id": name,
        "hostCount": sum(
            element["properties"]["binding"]["nedType"] == "inet.node.inet.StandardHost"
            for element in document["elements"] if element["kind"] == "network.device"
        ),
        "topology": "two-switch" if sum(
            element["properties"]["binding"]["nedType"] == "inet.node.ethernet.EthernetSwitch"
            for element in document["elements"] if element["kind"] == "network.device"
        ) == 2 else "one-switch",
        "traffic": bool(expectations["assertions"]),
        "activePingAppSources": [
            fact["ownerId"] for fact in document["facts"]
            if fact["kind"] == "network.traffic.icmp" and fact["kindVersion"] == 2
        ],
        "simTimeLimit": document["simulation"]["simTimeLimit"],
        "status": manifest["status"], "commitSha": manifest["commitSha"], "seed": manifest["seed"],
        "workingTreeClean": manifest["workingTreeClean"],
        "addressSpaceLimitBytes": manifest["resourceLimits"]["addressSpaceBytes"],
        "outputVectorBufferBytes": manifest["resourceLimits"]["outputVectorBufferBytes"],
        "outputVectorsMemoryLimitBytes": manifest["resourceLimits"]["outputVectorsMemoryLimitBytes"],
        "outputVectorCount": vector_count, "memoryDiagnostics": manifest["memoryDiagnostics"],
        "evidenceDirectory": evidence_directory_relative_to_output(manifest_path, output),
        "manifestSha256": _sha(manifest_path), "rawFilesSha256": manifest["rawFilesSha256"],
        "independentReplay": json.loads(replay.stdout),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    engine_root, inventory = args.engine_root.resolve(), args.inventory.resolve()
    source_inventory = json.loads(inventory.read_text(encoding="utf-8"))
    cases = [(count, "one-switch", True, f"one-switch-{count}") for count in (10, 25, 50, 75, 100, 150, 200)]
    cases.extend([
        (100, "one-switch", True, "one-switch-100-repeat"),
        (100, "one-switch", False, "one-switch-100-no-traffic"),
        (100, "two-switch", True, "two-switch-100"),
        (200, "two-switch", True, "two-switch-200"),
    ])
    results = []
    for count, topology, traffic, name in cases:
        document, expectations = build_topology(
            count, topology=topology, traffic=traffic, label=name,
            inventory=source_inventory,
        )
        results.append(run_case(name, document, expectations, engine_root=engine_root,
                                inventory=inventory, output=output, timeout=args.timeout))
        print(json.dumps({"id": name, "status": results[-1]["status"], "outputVectorCount": results[-1]["outputVectorCount"],
                          "maxVmBytes": results[-1]["memoryDiagnostics"].get("maximumObserved", {}).get("largestProcessVirtualBytes")}, sort_keys=True), flush=True)
    report = {
        "schemaVersion": 1, "suite": "inet-real-engine-scale", "commitSha": results[0]["commitSha"],
        "workingTreeClean": all(item["workingTreeClean"] for item in results),
        "resultsAreSampledNotGuaranteedPeaks": True,
        "evidencePathBase": "output-root",
        "workloadScope": "At most one PingApp source per topology; this is a bounded topology/ICMP probe, not a simultaneous 200-client or mixed-protocol stress test.",
        "status": "PASS" if all(
            item["status"] == ("CUSTOM_ASSERTIONS_PASSED" if item["traffic"] else "ENGINE_TESTED")
            for item in results
        ) else "FAIL",
        "cases": results,
    }
    report_path = output / "scale-report.json"
    _write(report_path, report)
    print(json.dumps({"status": report["status"], "cases": len(results), "report": str(report_path)}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
