#!/usr/bin/env python3
"""Real pinned INET scale probes through canonical NetworkDocument v3.

Topology size, memory samples, packet behavior and raw replay are independent
observations. This script never implements a network simulator or fakes results.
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

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from sim.semantic_v3 import migrate_v1_to_v3  # noqa: E402
from tools.run_engine_scale_matrix import build_topology  # noqa: E402


def build_typed_scale_document(
    host_count: int, *, topology: str, traffic: bool, inventory: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Use only the historical physical fixture, never its raw network config."""
    old, expectations = build_topology(
        host_count, topology=topology, traffic=traffic, label="typed-v3"
    )
    doc = migrate_v1_to_v3(old, inventory)
    doc["id"] = f"typed-v3-scale-{topology}-{host_count}-{'ping' if traffic else 'idle'}"
    doc["inetOverrides"]["settings"] = [
        setting for setting in doc["inetOverrides"]["settings"]
        if not (setting["path"] == "config" and setting["scope"] == "module"
                and setting.get("moduleId") == "ip-config")
        and not (setting["scope"] == "module"
                 and setting.get("moduleId") == "host-000"
                 and (setting["path"] == "numApps" or setting["path"].startswith("app[")))
    ]
    host_ports = {
        e["parentId"]: e["id"] for e in doc["elements"]
        if e["kind"] == "network.interface" and e["parentId"].startswith("host-")
    }
    if len(host_ports) != host_count:
        raise ValueError("the typed scale conversion lost a physical host interface")
    for number in range(host_count):
        host = f"host-{number:03d}"
        doc["facts"].append({
            "id": f"ip-{host}", "kind": "network.ipv4.address", "kindVersion": 1,
            "ownerId": host_ports[host],
            "data": {"address": f"10.77.0.{number + 1}", "prefixLength": 24},
            "references": [],
        })
    if traffic:
        doc["facts"].append({
            "id": "scale-icmp-probe", "kind": "network.traffic.icmp", "kindVersion": 2,
            "ownerId": "host-000",
            "data": {"destinationAddress": f"10.77.0.{host_count}",
                     "startTime": "0.2s", "stopTime": "1.5s"},
            "references": [{"role": "destination", "targetId": f"host-{host_count-1:03d}"}],
        })
    return validate_document(doc, inventory), expectations


def _write(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_scale_case(
    label: str, document: dict[str, Any], expectations: dict[str, Any],
    *, engine_root: Path, inventory: Path, output: Path, timeout: int,
) -> dict[str, Any]:
    # Compiles real IR and rejects any unbound v3 fact before launching INET.
    generated = compile_document(document, json.loads(inventory.read_text(encoding="utf-8")))
    if ("Ipv4NetworkConfigurator" not in generated.ned_source
            or ".config = xml(" not in generated.ini_source):
        raise RuntimeError(label + ": typed IPv4 source was not compiled")
    doc_path = output / "inputs" / (label + ".document.json")
    expected_path = output / "inputs" / (label + ".expectations.json")
    _write(doc_path, document)
    _write(expected_path, expectations)
    run_root = output / "runtime" / label
    run_root.mkdir(parents=True, exist_ok=False)
    runner = subprocess.run([
        sys.executable, str(ROOT / "tools/run_scenario.py"), str(doc_path), str(expected_path),
        "--engine-root", str(engine_root), "--inventory", str(inventory),
        "--output", str(run_root), "--timeout", str(timeout),
    ], cwd=ROOT, capture_output=True, text=True, timeout=timeout + 90)
    paths = sorted(run_root.glob("scenario-*/manifest.json"))
    if len(paths) != 1:
        raise RuntimeError(label + ": missing or ambiguous engine evidence manifest: "
                           + runner.stderr[-2000:])
    manifest_path = paths[0]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_status = "CUSTOM_ASSERTIONS_PASSED" if expectations["assertions"] else "ENGINE_TESTED"
    if runner.returncode != 0 or manifest.get("status") != expected_status:
        raise RuntimeError(
            label + ": observed engine status " + str(manifest.get("status"))
            + " is not " + expected_status + "\n" + runner.stderr[-2500:]
            + "\n" + runner.stdout[-2500:]
        )
    replay = subprocess.run([
        sys.executable, str(ROOT / "tools/verify_evidence.py"), str(manifest_path),
        "--inventory", str(inventory), "--engine-root", str(engine_root),
    ], cwd=ROOT, capture_output=True, text=True, timeout=timeout + 70)
    if replay.returncode:
        raise RuntimeError(label + ": raw evidence replay failed: " + replay.stderr[-2500:])
    proof = json.loads(replay.stdout)
    if (proof.get("verified") is not True
            or proof.get("commitSha") != manifest["commitSha"]
            or proof.get("status") != manifest["status"]):
        raise RuntimeError(label + ": replay and manifest provenance disagree")
    vci = sorted((manifest_path.parent / "results").glob("*.vci"))
    if len(vci) != 1:
        raise RuntimeError(label + ": expected one raw vector index")
    vector_count = sum(1 for line in vci[0].read_text(encoding="utf-8").splitlines()
                       if line.startswith("vector "))
    host_count = sum(1 for entity in document["elements"]
                     if entity["kind"] == "network.device"
                     and entity["properties"].get("binding", {}).get("nedType")
                     == "inet.node.inet.StandardHost")
    return {
        "id": label, "documentId": document["id"],
        "hostCount": host_count, "links": len(document["relations"]),
        "topology": "two-switch" if label.startswith("two-switch") else "one-switch",
        "traffic": bool(expectations["assertions"]),
        "status": manifest["status"], "commitSha": manifest["commitSha"],
        "seed": manifest["seed"], "workingTreeClean": manifest["workingTreeClean"],
        "outputVectorCount": vector_count,
        "resourceLimits": manifest["resourceLimits"],
        "memoryDiagnostics": manifest["memoryDiagnostics"],
        "assertions": manifest["assertions"],
        "manifestSha256": _sha(manifest_path),
        "rawFilesSha256": manifest["rawFilesSha256"],
        "independentReplay": proof,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path = args.inventory.resolve()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    # Bounded by design. These runs test v3 execution and resource behavior,
    # not a promise of arbitrary topologies or thousands of simultaneous flows.
    matrix = (
        (10, "one-switch", True),
        (25, "one-switch", True),
        (50, "two-switch", True),
        (25, "one-switch", False),
    )
    rows = []
    for count, topology, traffic in matrix:
        label = f"{topology}-{count}-{'ping' if traffic else 'idle'}"
        document, expectations = build_typed_scale_document(
            count, topology=topology, traffic=traffic, inventory=inventory,
        )
        row = run_scale_case(
            label, document, expectations, engine_root=args.engine_root.resolve(),
            inventory=inventory_path, output=output, timeout=args.timeout,
        )
        rows.append(row)
        print(json.dumps({
            "case": label, "status": row["status"],
            "outputVectorCount": row["outputVectorCount"],
            "maximumObserved": row["memoryDiagnostics"].get("maximumObserved"),
        }, sort_keys=True), flush=True)
    commit_ids = {row["commitSha"] for row in rows}
    if len(commit_ids) != 1 or any(not row["workingTreeClean"] for row in rows):
        raise RuntimeError("v3 scale suite was not produced by one clean source commit")
    report = {
        "schemaVersion": 1, "suite": "v3-typed-real-inet-scale",
        "status": "PASS", "cases": len(rows), "commitSha": rows[0]["commitSha"],
        "memoryIsSampledNotAnExactPeak": True,
        "scope": "10/25/50-host star and two-switch probes; max one ICMP source; idle control; no concurrency claim",
        "results": rows,
    }
    _write(output / "scale-report.json", report)
    print(json.dumps({"status": "PASS", "cases": len(rows),
                      "commitSha": rows[0]["commitSha"],
                      "report": str(output / "scale-report.json")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
