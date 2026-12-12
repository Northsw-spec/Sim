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


def scale_host_address(index: int) -> str:
    """Unique usable hosts across /24-size boundaries without .0/.255."""
    if type(index) is not int or index < 0 or index >= 1000:
        raise ValueError("scale host index is outside the bounded address pool")
    return f"10.77.{index // 254}.{index % 254 + 1}"


def build_topology(host_count: int, *, topology: str, traffic: bool, label: str) -> tuple[dict[str, Any], dict[str, Any]]:
    if type(host_count) is not int or host_count < 2 or host_count > 1000:
        raise ValueError("scale probes support 2..1000 hosts")
    if topology not in {"one-switch", "two-switch"}:
        raise ValueError("topology must be one-switch or two-switch")
    doc_id = f"scale-{label}-{topology}-{host_count}"
    host_ids = [f"host-{index:03d}" for index in range(host_count)]
    modules: list[dict[str, Any]] = []
    links: list[dict[str, Any]] = []
    config_id = "ip-config"
    if topology == "one-switch":
        switch_defs = [("switch-a", host_count)]
        assignments = [(index, "switch-a", index) for index in range(host_count)]
    else:
        left_count = host_count // 2
        right_count = host_count - left_count
        switch_defs = [("switch-a", left_count + 1), ("switch-b", right_count + 1)]
        assignments = []
        for index in range(host_count):
            if index < left_count:
                assignments.append((index, "switch-a", index))
            else:
                assignments.append((index, "switch-b", index - left_count))
        links.append({
            "id": "switch-core", "source": {"moduleId": "switch-a", "gate": "ethg", "index": left_count},
            "destination": {"moduleId": "switch-b", "gate": "ethg", "index": right_count},
            "channelType": "inet.node.ethernet.Eth100M", "channelParameters": {},
        })
    for switch_id, gate_count in switch_defs:
        modules.append({
            "id": switch_id, "nedType": "inet.node.ethernet.EthernetSwitch",
            "nedName": switch_id.replace("-", ""),
            "gateSizes": {"ethg": gate_count}, "parameters": {"numEthInterfaces": gate_count},
        })
    modules.append({
        "id": config_id, "nedType": "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator",
        "nedName": "configurator", "gateSizes": {}, "parameters": {},
    })
    for host_id in host_ids:
        modules.append({
            "id": host_id, "nedType": "inet.node.inet.StandardHost", "nedName": host_id.replace("-", ""),
            "gateSizes": {"ethg": 1}, "parameters": {},
        })
    xml_rows = []
    # The earlier /24 fixtures and all their hashes remain unchanged up to
    # 200 hosts; larger bounded cases use one explicit /16 and valid addresses.
    subnet_mask = "255.255.255.0" if host_count <= 200 else "255.255.0.0"
    for index, (host_id, switch_id, switch_port) in enumerate(
        ( (host_ids[row[0]], row[1], row[2]) for row in assignments )
    ):
        links.append({
            "id": f"access-{index:03d}",
            "source": {"moduleId": host_id, "gate": "ethg", "index": 0},
            "destination": {"moduleId": switch_id, "gate": "ethg", "index": switch_port},
            "channelType": "inet.node.ethernet.Eth100M", "channelParameters": {},
        })
        xml_rows.append(
            f'<interface hosts="{{{{module:{host_id}}}}}" address="{scale_host_address(index)}" netmask="{subnet_mask}" />'
        )
    settings: list[dict[str, Any]] = [
        {"scope": "module", "moduleId": config_id, "path": "config",
         "value": {"type": "xml", "value": "<config>" + "".join(xml_rows) + "</config>"}},
        {"scope": "pattern", "pattern": "**", "path": "fcsMode", "value": "computed"},
        {"scope": "pattern", "pattern": "**", "path": "checksumMode", "value": "computed"},
    ]
    if traffic:
        settings.extend([
            {"scope": "module", "moduleId": host_ids[0], "path": "numApps", "value": 1},
            {"scope": "module", "moduleId": host_ids[0], "path": "app[0].typename", "value": "PingApp"},
            {"scope": "module", "moduleId": host_ids[0], "path": "app[0].destAddr",
             "value": scale_host_address(host_count - 1)},
            {"scope": "module", "moduleId": host_ids[0], "path": "app[0].startTime", "value": {"type": "duration", "value": "0.2s"}},
            {"scope": "module", "moduleId": host_ids[0], "path": "app[0].stopTime", "value": {"type": "duration", "value": "1.5s"}},
        ])
    document = {
        "schemaVersion": 1, "id": doc_id, "revision": 1, "simTimeLimit": "2s", "seed": 13,
        "modules": modules, "links": links, "settings": settings,
    }
    assertions = []
    if traffic:
        assertions = [
            {"moduleId": host_ids[0], "moduleSuffix": "app[0]", "scalar": "Pings sent", "operator": ">=", "value": 1},
            {"moduleId": host_ids[0], "moduleSuffix": "app[0]", "scalar": "pingRxSeq:count", "operator": ">", "value": 0},
            {"moduleId": host_ids[0], "moduleSuffix": "app[0]", "scalar": "ping loss rate (%)", "operator": "=", "value": 0},
        ]
    return document, {"schemaVersion": 1, "assertions": assertions}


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
        "id": name, "hostCount": len([item for item in document["modules"] if item["nedType"] == "inet.node.inet.StandardHost"]),
        "topology": "two-switch" if sum(item["nedType"] == "inet.node.ethernet.EthernetSwitch" for item in document["modules"]) == 2 else "one-switch",
        "traffic": bool(expectations["assertions"]),
        "activePingAppSources": [
            item["moduleId"] for item in document["settings"]
            if item["scope"] == "module" and item["path"] == "app[0].typename" and item["value"] == "PingApp"
        ],
        "simTimeLimit": document["simTimeLimit"],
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
    cases = [(count, "one-switch", True, f"one-switch-{count}") for count in (10, 25, 50, 75, 100, 150, 200)]
    cases.extend([
        (100, "one-switch", True, "one-switch-100-repeat"),
        (100, "one-switch", False, "one-switch-100-no-traffic"),
        (100, "two-switch", True, "two-switch-100"),
        (200, "two-switch", True, "two-switch-200"),
    ])
    results = []
    for count, topology, traffic, name in cases:
        document, expectations = build_topology(count, topology=topology, traffic=traffic, label=name)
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
