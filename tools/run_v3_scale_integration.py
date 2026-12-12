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
from tools.run_engine_scale_matrix import build_topology, scale_host_address  # noqa: E402


def build_typed_scale_document(
    host_count: int, *, topology: str, traffic: bool, inventory: dict[str, Any],
    traffic_sources: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Use only the historical physical fixture, never its raw network config."""
    source_count = (1 if traffic else 0) if traffic_sources is None else traffic_sources
    if (type(source_count) is not int or
            (traffic and not 1 <= source_count <= min(host_count - 1, 16)) or
            (not traffic and source_count != 0)):
        raise ValueError("traffic source count must be explicit, bounded and consistent with case mode")
    old, expectations = build_topology(
        host_count, topology=topology, traffic=traffic, label="typed-v3"
    )
    doc = migrate_v1_to_v3(old, inventory)
    # This is now a fully typed, natively authored v3 simulation. Preserve
    # only physical fixture geometry, not the legacy ordered NED naming policy.
    doc.pop("migrationMetadata", None)
    doc["id"] = f"typed-v3-scale-{topology}-{host_count}-{'ping'+str(source_count) if traffic else 'idle'}"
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
            "data": {"address": scale_host_address(number),
                     "prefixLength": 24 if host_count <= 200 else 16},
            "references": [],
        })
    if traffic:
        for index in range(source_count):
            host = f"host-{index:03d}"
            doc["facts"].append({
                "id": f"scale-icmp-probe-{index:03d}",
                "kind": "network.traffic.icmp", "kindVersion": 2,
                "ownerId": host,
                "data": {"destinationAddress": scale_host_address(host_count - 1),
                         "startTime": "0.2s", "stopTime": "1.5s"},
                "references": [{"role": "destination", "targetId": f"host-{host_count-1:03d}"}],
            })
            if index:
                expectations["assertions"].extend([
                    {"moduleId": host, "moduleSuffix": "app[0]",
                     "scalar": "Pings sent", "operator": ">=", "value": 1},
                    {"moduleId": host, "moduleSuffix": "app[0]",
                     "scalar": "pingRxSeq:count", "operator": ">", "value": 0},
                    {"moduleId": host, "moduleSuffix": "app[0]",
                     "scalar": "ping loss rate (%)", "operator": "=", "value": 0},
                ])
    return validate_document(doc, inventory), expectations


def build_multi_protocol_scale_document(inventory: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """One explicit 50-host, two-switch load with concurrent ICMP, UDP and TCP.

    Ten independent authored PingApp sources share the same real INET
    event timeline as one UDP echo client and one TCP echo transfer.
    No packet bytes, routes or missing addresses are synthesized.
    """
    document, expected = build_typed_scale_document(
        50, topology="two-switch", traffic=True, inventory=inventory,
        traffic_sources=10,
    )
    document["id"] = "typed-v3-scale-two-switch-50-mixed-icmp-udp-tcp"
    document["simulation"]["simTimeLimit"] = "6s"
    document["facts"].extend([
        {
            "id": "scale-udp-echo-target", "kind": "network.service.udp-echo",
            "kindVersion": 1, "ownerId": "host-049",
            "data": {"listenPort": 1234}, "references": [],
        },
        {
            "id": "scale-tcp-echo-target", "kind": "network.service.tcp-echo",
            "kindVersion": 1, "ownerId": "host-049",
            "data": {"listenPort": 1000}, "references": [],
        },
        {
            "id": "scale-udp-source", "kind": "network.traffic.udp-echo",
            "kindVersion": 1, "ownerId": "host-000",
            "data": {
                "destinationAddress": "10.77.0.50", "destinationPort": 1234,
                "messageBytes": 32, "sendInterval": "0.5s",
                "startTime": "0.5s", "stopTime": "3s",
            },
            "references": [{"role": "destination", "targetId": "host-049"}],
        },
        {
            "id": "scale-tcp-source", "kind": "network.traffic.tcp-session",
            "kindVersion": 1, "ownerId": "host-000",
            "data": {
                "destinationAddress": "10.77.0.50", "destinationPort": 1000,
                "sendBytes": 2048, "tOpen": "0.5s", "tSend": "1.2s",
            },
            "references": [{"role": "destination", "targetId": "host-049"}],
        },
    ])
    expected["assertions"].extend([
        {"moduleId": "host-000", "moduleSuffix": "app[1]",
         "scalar": "bytesSent", "operator": ">=", "value": 2048},
        {"moduleId": "host-049", "moduleSuffix": "app[0]",
         "scalar": "bytesRcvd", "operator": ">=", "value": 2048},
        {"moduleId": "host-000", "moduleSuffix": "app[2]",
         "scalar": "packetSent:count", "operator": ">=", "value": 2},
        {"moduleId": "host-000", "moduleSuffix": "app[2]",
         "scalar": "packetReceived:count", "operator": ">=", "value": 2},
        {"moduleId": "host-049", "moduleSuffix": "app[1]",
         "scalar": "echoedPk:count", "operator": ">=", "value": 2},
    ])
    return validate_document(document, inventory), expected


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
    if label.endswith("-mixed-icmp-udp-tcp"):
        source = generated.ini_source
        required = (
            'host000.numApps = 3',
            'app[0].typename = "PingApp"',
            'app[1].typename = "TcpSessionApp"',
            'app[2].typename = "UdpBasicApp"',
            'app[0].typename = "TcpEchoApp"',
            'app[1].typename = "UdpEchoApp"',
        )
        if any(marker not in source for marker in required):
            raise RuntimeError(label + ": exact concurrent app composition is incomplete")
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
        "trafficSources": len([f for f in document["facts"]
                               if f["kind"] == "network.traffic.icmp" and f["kindVersion"] == 2]),
        "trafficFamilies": sorted({fact["kind"] for fact in document["facts"]
                                   if fact["kind"].startswith("network.traffic.")}),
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
    parser.add_argument("--extended", action="store_true",
                        help="also run 500- and 1000-host real-engine cases; not in mandatory CI")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path = args.inventory.resolve()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    # Bounded by design. These runs test v3 execution and resource behavior,
    # not a promise of arbitrary topologies or thousands of simultaneous flows.
    matrix = [
        (10, "one-switch", True, 1),
        (25, "one-switch", True, 1),
        (50, "two-switch", True, 1),
        (25, "one-switch", False, 0),
        (100, "two-switch", True, 1),
        (50, "two-switch", True, 10),
        (100, "two-switch", True, 10),
        (250, "two-switch", True, 1),
    ]
    if args.extended:
        matrix.extend([
            (500, "two-switch", True, 1),
            (1000, "two-switch", True, 1),
        ])
    rows = []
    for count, topology, traffic, sources in matrix:
        suffix = ("ping" + (str(sources) if sources > 1 else "")) if traffic else "idle"
        label = f"{topology}-{count}-{suffix}"
        document, expectations = build_typed_scale_document(
            count, topology=topology, traffic=traffic, inventory=inventory,
            traffic_sources=sources,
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
    # This additional real-engine run requires all three traffic families
    # to produce independently asserted raw INET observations on the same
    # two-switch topology, rather than three separate successful suites.
    label = "two-switch-50-mixed-icmp-udp-tcp"
    mixed_document, mixed_expectations = build_multi_protocol_scale_document(inventory)
    mixed = run_scale_case(
        label, mixed_document, mixed_expectations,
        engine_root=args.engine_root.resolve(), inventory=inventory_path,
        output=output, timeout=args.timeout,
    )
    rows.append(mixed)
    print(json.dumps({
        "case": label, "status": mixed["status"],
        "trafficFamilies": mixed["trafficFamilies"],
        "maximumObserved": mixed["memoryDiagnostics"].get("maximumObserved"),
    }, sort_keys=True), flush=True)
    commit_ids = {row["commitSha"] for row in rows}
    if len(commit_ids) != 1 or any(not row["workingTreeClean"] for row in rows):
        raise RuntimeError("v3 scale suite was not produced by one clean source commit")
    report = {
        "schemaVersion": 1, "suite": "v3-typed-real-inet-scale",
        "status": "PASS", "cases": len(rows), "commitSha": rows[0]["commitSha"],
        "memoryIsSampledNotAnExactPeak": True,
        "scope": "10/25/50/100/250-host star/two-switch; 1 or 10 ICMP sources; idle control; additional 50-host two-switch simultaneous 10 ICMP+1 TCP+1 UDP; --extended additionally runs 500/1000; bounded native proof only",
        "results": rows,
    }
    _write(output / "scale-report.json", report)
    print(json.dumps({"status": "PASS", "cases": len(rows),
                      "commitSha": rows[0]["commitSha"],
                      "report": str(output / "scale-report.json")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
