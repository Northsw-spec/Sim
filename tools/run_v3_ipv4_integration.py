#!/usr/bin/env python3
"""Run NetworkDocument v3 IPv4/static-route cases on pinned INET.

This suite delegates execution to tools/run_scenario.py and delegates evidence
replay to tools/verify_evidence.py. Its PingApp stimuli are explicit test-only
INI settings in inetOverrides; they do not bind network.traffic.icmp@2.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
import subprocess
import sys
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import DocumentError, validate_document  # noqa: E402
from sim.runner_protocol import evidence_directory_relative_to_output  # noqa: E402
from tools.typed_v3_ipv4_fixture import (  # noqa: E402
    two_router_document, three_router_document, traffic_document, port_id,
)


def _expectations(source: str, reachable: bool) -> dict[str, Any]:
    rows = [
        {"moduleId": source, "moduleSuffix": "app[0]", "scalar": "Pings sent", "operator": ">=", "value": 1},
        {"moduleId": source, "moduleSuffix": "app[0]", "scalar": "pingRxSeq:count", "operator": ">" if reachable else "=", "value": 0},
        {"moduleId": source, "moduleSuffix": "app[0]", "scalar": "ping loss rate (%)", "operator": "=" if reachable else ">=", "value": 0 if reachable else 100},
    ]
    return {"schemaVersion": 1, "assertions": rows}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _check_config_dump(run_root: Path, document: dict[str, Any]) -> dict[str, Any]:
    """Independently compare authored v3 address and route facts with INET XML."""
    config_path = run_root / "actual-config.xml"
    if not config_path.is_file():
        raise RuntimeError("actual-config.xml was not produced by INET")
    root = ET.parse(config_path).getroot()
    elements = {row["id"]: row for row in document["elements"]}
    devices = {
        row["id"]: row["properties"]["binding"]["nedName"]
        for row in document["elements"] if row["kind"] == "network.device"
    }
    addresses = [row for row in document["facts"] if row["kind"] == "network.ipv4.address"]
    expected_routes = [row for row in document["facts"] if row["kind"] == "network.ipv4.static-route"]
    observed_addresses = []
    for address in addresses:
        port = elements[address["ownerId"]]
        device = port["parentId"]
        expected = (devices[device],
                    f"eth{port['properties']['binding']['index']}",
                    address["data"]["address"])
        matches = [item for item in root.findall("interface")
                   if item.get("hosts", "").split(".")[-1] == expected[0]
                   and item.get("names") == expected[1]
                   and item.get("address") == expected[2]]
        if len(matches) != 1:
            raise RuntimeError(f"authored v3 IPv4 address was not observed exactly once by INET: {expected}")
        mask = str(ipaddress.IPv4Network(
            "0.0.0.0/" + str(address["data"]["prefixLength"])).netmask)
        if matches[0].get("netmask") != mask:
            raise RuntimeError(f"INET address netmask differs from authored v3 fact: {expected}")
        observed_addresses.append({
            "deviceId": device, "interfaceId": port["id"],
            "name": expected[1], "address": expected[2], "netmask": matches[0].get("netmask"),
        })
    observed_routes = []
    for route in expected_routes:
        owner = route["ownerId"]
        egress = [ref["targetId"] for ref in route["references"]
                  if ref["role"] == "outgoing-interface"]
        if len(egress) != 1:
            raise RuntimeError(f"native route requires one authored egress: {route['id']}")
        port = elements[egress[0]]
        output_name = f"eth{port['properties']['binding']['index']}"
        destination = route["data"]["destination"]
        target = ipaddress.IPv4Network(destination, strict=True)
        dst = "*" if target.prefixlen == 0 else str(target.network_address)
        mask = "*" if target.prefixlen == 0 else str(target.netmask)
        matches = [item for item in root.findall("route")
                   if item.get("hosts", "").split(".")[-1] == devices[owner]
                   and item.get("destination") == dst
                   and item.get("netmask") == mask
                   and item.get("gateway") == route["data"]["nextHop"]
                   and item.get("interface") == output_name]
        if len(matches) != 1:
            raise RuntimeError(f"authored v3 static route was not observed exactly once by INET: {route}")
        observed_routes.append({
            "deviceId": owner, "destination": destination,
            "nextHop": route["data"]["nextHop"], "outgoingInterface": output_name,
        })
    manual_routes = [item for item in root.findall("route")
                     if item.get("gateway") not in {None, "*"}]
    if len(manual_routes) != len(expected_routes):
        raise RuntimeError(
            "INET installed unexpected manual/automatic gateway routes: "
            f"{len(manual_routes)} observed, {len(expected_routes)} authored"
        )
    return {
        "inetObservedAddresses": observed_addresses,
        "inetObservedRoutes": observed_routes,
        "actualConfigSha256": _sha256(config_path),
        "observedManualRouteCount": len(manual_routes),
        "automaticGatewayRoutesAbsent": True,
    }


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")


def _run_case(name: str, document: dict[str, Any], reachable: bool, *, engine_root: Path,
              inventory_path: Path, output_root: Path, timeout: int) -> dict[str, Any]:
    input_root = output_root / "inputs"
    doc_path, expectation_path = input_root / f"{name}.document.json", input_root / f"{name}.expectations.json"
    _write_json(doc_path, document)
    expectations = _expectations("host-a", reachable)
    _write_json(expectation_path, expectations)
    run_root = output_root / "runs" / name
    run_root.mkdir(parents=True, exist_ok=True)
    result = subprocess.run([
        sys.executable, str(ROOT / "tools/run_scenario.py"), str(doc_path), str(expectation_path),
        "--engine-root", str(engine_root), "--inventory", str(inventory_path),
        "--output", str(run_root), "--timeout", str(timeout),
    ], cwd=ROOT, text=True, capture_output=True, timeout=timeout + 90)
    candidates = sorted(run_root.glob("scenario-*/manifest.json"))
    if len(candidates) != 1:
        raise RuntimeError(f"runner produced {len(candidates)} evidence manifests for {name}: {result.stderr[-2000:]}")
    manifest_path = candidates[0]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_status = "CUSTOM_ASSERTIONS_PASSED"
    if manifest.get("status") != expected_status or result.returncode != 0:
        raise RuntimeError(f"{name} expected {expected_status}, got {manifest.get('status')}; {result.stderr[-2000:]}\n{result.stdout[-2000:]}")
    replay = subprocess.run([
        sys.executable, str(ROOT / "tools/verify_evidence.py"), str(manifest_path),
        "--inventory", str(inventory_path), "--engine-root", str(engine_root),
    ], cwd=ROOT, text=True, capture_output=True, timeout=timeout + 30)
    if replay.returncode != 0:
        raise RuntimeError(f"independent evidence replay failed for {name}: {replay.stderr[-3000:]}")
    replay_json = json.loads(replay.stdout)
    config_observations = _check_config_dump(manifest_path.parent, document)
    return {
        "id": name, "documentId": document["id"], "behaviorExpectation": "REACHABLE" if reachable else "EXPECTED_UNREACHABLE",
        "status": manifest["status"], "commitSha": manifest["commitSha"],
        "workingTreeClean": manifest["workingTreeClean"], "seed": manifest["seed"],
        "engine": {"omnetppVersion": manifest["omnetppVersion"], "omnetppBuild": manifest["omnetppBuild"],
                   "inetLibrarySha256": manifest["inetLibrarySha256"], "oppRunSha256": manifest["oppRunSha256"]},
        "evidenceDirectory": evidence_directory_relative_to_output(manifest_path, output_root),
        "branch": manifest["branch"],
        "manifestSha256": _sha256(manifest_path), "independentReplay": replay_json,
        "rawFilesSha256": manifest["rawFilesSha256"], **config_observations,
        "assertions": manifest["assertions"], "memoryDiagnostics": manifest["memoryDiagnostics"],
    }


def _fact(document: dict[str, Any], identity: str) -> dict[str, Any]:
    return next(row for row in document["facts"] if row["id"] == identity)


def _source_negative_checks(inventory: dict[str, Any]) -> list[dict[str, str]]:
    """Retain the four pre-execution negative oracles, now directly in v3."""
    checks: list[tuple[str, dict[str, Any], str]] = []
    wrong_address = two_router_document("typed-v3-invalid-address")
    _fact(wrong_address, "ip-host-a-eth0")["data"]["prefixLength"] = 33
    checks.append(("bad-address-mask", wrong_address, "INVALID_FACT_VALUE"))
    wrong_owner = two_router_document("typed-v3-wrong-owner-route")
    _fact(wrong_owner, "router-a-right-net")["references"][0]["targetId"] = port_id("router-b", 0)
    checks.append(("wrong-owner-egress", wrong_owner, "INVALID_FACT_REFERENCE"))
    duplicate_authority = two_router_document("typed-v3-competing-config")
    duplicate_authority["inetOverrides"]["settings"].append({
        "scope": "module", "moduleId": "configurator", "path": "config",
        "value": {"type": "xml", "value": '<config><interface hosts="H1" address="192.168.9.9"/></config>'},
    })
    checks.append(("competing-configurator-override", duplicate_authority,
                   "DUPLICATE_SEMANTIC_AUTHORITY"))
    competing_node_binding = two_router_document("typed-v3-competing-node-configurator")
    competing_node_binding["inetOverrides"]["settings"].append({
        "scope": "pattern", "pattern": "**",
        "path": "ipv4.configurator.networkConfiguratorModule",
        "value": "wrongConfigurator",
    })
    checks.append(("competing-node-configurator-binding", competing_node_binding,
                   "DUPLICATE_SEMANTIC_AUTHORITY"))
    results = []
    for label, document, expected_code in checks:
        try:
            compile_document(document, inventory)
        except DocumentError as error:
            if error.code != expected_code:
                raise RuntimeError(f"{label}: expected {expected_code}, got {error.code}") from error
            results.append({"id": label, "result": "REJECTED_BEFORE_ENGINE",
                            "code": error.code})
        else:
            raise RuntimeError(f"{label}: invalid configuration unexpectedly compiled")
    return results


def _case_documents() -> list[tuple[str, dict[str, Any], bool]]:
    """Matched topology/seed and one-route causal repair, authored in v3."""
    two = two_router_document()
    three_to_c = three_router_document(destination="10.2.0.2")
    three_chain = three_router_document(
        identity="typed-v3-three-router-chain", seed=1703, destination="10.3.0.2"
    )
    missing = copy.deepcopy(two)
    missing["id"] = "typed-v3-missing-route"
    missing["facts"] = [f for f in missing["facts"]
                        if f["id"] != "router-a-right-net"]
    irrelevant = copy.deepcopy(missing)
    # This changes only the non-causal PingApp start time.
    for setting in irrelevant["inetOverrides"]["settings"]:
        if setting.get("path") == "app[0].startTime":
            setting["value"] = {"type": "duration", "value": "2s"}
            break
    repaired = copy.deepcopy(two)
    repaired["id"] = missing["id"]
    wrong_gateway = copy.deepcopy(two)
    wrong_gateway["id"] = "typed-v3-wrong-next-hop"
    _fact(wrong_gateway, "router-a-right-net")["data"]["nextHop"] = "192.168.60.254"
    wrong_egress = copy.deepcopy(two)
    wrong_egress["id"] = "typed-v3-wrong-egress"
    _fact(wrong_egress, "router-a-right-net")["references"][0]["targetId"] = port_id("router-a", 0)
    return [
        ("two-router-positive", two, True),
        ("three-interface-router-positive", three_to_c, True),
        ("three-router-chain-positive", three_chain, True),
        ("missing-route-baseline", missing, False),
        ("missing-route-irrelevant-change", irrelevant, False),
        ("missing-route-repaired", repaired, True),
        ("wrong-next-hop", wrong_gateway, False),
        ("wrong-egress-interface", wrong_egress, False),
    ]


def _model_only_route_dump_cases() -> tuple[dict, dict]:
    """Authored, executable physical models without typed protocol facts."""
    positive = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/direct-hosts.json").read_text(
        encoding="utf-8"))
    positive["id"] = "ipv4-model-only-route-dump"
    positive["facts"] = []
    cfg = next(row for row in positive["elements"] if row["id"] == "configurator")
    parameters = cfg["properties"]["binding"]["parameters"]
    # This is a logging/observation proof, not authorization for the engine
    # to assign IP addresses or synthesize static routes in the source.
    parameters["assignAddresses"] = False
    parameters["dumpAddresses"] = False
    parameters["dumpLinks"] = False
    parameters["dumpTopology"] = False
    parameters["dumpRoutes"] = True
    negative = copy.deepcopy(positive)
    next(row for row in negative["elements"] if row["id"] == "configurator")[
        "properties"]["binding"]["parameters"]["dumpRoutes"] = False
    # Keep effective Cmdenv logging identical in the causal control without
    # masking the positive model-only adapter's required projection.
    negative["inetOverrides"]["settings"].append({
        "scope": "global", "path": "cmdenv-express-mode", "value": False,
    })
    return positive, negative


def _model_only_route_dump_proof(*, engine_root: Path, inventory_path: Path,
                                 output_root: Path, timeout: int) -> list[dict]:
    from sim.evidence_io import read_bounded_regular_bytes
    from tools.run_v3_mixed_integration import _verified_case

    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    results = []
    output = output_root / "runs"
    for requested, document in zip((True, False), _model_only_route_dump_cases()):
        label = "model-only-dump-requested" if requested else "model-only-dump-disabled"
        compiled = compile_document(document, inventory)
        if compiled.ini_source.count("cmdenv-express-mode = false") != 1:
            raise RuntimeError(label + ": effective Cmdenv logging differs")
        if (".config = xml(" in compiled.ini_source
                or ".assignAddresses = true" in compiled.ini_source):
            raise RuntimeError(label + ": model-only activation created unauthored IPv4 settings")
        report = _verified_case(
            label, document, {"schemaVersion": 1, "assertions": []},
            output=output, engine_root=engine_root, inventory_path=inventory_path,
            timeout=timeout, expected_status="ENGINE_TESTED",
        )
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        raw = read_bounded_regular_bytes(manifest_path.parent / "run.log", 16 * 1024 * 1024)
        digest = hashlib.sha256(raw).hexdigest()
        if digest != report["rawFilesSha256"].get("run.log"):
            raise RuntimeError(label + ": log differs from independently replayed manifest")
        log = raw.decode("utf-8", errors="strict")
        markers = ("Printing routes of 2 nodes", "-- Routing table --")
        if (markers[0] in log) != requested or (requested and markers[1] not in log):
            raise RuntimeError(label + ": native configurator's actual route dump contradicted request")
        if not report["workingTreeClean"]:
            raise RuntimeError(label + ": source tree was modified during proof")
        results.append({
            **report, "requested": requested, "routeDumpObserved": markers[0] in log,
            "runLogSha256": digest,
            "evidenceDirectory": evidence_directory_relative_to_output(manifest_path, output_root),
        })
    if len({item["commitSha"] for item in results}) != 1:
        raise RuntimeError("model-only route dump controls used different source SHAs")
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    engine_root = args.engine_root.resolve()
    inventory_path = args.inventory.resolve()
    output_root = args.output.resolve()
    output_root.mkdir(parents=True, exist_ok=True)

    source_checks = _source_negative_checks(inventory)
    cases = _case_documents()
    results = []
    for name, document, reachable in cases:
        validate_document(document, inventory)
        result = _run_case(
            name, document, reachable, engine_root=engine_root,
            inventory_path=inventory_path, output_root=output_root, timeout=args.timeout,
        )
        result["staticRouteCount"] = sum(
            fact["kind"] == "network.ipv4.static-route" for fact in document["facts"])
        result["addressCount"] = sum(
            fact["kind"] == "network.ipv4.address" for fact in document["facts"])
        result["documentSchemaVersion"] = document["schemaVersion"]
        results.append(result)

    typed = traffic_document()
    validate_document(typed, inventory)
    bound = _run_case(
        "native-v3-icmp-traffic", typed, True,
        engine_root=engine_root, inventory_path=inventory_path,
        output_root=output_root, timeout=args.timeout,
    )
    bound["trafficBinding"] = "network.traffic.icmp@2"
    bound["documentSchemaVersion"] = typed["schemaVersion"]
    bound["staticRouteCount"] = sum(
        fact["kind"] == "network.ipv4.static-route" for fact in typed["facts"])
    bound["addressCount"] = sum(
        fact["kind"] == "network.ipv4.address" for fact in typed["facts"])
    results.append(bound)

    baseline, no_op, repaired_result = results[3:6]
    missing, irrelevant, repaired = [doc for _, doc, _ in cases[3:6]]
    if not (baseline["seed"] == no_op["seed"] == repaired_result["seed"]
            == cases[0][1]["simulation"]["seed"]):
        raise RuntimeError("causal repair control did not retain the same simulation seed")
    if len({baseline["documentId"], no_op["documentId"],
            repaired_result["documentId"]}) != 1:
        raise RuntimeError("causal repair control changed the scenario document identity")
    if baseline["assertions"][-1]["actual"] != "100" or repaired_result["assertions"][-1]["actual"] != "0":
        raise RuntimeError("causal repair did not change observed ping loss from 100% to 0%")
    from sim.diagnostics import analyze_controlled_intervention
    causal_analysis = analyze_controlled_intervention(
        missing, irrelevant, repaired, baseline, no_op, repaired_result,
        inventory, "ping loss rate (%)",
    )
    if causal_analysis["classification"] != "CONTROLLED_ASSOCIATION":
        raise RuntimeError("controlled intervention did not satisfy causal evidence guardrails")
    model_only_route_dump = _model_only_route_dump_proof(
        engine_root=engine_root, inventory_path=inventory_path,
        output_root=output_root, timeout=args.timeout,
    )
    report = {
        "modelOnlyRouteDumpCaseIds": [item["id"] for item in model_only_route_dump],
        "causalAnalysis": causal_analysis,
        "schemaVersion": 1, "suite": "typed-v3-ipv4-static-routes",
        "commitSha": results[0]["commitSha"],
        "branch": results[0]["branch"], "evidencePathBase": "output-root",
        "workingTreeClean": results[0]["workingTreeClean"],
        "status": "PASS" if all(item["status"] == "CUSTOM_ASSERTIONS_PASSED"
                                for item in results) else "FAIL",
        "trafficBinding": "network.traffic.icmp@2: VERIFIED_ON_REAL_ENGINE_FOR_NINTH_CASE",
        "causalRepair": {
            "baseline": baseline["id"], "irrelevantChange": no_op["id"],
            "repaired": repaired_result["id"], "sameSeed": True,
            "sameDocumentId": True, "documentId": baseline["documentId"],
            "baselineLossPercent": baseline["assertions"][-1]["actual"],
            "irrelevantChangeLossPercent": no_op["assertions"][-1]["actual"],
            "repairedLossPercent": repaired_result["assertions"][-1]["actual"],
            "repairChange": "one explicit router-a route added; topology and typed addresses unchanged",
            "diagnosisProven": False,
        },
        "sourceNegativeChecks": source_checks, "cases": results + model_only_route_dump,
    }
    report_path = output_root / "suite-report.json"
    _write_json(report_path, report)
    print(json.dumps({"status": report["status"], "commitSha": report["commitSha"],
                      "cases": len(report["cases"]), "report": str(report_path)}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
