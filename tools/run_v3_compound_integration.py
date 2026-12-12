#!/usr/bin/env python3
"""Real pinned INET proof for nested generated NED compounds and scoped links."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_compound_fixture import (  # noqa: E402
    hierarchical_document, hierarchical_expectations, hierarchical_physical_document,
    cross_pod_document, cross_pod_expectations, cross_pod_physical_document,
    cross_pod_ethernet_document,
)
from tools.typed_v3_ppp_fixture import ppp_expectations  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path, engine_root = args.inventory.resolve(), args.engine_root.resolve()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))

    results: list[dict] = []
    for identity, slow, reused_local_names in (
        ("compound-two-pods-positive", False, False),
        ("compound-east-slow-control", True, False),
        # OMNeT++ scopes instance names to each compound. A physically
        # independent pod may reuse source/sink without aliasing scalar
        # evidence from another pod into the wrong absolute INET module.
        ("compound-two-pods-scoped-names", False, True),
    ):
        source_doc = hierarchical_document(east_slow=slow)
        if reused_local_names:
            source_doc["id"] = "v3-ned-compound-reused-local-names"
            local_names = {"west-source": "source", "east-source": "source",
                           "west-sink": "sink", "east-sink": "sink"}
            positions = {"west-source": (180, 90), "west-sink": (220, 90),
                         "east-source": (440, 90), "east-sink": (480, 90)}
            for node in source_doc["elements"]:
                if node["id"] in local_names:
                    node["properties"]["binding"]["nedName"] = local_names[node["id"]]
                    x, y = positions[node["id"]]
                    node["properties"]["binding"]["nedPosition"] = {
                        "x": x, "y": y}
        doc = validate_document(source_doc, inventory)
        model = compile_document(doc, inventory)
        if reused_local_names:
            if (model.ned_source.count("source: ActivePacketSource") != 2 or
                    model.ned_source.count("sink: PassivePacketSink") != 2 or
                    model.module_names["west-source"] ==
                        model.module_names["east-source"]):
                raise RuntimeError(identity + ": same-name scoped modules were aliased")
            if model.ned_source.count('@display("p=') != 4:
                raise RuntimeError(identity + ": NED position annotations not preserved")
        for node in ("west-source", "west-sink", "east-source", "east-sink"):
            if model.module_names[node].count(".") != 2:
                raise RuntimeError(identity + ": lost true two-level module hierarchy")
        left = model.module_names["west-source"].split(".")[-1]
        right = model.module_names["west-sink"].split(".")[-1]
        if (f"{left}.out --> {right}.in;" not in model.ned_source
                or model.ned_source.count("module SimGroup_") != 3):
            raise RuntimeError(identity + ": generated nested compounds have invalid local NED links")
        report = _verified_case(
            identity, doc, hierarchical_expectations(east_slow=slow),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        results.append(report)
        print(json.dumps({"id": identity, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # The physical suite must produce real ICMP from nested INET StandardHost
    # submodules across real Cable/Ethernet links, not just construct NED.
    for identity, mixed in (
        ("compound-ppp-direct-positive", False),
        ("compound-ethernet-ppp-positive", True),
    ):
        doc = validate_document(hierarchical_physical_document(mixed=mixed), inventory)
        model = compile_document(doc, inventory)
        expected_nodes = ("host-a", "router", "host-b", "ip-config") if mixed else (
            "host-a", "host-b", "ip-config")
        if any(model.module_names[node].count(".") != 2 for node in expected_nodes):
            raise RuntimeError(identity + ": lost nested physical device path")
        if ("pppg[0]" not in model.ned_source
                or "Cable { datarate = 100Mbps; delay = 1ms; }" not in model.ned_source
                or (mixed and "ethg[0]" not in model.ned_source)):
            raise RuntimeError(identity + ": physical INET ports/channels not preserved")
        report = _verified_case(
            identity, doc, ppp_expectations(),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        results.append(report)
        print(json.dumps({"id": identity, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    for identity, slow in (
        ("compound-cross-pod-positive", False),
        ("compound-cross-pod-slow-control", True),
    ):
        doc = validate_document(cross_pod_document(slow=slow), inventory)
        model = compile_document(doc, inventory)
        if (model.ned_source.count("module SimGroup_") != 3
                or "output toEast;" not in model.ned_source
                or "input fromWest;" not in model.ned_source
                or " --> " not in model.ned_source):
            raise RuntimeError(identity + ": missing explicit NED boundary ports")
        report = _verified_case(
            identity, doc, cross_pod_expectations(slow=slow),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        results.append(report)
        print(json.dumps({"id": identity, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Each real PPP cable is scoped to its direct NED compound owner.
    # INET runs must demonstrate complete ICMP delivery across the two
    # physical inout boundaries and a route-dependent negative control.
    for identity, mixed, missing_route in (
        ("compound-cross-ppp-positive", False, False),
        ("compound-cross-mixed-positive", True, False),
        ("compound-cross-mixed-missing-route", True, True),
    ):
        doc = validate_document(cross_pod_physical_document(
            mixed=mixed, missing_route=missing_route), inventory)
        model = compile_document(doc, inventory)
        for node in ("host-a", "host-b"):
            if model.module_names[node].count(".") != 2:
                raise RuntimeError(identity + ": lost nested physical INET host path")
        if (model.ned_source.count("module SimGroup_") != 3
                or "inout outsidePpp;" not in model.ned_source
                or "inout insidePpp;" not in model.ned_source
                or model.ned_source.count("Cable { datarate = 100Mbps; delay = 1ms; }") != 1
                or (mixed and "ethg[0]" not in model.ned_source)):
            raise RuntimeError(identity + ": physical INET cross-compound links were not bound")
        report = _verified_case(
            identity, doc, ppp_expectations(missing_route=missing_route),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        results.append(report)
        print(json.dumps({"id": identity, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    for identity, missing_route in (
        ("compound-cross-ethernet-positive", False),
        ("compound-cross-ethernet-missing-route", True),
    ):
        doc = validate_document(cross_pod_ethernet_document(
            missing_route=missing_route), inventory)
        model = compile_document(doc, inventory)
        if (model.ned_source.count("module SimGroup_") != 3
                or model.ned_source.count(" <--> Eth100M <--> ") != 1
                or "inout outsideEth;" not in model.ned_source
                or "inout insideEth;" not in model.ned_source
                or "Cable { datarate = 100Mbps; delay = 1ms; }" not in model.ned_source):
            raise RuntimeError(identity + ": Ethernet inout compound gates are not real NED links")
        report = _verified_case(
            identity, doc, ppp_expectations(missing_route=missing_route),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        results.append(report)
        print(json.dumps({"id": identity, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    if len({r["commitSha"] for r in results}) != 1 or len({r["seed"] for r in results}) != 1:
        raise RuntimeError("compound test source provenance mismatch")
    if not all(r["workingTreeClean"] for r in results):
        raise RuntimeError("unclean compound engine source")
    result = {
        "schemaVersion": 1,
        "suite": "v3-real-nested-ned-compound",
        "status": "PASS", "cases": len(results),
        "commitSha": results[0]["commitSha"],
        "scope": "nested functional/physical INET groups, directed port chains and explicit real PPP inout cross-compound cables with routed negative control",
        "results": results,
    }
    (output / "suite-report.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    print(json.dumps({"status": result["status"], "cases": result["cases"],
                      "commitSha": result["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
