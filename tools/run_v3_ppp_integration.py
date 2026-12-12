#!/usr/bin/env python3
"""Real OMNeT++/INET 4.7.0 PPP/ethernet multi-medium composition proof.

This executes the pinned engine, compares raw ICMP observations and
independently replays source/engine hashes; Python never simulates packets.
"""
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
from tools.typed_v3_ppp_fixture import (  # noqa: E402
    ethernet_ppp_document, ppp_direct_document, ppp_expectations,
)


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

    cases = (
        ("ppp-direct-positive", ppp_direct_document(), False, False),
        ("ethernet-ppp-positive", ethernet_ppp_document(), False, True),
        ("ethernet-ppp-missing-route",
         ethernet_ppp_document(missing_route=True), True, True),
        ("ethernet-ppp-no-static-routes",
         ethernet_ppp_document(no_static_routes=True), True, True),
    )
    results: list[dict] = []
    for label, raw, negative, mixed in cases:
        document = validate_document(raw, inventory)
        generated = compile_document(document, inventory)
        if ('pppg[0]' not in generated.ned_source
                or 'Cable { datarate = 100Mbps; delay = 1ms; }' not in generated.ned_source
                or 'names=\\\"ppp0\\\"' not in generated.ini_source
                or (mixed and ('ethg[0]' not in generated.ned_source
                               or 'names=\\\"eth0\\\"' not in generated.ini_source))):
            raise RuntimeError(label + ": INET PPP/Ethernet source was not explicitly bound")
        if mixed and not negative and 'interface=\\\"ppp0\\\"' not in generated.ini_source:
            raise RuntimeError(label + ": typed IPv4 route lost its PPP egress interface")
        if "addStaticRoutes = false" not in generated.ini_source:
            raise RuntimeError(label + ": automatic route generation was left enabled")
        report = _verified_case(
            label, document, ppp_expectations(missing_route=negative),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        results.append(report)
        print(json.dumps({"id": label, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Exact same source identity, random seed, physical links, application and
    # IPv4 addresses for both route-negative controls; routes are the only
    # deliberate intervention.
    positive = cases[1][1]
    for _, candidate, _, _ in cases[2:]:
        if (positive["id"] != candidate["id"]
                or positive["elements"] != candidate["elements"]
                or positive["relations"] != candidate["relations"]
                or positive["simulation"] != candidate["simulation"]
                or [f for f in positive["facts"] if f["kind"] != "network.ipv4.static-route"]
                    != [f for f in candidate["facts"] if f["kind"] != "network.ipv4.static-route"]):
            raise RuntimeError("PPP controls differ in more than static routing facts")
    if len({r["commitSha"] for r in results}) != 1:
        raise RuntimeError("PPP positive/negative motor cases used different source SHAs")
    if len({r["seed"] for r in results}) != 1:
        raise RuntimeError("PPP source cases changed the seed")
    if not all(r["workingTreeClean"] for r in results):
        raise RuntimeError("PPP engine tests did not use a clean source revision")
    report = {
        "schemaVersion": 1, "suite": "v3-typed-real-ppp-ethernet",
        "status": "PASS", "cases": len(results),
        "commitSha": results[0]["commitSha"],
        "scope": "Explicit PPP Cable datarate/delay, mixed Ethernet/PPP, single-missing-route and zero-static-route controls with invariant network identity",
        "results": results,
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    print(json.dumps({"status": "PASS", "cases": len(results),
                      "commitSha": results[0]["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
