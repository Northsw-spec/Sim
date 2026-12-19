#!/usr/bin/env python3
"""Run and independently replay one native typed eBGPv4 route-cycle proof."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.verified_bgp_routes import (
    verify_bgp_open_identifiers, verify_bgp_route_transitions,
)
from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_bgp_fixture import bgp_direct_pair_document, bgp_expectations


def native_expectations() -> dict:
    assertions = list(bgp_expectations()["assertions"])
    for router in ("router-a", "router-b"):
        target = {"moduleId": router, "moduleSuffix": "bgp"}
        for scalar in ("OPENMsgSent", "OPENMsgRecv", "UpdateMsgSent", "UpdateMsgRcv"):
            assertions.append({**target, "scalar": scalar, "operator": ">", "value": 0})
    return {"schemaVersion": 1, "assertions": assertions}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path,
                        default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=80)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory = args.inventory.resolve()
    engine_root = args.engine_root.resolve()
    document = bgp_direct_pair_document()
    case = _verified_case(
        document["id"], document, native_expectations(),
        output=output, engine_root=engine_root, inventory_path=inventory,
        timeout=args.timeout,
    )
    if (case.get("status") != "CUSTOM_ASSERTIONS_PASSED"
            or case.get("workingTreeClean") is not True
            or not isinstance(case.get("commitSha"), str)
            or len(case["commitSha"]) != 40):
        raise RuntimeError("BGP evidence must be a successful run on one clean source revision")
    manifests = sorted((output / document["id"]).glob("scenario-*/manifest.json"))
    if len(manifests) != 1:
        raise RuntimeError("BGP native run did not archive exactly one original manifest")
    manifest = json.loads(manifests[0].read_text(encoding="utf-8"))
    case["bgpObservations"] = verify_bgp_route_transitions(
        manifests[0].parent, manifest, document,
    )
    case["bgpOpenIdentifierObservations"] = verify_bgp_open_identifiers(
        manifests[0].parent, manifest, document,
    )
    report = {"schemaVersion": 1, "status": "PASS", "cases": 1,
              "commitSha": case["commitSha"], "results": [case]}
    report_path = output / "suite-report.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8")
    print(json.dumps({
        "status": "PASS", "cases": 1,
        "commitSha": case["commitSha"],
        "bgpObservations": case["bgpObservations"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
