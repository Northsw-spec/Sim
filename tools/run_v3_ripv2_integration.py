#!/usr/bin/env python3
"""Run and independently replay bounded RIPv2 positive and causal-negative cases."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.verified_ripv2_routes import verify_ripv2_route_state
from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_ripv2_fixture import ripv2_direct_pair_document, ripv2_expectations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path,
                        default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=55)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    results = []
    for positive in (True, False):
        document = ripv2_direct_pair_document(disable_router_a_peer=not positive)
        result = _verified_case(
            document["id"], document, ripv2_expectations(expect_delivery=positive),
            output=output, engine_root=args.engine_root.resolve(),
            inventory_path=args.inventory.resolve(), timeout=args.timeout,
        )
        manifests = sorted((output / document["id"]).glob("scenario-*/manifest.json"))
        if len(manifests) != 1:
            raise RuntimeError("RIPv2 case did not archive exactly one original manifest")
        path = manifests[0]
        manifest = json.loads(path.read_text(encoding="utf-8"))
        result["ripv2RouteObservations"] = verify_ripv2_route_state(
            path.parent, manifest, document,
        )
        results.append(result)
    if (len({item.get("commitSha") for item in results}) != 1
            or not all(item.get("workingTreeClean") is True for item in results)):
        raise RuntimeError("RIPv2 cases must use one clean source revision")
    report = {
        "schemaVersion": 1, "status": "PASS", "cases": len(results),
        "commitSha": results[0]["commitSha"], "results": results,
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("status", "cases", "commitSha")},
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
