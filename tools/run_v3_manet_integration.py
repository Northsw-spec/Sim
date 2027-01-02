#!/usr/bin/env python3
"""Verify bounded native GPSR and partial DSDV product scenarios."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.verified_manet_routes import verify_manet_routes
from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_manet_fixture import CASE_IDS, manet_document, manet_expectations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    results = []
    for case in CASE_IDS:
        doc = manet_document(case)
        result = _verified_case(case, doc, manet_expectations(case), output=output,
                                engine_root=args.engine_root.resolve(),
                                inventory_path=args.inventory.resolve(), timeout=args.timeout)
        manifest_path, = (output / case).glob("scenario-*/manifest.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        result["manetObservations"] = verify_manet_routes(manifest_path.parent, manifest, doc)
        results.append(result)
    if len({r["commitSha"] for r in results}) != 1 or not all(r["workingTreeClean"] for r in results):
        raise RuntimeError("MANET evidence must use one clean source revision")
    report = {"schemaVersion": 1, "suite": "v3-native-inet-manet", "status": "PASS",
              "cases": len(results), "commitSha": results[0]["commitSha"], "results": results}
    (output / "suite-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                             encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("status", "cases", "commitSha")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
