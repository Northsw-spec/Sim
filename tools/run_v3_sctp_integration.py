#!/usr/bin/env python3
"""Verify a native SCTP echo association against a silent-server control."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_sctp_fixture import sctp_document, sctp_expectations


def cases():
    for silent in (False, True):
        document = sctp_document(silent=silent)
        yield document["id"], document, sctp_expectations(silent=silent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    results = [_verified_case(label, document, expected, output=output,
               engine_root=args.engine_root.resolve(), inventory_path=args.inventory.resolve(),
               timeout=args.timeout) for label, document, expected in cases()]
    if len({r["commitSha"] for r in results}) != 1 or not all(r["workingTreeClean"] for r in results):
        raise RuntimeError("SCTP evidence requires a single clean source revision")
    report = {"schemaVersion": 1, "status": "PASS", "cases": len(results),
              "commitSha": results[0]["commitSha"], "results": results}
    (output / "suite-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                              encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("status", "cases", "commitSha")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
