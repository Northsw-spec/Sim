#!/usr/bin/env python3
"""Verify native IGMPv2 queries and host membership with a no-member control."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.pcap_igmp import verify_igmp_capture
from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_igmp_fixture import igmp_document


def cases():
    for member in (True, False):
        label = "igmp-member" if member else "igmp-no-member"
        expected = {"schemaVersion": 1, "assertions": [
            {"moduleId": "host", "moduleSuffix": "app[0]", "scalar": "packetSent:count",
             "operator": ">", "value": 0},
            {"moduleId": "host", "moduleSuffix": "app[0]", "scalar": "packetReceived:count",
             "operator": ">", "value": 0},
        ]}
        yield label, igmp_document(member=member), expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    reports = []
    for label, document, expected in cases():
        result = _verified_case(label, document, expected, output=output,
                                engine_root=args.engine_root.resolve(),
                                inventory_path=args.inventory.resolve(), timeout=args.timeout,
                                record_eventlog=True, record_pcap=True)
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        result["igmpObservations"] = verify_igmp_capture(
            manifest_path.parent, json.loads(manifest_path.read_text(encoding="utf-8")), document)
        reports.append(result)
    if len({r["commitSha"] for r in reports}) != 1 or not all(r["workingTreeClean"] for r in reports):
        raise RuntimeError("IGMP evidence requires a single clean source revision")
    result = {"schemaVersion": 1, "status": "PASS", "cases": len(reports),
              "commitSha": reports[0]["commitSha"], "results": reports}
    (output / "suite-report.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                                              encoding="utf-8")
    print(json.dumps({key: result[key] for key in ("status", "cases", "commitSha")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
