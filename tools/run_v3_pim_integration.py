#!/usr/bin/env python3
"""Verify native IPv4 PIM control packets and routed multicast delivery."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.pcap_pim import verify_pim_captures
from sim.verified_pim_forwarding import verify_pim_forwarding
from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_pim_fixture import pim_document, pim_expectations
from tools.typed_v3_pim_forwarding_fixture import (
    CASE_IDS as FORWARD_CASE_IDS, forwarding_document, forwarding_expectations,
)


def cases():
    for mode in ("dm", "sm"):
        for enabled_pair in (True, False):
            document = pim_document(mode=mode, enabled_pair=enabled_pair)
            yield document["id"], document, pim_expectations()
    for identity in FORWARD_CASE_IDS:
        yield identity, forwarding_document(identity), forwarding_expectations(identity)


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
    for label, document, expected in cases():
        result = _verified_case(
            label, document, expected, output=output,
            engine_root=args.engine_root.resolve(), inventory_path=args.inventory.resolve(),
            timeout=args.timeout, record_eventlog=True, record_pcap=True,
        )
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if label in FORWARD_CASE_IDS:
            result["pimForwardingObservations"] = verify_pim_forwarding(
                manifest_path.parent, manifest, document,
            )
        else:
            result["pimObservations"] = verify_pim_captures(
                manifest_path.parent, manifest, document,
            )
        results.append(result)
    if len({item["commitSha"] for item in results}) != 1 or not all(
            item["workingTreeClean"] for item in results):
        raise RuntimeError("PIM evidence requires one clean source revision")
    report = {"schemaVersion": 1, "status": "PASS", "cases": len(results),
              "commitSha": results[0]["commitSha"], "results": results}
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    print(json.dumps({key: report[key] for key in ("status", "cases", "commitSha")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

