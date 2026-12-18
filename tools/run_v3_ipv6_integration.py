#!/usr/bin/env python3
"""Verify on-link IPv6 ND/echo and an isolated-prefix control on pinned INET."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.pcap_ndp import verify_ipv6_observations
from tools.run_v3_mixed_integration import _verified_case
from tools.run_v3_ipv4_integration import _expectations
from tools.typed_v3_ipv6_fixture import ipv6_document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    reports = []
    for label, isolated in (("ipv6-nd-onlink", False), ("ipv6-isolated-prefix", True)):
        doc = ipv6_document(isolated=isolated)
        result = _verified_case(
            label, doc, _expectations("host-a", not isolated), output=output,
            engine_root=args.engine_root.resolve(), inventory_path=ROOT / "capabilities/inet-4.7.0.json",
            timeout=args.timeout, record_eventlog=True, record_pcap=True,
        )
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        result["ipv6Observations"] = verify_ipv6_observations(manifest_path.parent, manifest, doc, not isolated)
        reports.append(result)
    if (len({r["commitSha"] for r in reports}) != 1 or len({r["seed"] for r in reports}) != 1
            or not all(r["workingTreeClean"] for r in reports)):
        raise RuntimeError("IPv6 cases require the same clean revision and seed")
    report = {"schemaVersion": 1, "status": "PASS", "cases": len(reports),
              "commitSha": reports[0]["commitSha"], "results": reports}
    (output / "suite-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("status", "cases", "commitSha")}))


if __name__ == "__main__":
    main()
