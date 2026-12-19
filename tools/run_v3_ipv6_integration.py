#!/usr/bin/env python3
"""Verify on-link IPv6 ND/echo and an isolated-prefix control on pinned INET."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.pcap_ndp import verify_ipv6_observations, verify_ipv6_routing, verify_ipv6_slaac
from tools.run_v3_mixed_integration import _verified_case
from tools.run_v3_ipv4_integration import _expectations
from tools.typed_v3_ipv6_fixture import ipv6_document, ipv6_routed_document, ipv6_slaac_document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    reports = []
    for label, routed, isolated in (("ipv6-nd-onlink", False, False),
                                    ("ipv6-isolated-prefix", False, True),
                                    ("ipv6-routed-positive", True, False),
                                    ("ipv6-routed-no-return", True, True)):
        doc = ipv6_routed_document(missing_return=isolated) if routed else ipv6_document(isolated=isolated)
        result = _verified_case(
            label, doc, _expectations("host-a", not isolated), output=output,
            engine_root=args.engine_root.resolve(), inventory_path=ROOT / "capabilities/inet-4.7.0.json",
            timeout=args.timeout, record_eventlog=True, record_pcap=True,
        )
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        verify = verify_ipv6_routing if routed else verify_ipv6_observations
        result["ipv6Observations"] = verify(manifest_path.parent, manifest, doc, not isolated)
        reports.append(result)
    for label, autonomous in (("ipv6-slaac-positive", True), ("ipv6-slaac-no-autonomous", False)):
        doc = ipv6_slaac_document(autonomous=autonomous)
        # A non-autonomous prefix need not prevent all communication using
        # other addresses. The packet proof checks absence of a SLAAC address.
        expected = (_expectations("host-a", True) if autonomous else
                    {"schemaVersion": 1, "assertions": [{"moduleId": "host-a", "moduleSuffix": "app[0]",
                     "scalar": "Pings sent", "operator": ">=", "value": 1}]})
        result = _verified_case(
            label, doc, expected, output=output,
            engine_root=args.engine_root.resolve(), inventory_path=ROOT / "capabilities/inet-4.7.0.json",
            timeout=args.timeout, record_eventlog=True, record_pcap=True,
        )
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        result["ipv6Observations"] = verify_ipv6_slaac(manifest_path.parent, manifest, doc, autonomous)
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
