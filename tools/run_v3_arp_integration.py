#!/usr/bin/env python3
"""Verify INET IPv4 proxy ARP with an otherwise identical disabled control."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_arp_fixture import arp_document


def cases():
    for enabled in (True, False):
        label = "arp-proxy-enabled" if enabled else "arp-proxy-disabled"
        document = arp_document(enabled)
        assertions = []

        def expect(owner, suffix, scalar, operator, value):
            assertions.append({"moduleId": owner, "moduleSuffix": suffix, "scalar": scalar,
                               "operator": operator, "value": value})

        expect("host-a", "app[0]", "packetSent:count", ">", 0)
        expect("host-a", "app[0]", "packetReceived:count", ">=" if enabled else "=", 5 if enabled else 0)
        expect("host-a", "ipv4.arp", "arpRequestSent:count", "=" if enabled else ">=",
               1 if enabled else 2)
        expect("host-a", "ipv4.arp", "arpResolutionCompleted:count", ">" if enabled else "=", 0)
        expect("router", "ipv4.arp", "arpReplySent:count", ">" if enabled else "=", 0)
        if not enabled:
            expect("host-a", "ipv4.arp", "arpResolutionFailed:count", ">", 0)
        yield label, document, {"schemaVersion": 1, "assertions": assertions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    reports = [_verified_case(label, document, expected, output=output,
               engine_root=args.engine_root.resolve(), inventory_path=args.inventory.resolve(),
               timeout=args.timeout, record_eventlog=True, record_pcap=True)
               for label, document, expected in cases()]
    if (len({r["commitSha"] for r in reports}) != 1
            or not all(r["workingTreeClean"] for r in reports)):
        raise RuntimeError("ARP evidence requires a single clean source revision")
    result = {"schemaVersion": 1, "status": "PASS", "cases": len(reports),
              "commitSha": reports[0]["commitSha"], "results": reports}
    (output / "suite-report.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                                              encoding="utf-8")
    print(json.dumps({key: result[key] for key in ("status", "cases", "commitSha")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
