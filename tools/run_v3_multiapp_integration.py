#!/usr/bin/env python3
"""Real pinned INET proof for multiple typed traffic families on ONE host.

For each topology, both PingApp and UdpBasicApp run on the SAME
StandardHost and the SAME OMNeT++ discrete event timeline. Assertions bind
to observed app[0] and app[1] scalars, with independent raw evidence replay.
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
from tools.typed_v3_multiapp_fixture import (  # noqa: E402
    multiapp_document, multiapp_expectations,
    three_family_document, three_family_expectations,
    repeated_icmp_document, repeated_icmp_expectations,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=55)
    args = parser.parse_args()
    inventory_path, engine_root = args.inventory.resolve(), args.engine_root.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    results = []
    cases = (
        ("shared-host-positive", multiapp_document(area_mismatch=False),
         multiapp_expectations(area_mismatch=False),
         ("numApps = 2", 'app[0].typename = "PingApp"',
          'app[1].typename = "UdpBasicApp"')),
        ("shared-host-ospf-area-mismatch", multiapp_document(area_mismatch=True),
         multiapp_expectations(area_mismatch=True),
         ("numApps = 2", 'app[0].typename = "PingApp"',
          'app[1].typename = "UdpBasicApp"')),
        ("shared-host-three-families", three_family_document(),
         three_family_expectations(),
         ("numApps = 3", 'app[0].typename = "PingApp"',
          'app[1].typename = "TcpSessionApp"',
          'app[2].typename = "UdpBasicApp"',
          'app[0].typename = "TcpEchoApp"',
          'app[1].typename = "UdpEchoApp"')),
        ("shared-host-two-pings-udp-positive",
         repeated_icmp_document(area_mismatch=False),
         repeated_icmp_expectations(area_mismatch=False),
         ("numApps = 3", 'app[0].typename = "PingApp"',
          'app[1].typename = "PingApp"',
          'app[2].typename = "UdpBasicApp"')),
        ("shared-host-two-pings-udp-area-mismatch",
         repeated_icmp_document(area_mismatch=True),
         repeated_icmp_expectations(area_mismatch=True),
         ("numApps = 3", 'app[0].typename = "PingApp"',
          'app[1].typename = "PingApp"',
          'app[2].typename = "UdpBasicApp"')),
    )
    for label, raw, expected, app_markers in cases:
        document = validate_document(raw, inventory)
        generated = compile_document(document, inventory).ini_source
        if any(marker not in generated for marker in app_markers + ("OSPFASConfig",)):
            raise RuntimeError(label + ": INET multi-application configuration is incomplete")
        report = _verified_case(
            label, document, expected,
            output=output, engine_root=engine_root, inventory_path=inventory_path,
            timeout=args.timeout,
        )
        results.append(report)
        print(json.dumps({"id": label, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)
    if len({r["commitSha"] for r in results}) != 1 or len({r["seed"] for r in results}) != 1:
        raise RuntimeError("shared-host positive and negative controls changed commit or seed")
    if not all(r["workingTreeClean"] for r in results):
        raise RuntimeError("shared-host motor was dirty during evidence collection")
    suite = {
        "schemaVersion": 1, "suite": "v3-native-inet-shared-host-app-composition",
        "status": "PASS", "cases": len(results), "commitSha": results[0]["commitSha"],
        "scope": "one StandardHost runs ICMP+UDP, ICMP+TCP+UDP and two independent ICMP PingApp instances+UDP with area-mismatch controls",
        "results": results,
    }
    (output / "suite-report.json").write_text(json.dumps(suite, indent=2, sort_keys=True) + "\n",
                                                encoding="utf-8")
    print(json.dumps({"status": suite["status"], "cases": suite["cases"],
                      "commitSha": suite["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
