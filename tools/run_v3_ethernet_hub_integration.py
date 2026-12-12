#!/usr/bin/env python3
"""Real pinned INET product proof for the new EthernetHub physical adapter.

The source is NetworkDocument v3, compiled by the ordinary app compiler.
Neither this native acceptance script nor the application simulates packets.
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
from tools.typed_v3_ppp_fixture import (  # noqa: E402
    ethernet_hub_document, ppp_expectations,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path,
                        default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path, engine_root = args.inventory.resolve(), args.engine_root.resolve()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))

    reports: list[dict] = []
    for identity, unreachable in (
        ("ethernet-hub-two-port-icmp-positive", False),
        ("ethernet-hub-two-port-ipv4-unreachable", True),
    ):
        document = validate_document(
            ethernet_hub_document(wrong_subnet=unreachable), inventory)
        model = compile_document(document, inventory)
        if (model.status != "GENERATED_NOT_RUN"
                or "EthernetHub" not in model.ned_source
                or "ethg[1]" not in model.ned_source
                or model.ned_source.count(" <--> Eth100M <--> ") != 2
                or "PingApp" not in model.ini_source
                or "addStaticRoutes = false" not in model.ini_source):
            raise RuntimeError(identity + ": source-owned physical hub was not preserved")
        report = _verified_case(
            identity, document, ppp_expectations(missing_route=unreachable),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        reports.append(report)
        print(json.dumps({"id": identity, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True),
              flush=True)

    if len({r["commitSha"] for r in reports}) != 1:
        raise RuntimeError("hub cases did not use one exact source revision")
    if len({r["seed"] for r in reports}) != 1:
        raise RuntimeError("hub cases did not preserve the source seed")
    if not all(r["workingTreeClean"] for r in reports):
        raise RuntimeError("native hub proof had dirty source checkout")
    suite = {
        "schemaVersion": 1,
        "suite": "v3-ethernet-hub-physical-adapter",
        "status": "PASS",
        "cases": len(reports),
        "commitSha": reports[0]["commitSha"],
        "scope": ("EthernetHub source-reviewed ethg[] two-port physical layer; "
                  "positive real ICMP reception and negative authored IPv4 "
                  "unreachable behavior; no claim of general collision fidelity"),
        "results": reports,
    }
    (output / "suite-report.json").write_text(
        json.dumps(suite, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": suite["status"], "cases": suite["cases"],
                      "commitSha": suite["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
