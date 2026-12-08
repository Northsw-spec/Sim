#!/usr/bin/env python3
"""Real pinned INET 4.7.0 ad-hoc 802.11 distance falsification.

This is an upstream NED/INI experiment with source-authored overrides,
NOT a registered product WLAN adapter, AP association proof, or mock.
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
from tools.typed_v3_wireless_fixture import (  # noqa: E402
    adhoc_document, adhoc_expectations,
    typed_adhoc_ping_document, typed_adhoc_ping_expectations,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path, engine_root = args.inventory.resolve(), args.engine_root.resolve()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))

    reports = []
    for label, distant in (
        ("wireless-adhoc-near-positive", False),
        ("wireless-adhoc-far-negative", True),
    ):
        document = validate_document(adhoc_document(distant=distant), inventory)
        model = compile_document(document, inventory)
        if (model.status != "GENERATED_NOT_RUN"
                or model.ned_source.count("AdhocHost") != 3
                or model.ned_source.count("Ieee80211ScalarRadioMedium") != 2
                or model.ned_source.count('@display("p=') != 2
                or "    connections:" in model.ned_source):
            raise RuntimeError(label + ": NED topology lacks explicit radio or invented a cable")
        report = _verified_case(
            label, document, adhoc_expectations(distant=distant),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        reports.append(report)
        print(json.dumps({"id": label, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Separate product-relevant typed IPv4 and PingApp proof, NOT a mock:
    # wlanIndex=0 is a logical INET interface; no radioIn gate or physical wire.
    for label, distant in (
        ("wireless-typed-icmp-near-positive", False),
        ("wireless-typed-icmp-far-negative", True),
    ):
        document = validate_document(
            typed_adhoc_ping_document(distant=distant), inventory)
        model = compile_document(document, inventory)
        if (model.status != "GENERATED_NOT_RUN"
                or model.ned_source.count("AdhocHost") != 3
                or model.ned_source.count('@display("p=') != 2
                or "    connections:" in model.ned_source
                or "radioIn[1]" in model.ned_source
                or "wlan0" not in model.ini_source
                or "PingApp" not in model.ini_source):
            raise RuntimeError(label + ": typed WLAN IPv4/ICMP projection is not source faithful")
        report = _verified_case(
            label, document, typed_adhoc_ping_expectations(distant=distant),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        reports.append(report)
        print(json.dumps({"id": label, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    if len({r["commitSha"] for r in reports}) != 1 or len({r["seed"] for r in reports}) != 1:
        raise RuntimeError("radio matrix source or PRNG seed was not matched")
    if not all(r["workingTreeClean"] for r in reports):
        raise RuntimeError("radio result had a dirty source checkout")
    result = {
        "schemaVersion": 1,
        "suite": "v3-actual-inet-80211-adhoc-research",
        "status": "PASS", "cases": len(reports),
        "commitSha": reports[0]["commitSha"],
        "claim": "native INET ad-hoc UDP radio controls plus typed wlan0 manual IPv4 and PingApp counters, all raw-replayed; not AP association or general WLAN fidelity",
        "results": reports,
    }
    (output / "suite-report.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "cases": result["cases"],
                      "commitSha": result["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
