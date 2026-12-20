#!/usr/bin/env python3
"""Run bounded IPv6 OSPFv3 forwarding and area-mismatch proof on pinned INET."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from sim.pcap_ospfv3 import verify_ospfv3_observations  # noqa: E402
from tools.run_v3_ipv4_integration import _expectations  # noqa: E402
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_ospfv3_fixture import ospfv3_document  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory = ROOT / "capabilities/inet-4.7.0.json"
    inventory_data = json.loads(inventory.read_text(encoding="utf-8"))
    reports = []

    for label, area_mismatch, reachable in (
        ("typed-v3-ospfv3-route", False, True),
        ("typed-v3-ospfv3-area-mismatch", True, False),
    ):
        document = validate_document(ospfv3_document(area_mismatch=area_mismatch),
                                     inventory_data)
        compiled = compile_document(document, inventory_data)
        if "ospf.ospfv3Splitter.ospfv3RoutingConfig" not in compiled.ini_source:
            raise RuntimeError("typed OSPFv3 process configuration was not compiled")
        result = _verified_case(
            label, document, _expectations("host-a", reachable), output=output,
            engine_root=args.engine_root.resolve(), inventory_path=inventory,
            timeout=args.timeout, record_eventlog=True, record_pcap=True,
        )
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        result["ospfv3Observations"] = verify_ospfv3_observations(
            manifest_path.parent, manifest, document, reachable,
        )
        reports.append(result)

    if (len({item["commitSha"] for item in reports}) != 1
            or len({item["seed"] for item in reports}) != 1
            or not all(item["workingTreeClean"] for item in reports)):
        raise RuntimeError("OSPFv3 positive and area-mismatch cases require one clean source revision and seed")
    report = {
        "schemaVersion": 1,
        "suite": "v3-native-inet-ospfv3",
        "status": "PASS",
        "cases": len(reports),
        "commitSha": reports[0]["commitSha"],
        "scope": "Two INET 4.7.0 OSPFv3 routers, IPv6/64 host links, OSPF-derived forwarding and an explicit area-mismatch control",
        "results": reports,
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("status", "cases", "commitSha")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
