#!/usr/bin/env python3
"""Run bounded static IPv4 UDP address-map and no-map controls on pinned INET."""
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
from sim.pcap_ipv4_nat import verify_ipv4_static_udp_nat  # noqa: E402
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_nat_fixture import (  # noqa: E402
    ipv4_nat_document, nat_observation_contract,
)


def expectations(*, translation_enabled: bool) -> dict:
    values = [
        ("inside-client", "app[0]", "packetSent:count", ">=", 1),
        ("inside-client", "app[0]", "packetReceived:count",
         ">=" if translation_enabled else "=", 1 if translation_enabled else 0),
        ("echo-server", "app[0]", "echoedPk:count", ">=", 1),
    ]
    if not translation_enabled:
        values.append(("upstream-router", "ipv4.ip", "packetDropNoRouteFound:count", ">", 0))
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": module, "moduleSuffix": suffix, "scalar": scalar,
         "operator": operator, "value": value}
        for module, suffix, scalar, operator, value in values
    ]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    engine_root = args.engine_root.resolve()
    inventory_path = ROOT / "capabilities/inet-4.7.0.json"
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))

    results: list[dict] = []
    for label, enabled in (
        ("nat-static-udp-positive", True),
        ("nat-static-udp-no-translation", False),
    ):
        document = validate_document(
            ipv4_nat_document(translation_enabled=enabled), inventory,
        )
        compiled = compile_document(document, inventory)
        has_nat_config = "ipv4.natTable.config" in compiled.ini_source
        if has_nat_config is not enabled:
            raise RuntimeError(label + ": typed source and native NAT configuration disagree")
        if enabled and any(marker not in compiled.ini_source for marker in (
                'type=\\"prerouting\\"', 'type=\\"postrouting\\"',
                "has(udp)", "203.0.113.1", "10.40.0.2")):
            raise RuntimeError(label + ": bounded UDP address translation XML is incomplete")

        result = _verified_case(
            label, document, expectations(translation_enabled=enabled),
            output=output, engine_root=engine_root, inventory_path=inventory_path,
            timeout=args.timeout, record_eventlog=True, record_pcap=True,
        )
        manifests = sorted((output / label).glob("scenario-*/manifest.json"))
        if len(manifests) != 1:
            raise RuntimeError(label + ": native run did not produce one evidence manifest")
        raw_manifest = json.loads(manifests[0].read_text(encoding="utf-8"))
        result["natObservations"] = verify_ipv4_static_udp_nat(
            manifests[0].parent, raw_manifest, document,
            nat_observation_contract(), translation_enabled=enabled,
        )
        results.append(result)

    if (len({item["commitSha"] for item in results}) != 1
            or len({item["seed"] for item in results}) != 1
            or not all(item["workingTreeClean"] for item in results)):
        raise RuntimeError("IPv4 static NAT controls require one clean source revision and seed")
    report = {
        "schemaVersion": 1,
        "suite": "v3-native-inet-ipv4-static-udp-nat",
        "status": "PASS",
        "cases": len(results),
        "commitSha": results[0]["commitSha"],
        "scope": "One explicit inside host, one INET Router, one static UDP IPv4 address map, and a matched no-map control",
        "results": results,
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    print(json.dumps({key: report[key] for key in ("status", "cases", "commitSha")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
