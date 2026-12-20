#!/usr/bin/env python3
"""Run native IPv4 UDP egress ACL discard, bypass and no-policy controls."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.domain import validate_document  # noqa: E402
from sim.pcap_ipv4_acl import verify_ipv4_egress_acl  # noqa: E402
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_acl_fixture import ipv4_acl_document  # noqa: E402

CASES = {"deny": "acl-udp-deny", "permit": "acl-udp-permit", "no-policy": "acl-udp-no-policy"}


def expectations(case):
    values = [
        ("client", "app[1]", "packetSent:count", ">=", 1),
        ("client", "app[1]", "packetReceived:count", "=" if case == "deny" else ">=",
         0 if case == "deny" else 1),
        ("server", "app[0]", "echoedPk:count", "=" if case == "deny" else ">=",
         0 if case == "deny" else 1),
    ]
    if case != "no-policy":
        values.append(("router", "ipv4.ipsec",
                       "outDrop:count" if case == "deny" else "outBypass:count", ">", 0))
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": m, "moduleSuffix": s, "scalar": n, "operator": op, "value": v}
        for m, s, n, op, v in values]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path = ROOT / "capabilities/inet-4.7.0.json"
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    results = []
    for case, label in CASES.items():
        document = validate_document(ipv4_acl_document(case), inventory)
        result = _verified_case(label, document, expectations(case), output=output,
            engine_root=args.engine_root.resolve(), inventory_path=inventory_path,
            timeout=args.timeout, record_eventlog=True, record_pcap=True)
        manifests = sorted((output / label).glob("scenario-*/manifest.json"))
        if len(manifests) != 1:
            raise RuntimeError("ACL proof requires one native manifest per case")
        manifest = json.loads(manifests[0].read_text(encoding="utf-8"))
        result["aclObservations"] = verify_ipv4_egress_acl(
            manifests[0].parent, manifest, document, case=case)
        results.append(result)
    if (len({r["commitSha"] for r in results}) != 1 or len({r["seed"] for r in results}) != 1
            or not all(r["workingTreeClean"] for r in results)):
        raise RuntimeError("ACL controls require one clean source revision and seed")
    report = {"schemaVersion": 1, "suite": "v3-native-inet-ipv4-egress-acl",
              "status": "PASS", "cases": len(results), "commitSha": results[0]["commitSha"],
              "results": results}
    (output / "suite-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                             encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("status", "cases", "commitSha")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
