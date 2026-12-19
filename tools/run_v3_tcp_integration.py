#!/usr/bin/env python3
"""Real typed TCP and SCTP session/echo across explicit INET VLAN policy and negative tag.

No TCP transport is implemented here. Requires actual pinned OMNeT++/INET
scalars and independent replay of source+engine hashes for each run.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0,str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_tcp_fixture import typed_tcp_vlan_document  # noqa: E402


def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root",type=Path,required=True)
    parser.add_argument("--inventory",type=Path,default=ROOT/"capabilities/inet-4.7.0.json")
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--timeout",type=int,default=55)
    args=parser.parse_args()
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=True)
    inventory_path,engine_root=args.inventory.resolve(),args.engine_root.resolve()
    inventory=json.loads(inventory_path.read_text(encoding="utf-8"))
    cases=(
        ("tcp-vlan-positive",False,"vlan-two-switch.expected.json"),
        ("tcp-vlan-bad-tag",True,"vlan-two-switch-bad-tag.expected.json"),
    )
    reports=[]
    for label,bad_tag,rubric in cases:
        doc=validate_document(typed_tcp_vlan_document(bad_tag=bad_tag),inventory)
        generated=compile_document(doc,inventory)
        if any(missing not in generated.ini_source for missing in
               ('= "TcpSessionApp"','= "TcpEchoApp"', "VlanPolicyLayer",
                ".app[0].sendBytes = 1048576B")):
            raise RuntimeError(label+": missing typed TCP or VLAN INET config")
        expected=json.loads((ROOT/"tests/fixtures/g3"/rubric).read_text(encoding="utf-8"))
        report=_verified_case(label,doc,expected,output=output,
                              engine_root=engine_root,inventory_path=inventory_path,
                              timeout=args.timeout)
        reports.append(report)
        print(json.dumps({"id":label,"status":report["status"],
                          "commitSha":report["commitSha"]},sort_keys=True),flush=True)
    # Reuse the same physical topology and tagged return path, replacing
    # only the transport applications with the editable SCTP example.
    sample = json.loads((ROOT / "examples/sctp-echo.json").read_text(encoding="utf-8"))
    for bad_tag in (False, True):
        label = "sctp-vlan-bad-tag" if bad_tag else "sctp-vlan-positive"
        doc = typed_tcp_vlan_document(bad_tag=bad_tag)
        doc["id"] = "typed-v3-" + label
        doc["simulation"]["simTimeLimit"] = sample["simulation"]["simTimeLimit"]
        doc["facts"] = [f for f in doc["facts"] if f["kind"] not in
                        {"network.traffic.tcp-session", "network.service.tcp-echo"}]
        for fact in sample["facts"]:
            if fact["kind"] in {"network.traffic.sctp-association", "network.service.sctp-echo"}:
                doc["facts"].append(deepcopy(fact))
        client = next(f for f in doc["facts"] if f["kind"] == "network.traffic.sctp-association")
        client["data"]["destinationAddress"] = "10.42.0.2"
        doc["facts"].append({
            "id": "arp-host-a", "kind": "network.ipv4.arp", "kindVersion": 1,
            "ownerId": "host-a", "references": [],
            "data": {"retryCount": 3, "retrySeconds": 1, "cacheSeconds": 120, "proxyArp": False},
        })
        doc = validate_document(doc, inventory)
        # Native application counters, not configured message totals, must
        # show the round trip or its absence on the mismatched VLAN.
        expected = {"schemaVersion": 1, "assertions": [
            {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": signal,
             "operator": "=", "value": 0 if bad_tag else 12}
            for signal in ("packetSent:count", "packetReceived:count")
        ]}
        if not bad_tag:
            expected["assertions"].append({
                "moduleId": "host-b", "moduleSuffix": "app[0]", "scalar": "bytes rcvd",
                "operator": "=", "value": 6144,
            })
        report = _verified_case(label, doc, expected, output=output, engine_root=engine_root,
                                inventory_path=inventory_path, timeout=args.timeout)
        reports.append(report)
        print(json.dumps({"id": label, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)
    if len({r["commitSha"] for r in reports})!=1 or len({r["seed"] for r in reports})!=1:
        raise RuntimeError("TCP positive/negative controls changed commit or seed")
    if not all(r["workingTreeClean"] for r in reports):
        raise RuntimeError("TCP engine source was dirty")
    suite={
        "schemaVersion":1,"suite":"v3-native-inet-tcp-vlan",
        "status":"PASS","cases":len(reports),
        "commitSha":reports[0]["commitSha"],
        "scope":"TCP and SCTP source+echo listeners and explicit VLAN policy, positive and bad 802.1Q tag",
        "results":reports,
    }
    (output/"suite-report.json").write_text(json.dumps(suite,indent=2,sort_keys=True)+"\n",
                                            encoding="utf-8")
    print(json.dumps({"status":"PASS","cases":len(reports),
                      "commitSha":reports[0]["commitSha"]},sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
