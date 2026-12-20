#!/usr/bin/env python3
"""Real typed TCP session/echo across explicit INET VLAN policy and negative tag.

No TCP transport is implemented here. Requires actual pinned OMNeT++/INET
scalars and independent replay of source+engine hashes for each run.
"""
from __future__ import annotations

import argparse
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
    if len({r["commitSha"] for r in reports})!=1 or len({r["seed"] for r in reports})!=1:
        raise RuntimeError("TCP positive/negative controls changed commit or seed")
    if not all(r["workingTreeClean"] for r in reports):
        raise RuntimeError("TCP engine source was dirty")
    suite={
        "schemaVersion":1,"suite":"v3-native-inet-tcp-vlan",
        "status":"PASS","cases":len(reports),
        "commitSha":reports[0]["commitSha"],
        "scope":"TCP source+echo listener and explicit VLAN policy, positive and bad 802.1Q tag",
        "results":reports,
    }
    (output/"suite-report.json").write_text(json.dumps(suite,indent=2,sort_keys=True)+"\n",
                                            encoding="utf-8")
    print(json.dumps({"status":"PASS","cases":len(reports),
                      "commitSha":reports[0]["commitSha"]},sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
