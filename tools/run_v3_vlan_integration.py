#!/usr/bin/env python3
"""Real INET 4.7.0 typed VLAN policy experiment with independent raw-evidence replay."""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0,str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from tools.typed_v3_vlan_fixture import typed_vlan_document  # noqa: E402


def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root",type=Path,required=True)
    parser.add_argument("--inventory",type=Path,default=ROOT/"capabilities/inet-4.7.0.json")
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--timeout",type=int,default=45)
    args=parser.parse_args()
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=True)
    inventory=json.loads(args.inventory.read_text(encoding="utf-8"))
    document=validate_document(typed_vlan_document(),inventory)
    generated=compile_document(document,inventory)
    if "VlanPolicyLayer" not in generated.ini_source or "mappedVlanIds" not in generated.ini_source:
        raise RuntimeError("no explicit VLAN INET-policy was rendered")
    doc_path=output/"typed-vlan.document.json"
    expectations_path=output/"typed-vlan.expectations.json"
    doc_path.write_text(json.dumps(document,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    expectations_path.write_bytes((ROOT/"tests/fixtures/g3/vlan-two-switch.expected.json").read_bytes())
    run_root=output/"runtime"
    run_root.mkdir(exist_ok=True)
    completed=subprocess.run([
        sys.executable,str(ROOT/"tools/run_scenario.py"),str(doc_path),str(expectations_path),
        "--engine-root",str(args.engine_root.resolve()),"--inventory",str(args.inventory.resolve()),
        "--output",str(run_root),"--timeout",str(args.timeout),
    ],cwd=ROOT,text=True,capture_output=True,timeout=args.timeout+90)
    manifests=sorted(run_root.glob("scenario-*/manifest.json"))
    if len(manifests)!=1:
        raise RuntimeError("VLAN policy scenario did not yield one evidence manifest: "+
                           completed.stderr[-3000:])
    path=manifests[0]
    manifest=json.loads(path.read_text(encoding="utf-8"))
    if completed.returncode or manifest.get("status")!="CUSTOM_ASSERTIONS_PASSED":
        raise RuntimeError("real two-switch VLAN policy transfer failed: "+
                           str(manifest.get("status"))+"\n"+completed.stderr[-3000:]+
                           "\n"+completed.stdout[-3000:])
    replay=subprocess.run([
        sys.executable,str(ROOT/"tools/verify_evidence.py"),str(path),
        "--inventory",str(args.inventory.resolve()),"--engine-root",str(args.engine_root.resolve()),
    ],cwd=ROOT,text=True,capture_output=True,timeout=args.timeout+45)
    if replay.returncode:
        raise RuntimeError("VLAN evidence replay failed: "+replay.stderr[-3000:])
    verified=json.loads(replay.stdout)
    if verified.get("verified") is not True or verified.get("commitSha")!=manifest["commitSha"]:
        raise RuntimeError("VLAN replay provenance mismatch")
    report={"schemaVersion":1,"suite":"typed-v3-vlan-policy-tcp-transfer",
            "status":"PASS","commitSha":manifest["commitSha"],"seed":manifest["seed"],
            "documentId":document["id"],"assertions":manifest["assertions"],
            "independentReplay":verified,
            "manifestSha256":hashlib.sha256(path.read_bytes()).hexdigest(),
            "rawFilesSha256":manifest["rawFilesSha256"]}
    (output/"suite-report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",
                                            encoding="utf-8")
    print(json.dumps({"status":"PASS","cases":1,"commitSha":manifest["commitSha"],
                      "report":str(output/"suite-report.json")},sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
