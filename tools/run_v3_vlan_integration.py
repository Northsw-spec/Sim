#!/usr/bin/env python3
"""Real INET 4.7.0 typed VLAN policy product acceptance with independent raw-evidence replay."""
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
from tools.typed_v3_vlan_fixture import typed_vlan_document, typed_vlan_bad_tag_document  # noqa: E402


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

    # The egress VLAN tag is deliberately 81 while the downstream bridge
    # accepts 42. A passed negative rubric must be backed by actual drops.
    negative = validate_document(typed_vlan_bad_tag_document(), inventory)
    if (negative["elements"] != document["elements"]
            or negative["relations"] != document["relations"]
            or negative["simulation"] != document["simulation"]):
        raise RuntimeError("VLAN bad-tag control changed physical topology or seed")
    negative_ini = compile_document(negative, inventory).ini_source
    if "81" not in negative_ini:
        raise RuntimeError("VLAN bad-tag control was not emitted to INET configuration")
    neg_doc_path = output / "typed-vlan-bad-tag.document.json"
    neg_exp_path = output / "typed-vlan-bad-tag.expectations.json"
    neg_doc_path.write_text(json.dumps(negative, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    neg_exp_path.write_bytes((ROOT / "tests/fixtures/g3/vlan-two-switch-bad-tag.expected.json").read_bytes())
    negative_root = output / "negative-runtime"
    negative_root.mkdir(exist_ok=True)
    negative_run = subprocess.run([
        sys.executable, str(ROOT / "tools/run_scenario.py"), str(neg_doc_path), str(neg_exp_path),
        "--engine-root", str(args.engine_root.resolve()), "--inventory", str(args.inventory.resolve()),
        "--output", str(negative_root), "--timeout", str(args.timeout),
    ], cwd=ROOT, capture_output=True, text=True, timeout=args.timeout + 90)
    negative_manifests = sorted(negative_root.glob("scenario-*/manifest.json"))
    if len(negative_manifests) != 1:
        raise RuntimeError("VLAN bad-tag control did not produce one evidence manifest: "
                           + negative_run.stderr[-3000:])
    neg_path = negative_manifests[0]
    neg_manifest = json.loads(neg_path.read_text(encoding="utf-8"))
    if negative_run.returncode != 0 or neg_manifest.get("status") != "CUSTOM_ASSERTIONS_PASSED":
        raise RuntimeError("VLAN bad-tag dropped-packet rubric not observed: "
                           + str(neg_manifest.get("status")) + "\n"
                           + negative_run.stderr[-3000:] + "\n" + negative_run.stdout[-3000:])
    neg_replay = subprocess.run([
        sys.executable, str(ROOT / "tools/verify_evidence.py"), str(neg_path),
        "--inventory", str(args.inventory.resolve()), "--engine-root", str(args.engine_root.resolve()),
    ], cwd=ROOT, capture_output=True, text=True, timeout=args.timeout + 45)
    if neg_replay.returncode:
        raise RuntimeError("VLAN bad-tag evidence replay failed: " + neg_replay.stderr[-3000:])
    neg_verified = json.loads(neg_replay.stdout)
    if (neg_verified.get("verified") is not True
            or neg_verified.get("commitSha") != manifest["commitSha"]
            or neg_manifest.get("seed") != manifest["seed"]):
        raise RuntimeError("VLAN bad-tag negative replay provenance mismatch")
    neg_report = {
        "documentId": negative["id"], "status": neg_manifest["status"],
        "assertions": neg_manifest["assertions"], "independentReplay": neg_verified,
        "manifestSha256": hashlib.sha256(neg_path.read_bytes()).hexdigest(),
        "rawFilesSha256": neg_manifest["rawFilesSha256"],
    }
    report={"schemaVersion":1,"suite":"typed-v3-vlan-policy-tcp-transfer",
            "status":"PASS","commitSha":manifest["commitSha"],"seed":manifest["seed"],
            "documentId":document["id"],"assertions":manifest["assertions"],
            "negativeControl":neg_report,
            "independentReplay":verified,
            "manifestSha256":hashlib.sha256(path.read_bytes()).hexdigest(),
            "rawFilesSha256":manifest["rawFilesSha256"]}
    (output/"suite-report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",
                                            encoding="utf-8")
    print(json.dumps({"status":"PASS","cases":2,"commitSha":manifest["commitSha"],
                      "report":str(output/"suite-report.json")},sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
