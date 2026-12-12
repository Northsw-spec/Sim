#!/usr/bin/env python3
"""Real pinned INET RSTP ring, compiled observer and independent evidence replay.

Source-level successful compilation is never counted as STP correctness.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from tools.run_engine_matrix import _build_extension  # noqa: E402
from tools.typed_v3_stp_fixture import typed_stp_document  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT/"capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=True)
    inventory=json.loads(args.inventory.read_text(encoding="utf-8"))
    document=validate_document(typed_stp_document(),inventory)
    generated=compile_document(document,inventory)
    if generated.ned_source.count("spanningTreeProtocol = \"Rstp\";")!=3:
        raise RuntimeError("three explicit RSTP switches were not compiled")
    doc_path=output/"typed-rstp.document.json"
    expectation_path=output/"typed-rstp.expectations.json"
    doc_path.write_text(json.dumps(document,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    expectation_path.write_bytes((ROOT/"tests/fixtures/g3/rstp-ring.expected.json").read_bytes())
    extension=_build_extension(args.engine_root.resolve(),output/"extensions",min(150,args.timeout+80))
    run_root=output/"runtime"
    run_root.mkdir(exist_ok=True)
    result=subprocess.run([
        sys.executable,str(ROOT/"tools/run_scenario.py"),str(doc_path),str(expectation_path),
        "--engine-root",str(args.engine_root.resolve()),
        "--inventory",str(args.inventory.resolve()),
        "--extensions",str(extension),"--output",str(run_root),
        "--timeout",str(args.timeout),
    ],cwd=ROOT,text=True,capture_output=True,timeout=args.timeout+100)
    manifests=sorted(run_root.glob("scenario-*/manifest.json"))
    if len(manifests)!=1:
        raise RuntimeError("RSTP scenario did not yield one evidence manifest: "+result.stderr[-3000:])
    path=manifests[0]
    manifest=json.loads(path.read_text(encoding="utf-8"))
    if result.returncode or manifest.get("status")!="CUSTOM_ASSERTIONS_PASSED":
        raise RuntimeError("real RSTP observer assertions failed: "+str(manifest.get("status"))+
                           "\n"+result.stderr[-3000:]+"\n"+result.stdout[-3000:])
    replay=subprocess.run([
        sys.executable,str(ROOT/"tools/verify_evidence.py"),str(path),
        "--inventory",str(args.inventory.resolve()),"--engine-root",str(args.engine_root.resolve()),
    ],cwd=ROOT,text=True,capture_output=True,timeout=args.timeout+70)
    if replay.returncode:
        raise RuntimeError("RSTP evidence replay failed: "+replay.stderr[-3000:])
    proof=json.loads(replay.stdout)
    if proof.get("verified") is not True or proof.get("commitSha")!=manifest["commitSha"]:
        raise RuntimeError("RSTP replay did not independently verify the same commit")
    report={"schemaVersion":1,"suite":"typed-v3-rstp-ring","status":"PASS",
            "commitSha":manifest["commitSha"],"seed":manifest["seed"],
            "documentId":document["id"],"assertions":manifest["assertions"],
            "independentReplay":proof,
            "manifestSha256":hashlib.sha256(path.read_bytes()).hexdigest(),
            "rawFilesSha256":manifest["rawFilesSha256"]}
    (output/"suite-report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",
                                            encoding="utf-8")
    print(json.dumps({"status":"PASS","cases":1,"commitSha":manifest["commitSha"],
                      "report":str(output/"suite-report.json")},sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
