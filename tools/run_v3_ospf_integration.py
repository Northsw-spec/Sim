#!/usr/bin/env python3
"""Real pinned INET OSPFv2 v3-typed scenario and independent evidence replay.

Source compilation and observed packet behavior are distinct acceptance gates.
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
from tools.typed_v3_ospf_fixture import typed_ospf_document, nested_typed_ospf_document  # noqa: E402
from tools.typed_v3_ospf_negative_fixture import typed_ospf_area_mismatch_document  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT/"capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    document = validate_document(typed_ospf_document(), inventory)
    generated = compile_document(document, inventory)
    if "OSPFASConfig" not in generated.ini_source:
        raise RuntimeError("no typed OSPF configuration was compiled")
    document_path = output / "typed-ospf.document.json"
    expectations_path = output / "typed-ospf.expectations.json"
    document_path.write_text(json.dumps(document, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    expectations_path.write_bytes((ROOT/"tests/fixtures/g3/ospfv2-path.expected.json").read_bytes())
    run_root = output / "runtime"
    run_root.mkdir(exist_ok=True)
    run = subprocess.run([
        sys.executable, str(ROOT/"tools/run_scenario.py"), str(document_path), str(expectations_path),
        "--engine-root", str(args.engine_root.resolve()), "--inventory", str(args.inventory.resolve()),
        "--output", str(run_root), "--timeout", str(args.timeout),
    ], cwd=ROOT, capture_output=True, text=True, timeout=args.timeout+100)
    manifests = sorted(run_root.glob("scenario-*/manifest.json"))
    if len(manifests)!=1:
        raise RuntimeError("OSPF scenario did not produce exactly one evidence manifest: "+run.stderr[-3000:])
    manifest_path=manifests[0]
    manifest=json.loads(manifest_path.read_text(encoding="utf-8"))
    if run.returncode!=0 or manifest.get("status")!="CUSTOM_ASSERTIONS_PASSED":
        raise RuntimeError("actual OSPF engine scenario failed: "+str(manifest.get("status"))+
                           "\n"+run.stderr[-3000:]+"\n"+run.stdout[-3000:])
    replay = subprocess.run([
        sys.executable,str(ROOT/"tools/verify_evidence.py"),str(manifest_path),
        "--inventory",str(args.inventory.resolve()),"--engine-root",str(args.engine_root.resolve()),
    ],cwd=ROOT,capture_output=True,text=True,timeout=args.timeout+70)
    if replay.returncode:
        raise RuntimeError("independent OSPF raw evidence replay failed: "+replay.stderr[-3000:])
    verification=json.loads(replay.stdout)
    if verification.get("verified") is not True or verification.get("commitSha")!=manifest["commitSha"]:
        raise RuntimeError("OSPF evidence replay provenance mismatch")

    # A legitimate multiarea topology must also demonstrate observed
    # non-convergence when an OSPF adjacency crosses incompatible areas.
    negative = validate_document(typed_ospf_area_mismatch_document(), inventory)
    if (negative["elements"] != document["elements"]
            or negative["relations"] != document["relations"]
            or negative["simulation"] != document["simulation"]):
        raise RuntimeError("OSPF area-mismatch control changed physical topology or simulation seed")
    negative_ini = compile_document(negative, inventory).ini_source
    if "0.0.0.1" not in negative_ini:
        raise RuntimeError("OSPF area-mismatch control did not compile explicit secondary area")
    negative_doc_path = output / "typed-ospf-area-mismatch.document.json"
    negative_expect_path = output / "typed-ospf-area-mismatch.expectations.json"
    negative_doc_path.write_text(json.dumps(negative, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    negative_expect_path.write_bytes((ROOT / "tests/fixtures/g3/ospfv2-area-mismatch.expected.json").read_bytes())
    negative_run_root = output / "negative-runtime"
    negative_run_root.mkdir(exist_ok=True)
    negative_run = subprocess.run([
        sys.executable, str(ROOT / "tools/run_scenario.py"), str(negative_doc_path), str(negative_expect_path),
        "--engine-root", str(args.engine_root.resolve()), "--inventory", str(args.inventory.resolve()),
        "--output", str(negative_run_root), "--timeout", str(args.timeout),
    ], cwd=ROOT, capture_output=True, text=True, timeout=args.timeout + 100)
    negative_manifests = sorted(negative_run_root.glob("scenario-*/manifest.json"))
    if len(negative_manifests) != 1:
        raise RuntimeError("OSPF negative control did not produce exactly one raw evidence manifest: "
                           + negative_run.stderr[-3000:])
    negative_path = negative_manifests[0]
    negative_manifest = json.loads(negative_path.read_text(encoding="utf-8"))
    # Here CUSTOM_ASSERTIONS_PASSED means actual recorded loss and no-route
    # observations match a negative rubric; it does not mean delivery worked.
    if negative_run.returncode != 0 or negative_manifest.get("status") != "CUSTOM_ASSERTIONS_PASSED":
        raise RuntimeError("OSPF multiarea negative-control observations do not match rubric: "
                           + str(negative_manifest.get("status")) + "\n"
                           + negative_run.stderr[-3000:] + "\n" + negative_run.stdout[-3000:])
    negative_replay = subprocess.run([
        sys.executable, str(ROOT / "tools/verify_evidence.py"), str(negative_path),
        "--inventory", str(args.inventory.resolve()), "--engine-root", str(args.engine_root.resolve()),
    ], cwd=ROOT, capture_output=True, text=True, timeout=args.timeout + 70)
    if negative_replay.returncode:
        raise RuntimeError("OSPF negative raw evidence replay failed: " + negative_replay.stderr[-3000:])
    negative_verification = json.loads(negative_replay.stdout)
    if (negative_verification.get("verified") is not True
            or negative_verification.get("commitSha") != manifest["commitSha"]
            or negative_manifest.get("seed") != manifest["seed"]):
        raise RuntimeError("OSPF negative-control replay, seed or source-commit mismatch")
    # New real-engine positive: the SAME OSPF/IP/cable facts are placed
    # inside two genuine generated NED compound scopes. The XML Router
    # name MUST resolve its complete runtime module path, not a local
    # R1/R2 leaf name that could target a different pod.
    nested = validate_document(nested_typed_ospf_document(), inventory)
    if (nested["facts"] != document["facts"]
            or nested["relations"] != document["relations"]
            or nested["simulation"] != document["simulation"]):
        raise RuntimeError("nested OSPF altered protocol facts, cables or simulation seed")
    nested_model = compile_document(nested, inventory)
    for router_id in ("router-a", "router-b"):
        full_path = nested_model.module_names[router_id]
        if (full_path.count(".") != 2 or full_path not in nested_model.ini_source):
            raise RuntimeError("nested OSPF XML lacks exact scoped NED router path")
    nested_doc_path = output / "typed-ospf-nested.document.json"
    nested_expect_path = output / "typed-ospf-nested.expectations.json"
    nested_doc_path.write_text(json.dumps(nested, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
    nested_expect_path.write_bytes(
        (ROOT / "tests/fixtures/g3/ospfv2-path.expected.json").read_bytes())
    nested_run_root = output / "nested-runtime"
    nested_run_root.mkdir(exist_ok=True)
    nested_run = subprocess.run([
        sys.executable, str(ROOT / "tools/run_scenario.py"),
        str(nested_doc_path), str(nested_expect_path),
        "--engine-root", str(args.engine_root.resolve()),
        "--inventory", str(args.inventory.resolve()),
        "--output", str(nested_run_root), "--timeout", str(args.timeout),
    ], cwd=ROOT, capture_output=True, text=True, timeout=args.timeout + 100)
    nested_manifests = sorted(nested_run_root.glob("scenario-*/manifest.json"))
    if len(nested_manifests) != 1:
        raise RuntimeError("nested OSPF failed to produce exactly one raw manifest: "
                           + nested_run.stderr[-3000:])
    nested_path = nested_manifests[0]
    nested_manifest = json.loads(nested_path.read_text(encoding="utf-8"))
    if nested_run.returncode or nested_manifest.get("status") != "CUSTOM_ASSERTIONS_PASSED":
        raise RuntimeError("actual nested OSPF engine scenario failed: "
                           + str(nested_manifest.get("status")) + "\n"
                           + nested_run.stderr[-3000:] + "\n" + nested_run.stdout[-3000:])
    nested_replay = subprocess.run([
        sys.executable, str(ROOT / "tools/verify_evidence.py"), str(nested_path),
        "--inventory", str(args.inventory.resolve()),
        "--engine-root", str(args.engine_root.resolve()),
    ], cwd=ROOT, capture_output=True, text=True, timeout=args.timeout + 70)
    if nested_replay.returncode:
        raise RuntimeError("independent nested OSPF evidence replay failed: "
                           + nested_replay.stderr[-3000:])
    nested_verification = json.loads(nested_replay.stdout)
    if (nested_verification.get("verified") is not True
            or nested_verification.get("commitSha") != manifest["commitSha"]
            or nested_manifest.get("seed") != manifest["seed"]):
        raise RuntimeError("nested OSPF replay, seed or source-commit mismatch")
    nested_report = {
        "documentId": nested["id"],
        "status": nested_manifest["status"],
        "actualRuntimeRouterPaths": {
            router_id: nested_model.module_names[router_id]
            for router_id in ("router-a", "router-b")
        },
        "assertions": nested_manifest["assertions"],
        "independentReplay": nested_verification,
        "manifestSha256": hashlib.sha256(nested_path.read_bytes()).hexdigest(),
        "rawFilesSha256": nested_manifest["rawFilesSha256"],
        "groupedOspfNodePathsVerifiedByRealEngine": True,
    }
    negative_report = {
        "documentId": negative["id"], "status": negative_manifest["status"],
        "assertions": negative_manifest["assertions"],
        "independentReplay": negative_verification,
        "manifestSha256": hashlib.sha256(negative_path.read_bytes()).hexdigest(),
        "rawFilesSha256": negative_manifest["rawFilesSha256"],
    }
    report={
        "status":"PASS","suite":"v3-ospfv2-typed-inet-real-engine",
        "cases":3,
        "commitSha":manifest["commitSha"],"seed":manifest["seed"],
        "documentId":document["id"],"assertions":manifest["assertions"],
        "negativeControl":negative_report,
        "nestedPositive":nested_report,
        "independentReplay":verification,
        "manifestSha256":hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "rawFilesSha256":manifest["rawFilesSha256"],
    }
    (output/"suite-report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",
                                            encoding="utf-8")
    print(json.dumps({"status":"PASS","cases":3,"commitSha":manifest["commitSha"],
                      "report":str(output/"suite-report.json")},sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
