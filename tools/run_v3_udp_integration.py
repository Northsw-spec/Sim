#!/usr/bin/env python3
"""Real pinned INET UDP client/server + IPv4 + OSPF conformance probes.

Runs original independently observed G3 UDP scalar rubrics, but uses only
versioned v3 source/server facts (no legacy raw app INI configurations).
"""
from __future__ import annotations

import argparse
import json
import sys
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_udp_fixture import typed_udp_echo_document  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=55)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path, engine_root = args.inventory.resolve(), args.engine_root.resolve()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))

    cases = (
        ("udp-ospf-positive", False, "ospfv2-path.expected.json"),
        ("udp-ospf-area-mismatch", True, "ospfv2-area-mismatch.expected.json"),
    )
    reports: list[dict] = []
    for label, negative, rubric in cases:
        doc = validate_document(typed_udp_echo_document(area_mismatch=negative), inventory)
        model = compile_document(doc, inventory)
        emitted = model.ini_source
        for marker in ('= "UdpBasicApp"', '= "UdpEchoApp"',
                       'app[0].messageLength = 32B', "OSPFASConfig"):
            if marker not in emitted:
                raise RuntimeError(label + ": no typed UDP/OSPF INET config: " + marker)
        expected = json.loads((ROOT / "tests/fixtures/g3" / rubric).read_text(encoding="utf-8"))
        report = _verified_case(label, doc, expected, output=output,
                                engine_root=engine_root, inventory_path=inventory_path,
                                timeout=args.timeout)
        reports.append(report)
        print(json.dumps({"id": label, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Each product owns a separate INET extension and canonical v3 exercise.
    catalogue = json.loads((ROOT / "capabilities/scenarios.json").read_text(encoding="utf-8"))
    for product, incident, repaired in (
        ("SimBfd", "bfd-peer-silent", "bfd-session-up"),
        ("SimVxlan", "vxlan-vni-mismatch", "vxlan-arp-resolved"),
        ("SimIpfix", "ipfix-missing-template", "ipfix-decoded"),
    ):
        built = subprocess.run([
            sys.executable, str(ROOT / "tools/build_product_extension.py"),
            "--extension", product, "--engine-root", str(engine_root),
            "--output", str(output / "native-product"),
        ], cwd=ROOT, capture_output=True, text=True, timeout=180)
        if built.returncode:
            raise RuntimeError(product + " native build failed: " + built.stderr[-8000:])
        extension = Path(json.loads(built.stdout)["manifest"])
        exercise = next(s for s in catalogue["scenarios"] if s["id"] == incident)
        for label, source, rubric in (
            (repaired, "repairDocument", "repairExpectations"),
            (incident, "document", "expectations"),
        ):
            document = json.loads((ROOT / exercise[source]).read_text(encoding="utf-8"))
            expected = json.loads((ROOT / exercise[rubric]).read_text(encoding="utf-8"))
            reports.append(_verified_case(
                label, document, expected, output=output, engine_root=engine_root,
                inventory_path=inventory_path, timeout=args.timeout, record_pcap=True,
                record_eventlog=True, extension_manifest=extension,
            ))

    if len({r["commitSha"] for r in reports}) != 1:
        raise RuntimeError("different source revisions between UDP control cases")
    if len({r["seed"] for r in reports}) != 1:
        raise RuntimeError("UDP/OSPF controls changed their random seeds")
    if not all(r["workingTreeClean"] for r in reports):
        raise RuntimeError("UDP real-engine evidence was collected on a dirty source tree")
    result = {
        "schemaVersion": 1, "suite": "v3-native-inet-udp-ospf",
        "status": "PASS", "cases": len(reports), "commitSha": reports[0]["commitSha"],
        "scope": "Explicit UDP source+echo listener and OSPFv2, area-mismatch loss, single-hop BFD establishment and detection, IPFIX templates and flow counters, VXLAN VNI filtering and ARP",
        "results": reports,
    }
    (output / "suite-report.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                                                encoding="utf-8")
    print(json.dumps({"status": result["status"], "cases": result["cases"],
                      "commitSha": result["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
