#!/usr/bin/env python3
"""Verify bounded LLDP, LACP and VRRP native control-plane profiles."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_control_fixture import control_document  # noqa: E402


def cases(include_faults: bool):
    kinds = ("network.discovery.lldp", "network.aggregation.lacp",
             "network.redundancy.vrrp")
    for protocol, kind in enumerate(kinds, 1):
        for fault in (False, True) if include_faults else (False,):
            document = control_document(kind)
            label = kind.rsplit(".", 1)[-1] + ("-fault" if fault else "-normal")
            document["id"] = "typed-v3-" + label
            assertions = []

            def expect(node, scalar, operator, value):
                assertions.append({"moduleId": f"node{node}", "scalar": scalar,
                                   "operator": operator, "value": value})

            count = len(document["facts"])
            for node in range(count):
                expect(node, "controlProtocol", "=", protocol)
            if protocol == 1:
                if fault:
                    document["facts"][0]["data"]["failure"] = 2
                    expect(1, "controlPeerPort", "=", 0)
                    expect(1, "controlRx", ">", 0)
                else:
                    for node in range(count):
                        expect(node, "controlRx", ">", 0)
                        expect(node, "controlPeerPort", "=", 2 - node)
            elif protocol == 2:
                if fault:
                    document["facts"][0]["data"]["failure"] = 1
                    expect(1, "controlTimeouts", ">", 0)
                    expect(1, "controlCollecting", "=", 0)
                else:
                    for node in range(count):
                        expect(node, "controlCollecting", "=", 1)
                        expect(node, "controlPeerPort", "=", 2 - node)
            else:
                if fault:
                    document["facts"][2]["data"]["failure"] = 2
                master = 1 if fault else 2
                for node in range(count):
                    expect(node, "controlMaster", "=", int(node == master))
                expect(0, "controlRx", ">", 0)
            yield label, document, {"schemaVersion": 1, "assertions": assertions}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=55)
    parser.add_argument("--faults", action="store_true", help="Also run withdrawal and timeout controls.")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    built = subprocess.run([
        sys.executable, str(ROOT / "tools/build_product_extension.py"),
        "--extension", "SimControlPort", "--engine-root", str(args.engine_root.resolve()),
        "--output", str(output / "native-product"),
    ], cwd=ROOT, capture_output=True, text=True, timeout=180, check=True)
    extension = Path(json.loads(built.stdout)["manifest"])
    reports = []
    for label, document, expected in cases(args.faults):
        reports.append(_verified_case(
            label, document, expected, output=output, engine_root=args.engine_root.resolve(),
            inventory_path=args.inventory.resolve(), timeout=args.timeout,
            extension_manifest=extension,
        ))
    if (len({report["commitSha"] for report in reports}) != 1
            or not all(report["workingTreeClean"] for report in reports)):
        raise RuntimeError("native controls require one clean source revision")
    report = {"schemaVersion": 1, "status": "PASS", "cases": len(reports),
              "commitSha": reports[0]["commitSha"], "results": reports}
    (output / "suite-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                             encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("status", "cases", "commitSha")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
