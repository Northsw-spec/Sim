#!/usr/bin/env python3
"""Real pinned INET proof for time-varying physical cable breakage.

Same physical graph, OSPF+ICMP workload, random seed and time axis:
(1) no typed fault => zero packet loss, (2) break host-to-router cable
at t=39s => partial loss. Only the versioned fault fact differs.
All packets and link changes occur in actual OMNeT++/INET, never Python.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_fault_fixture import (  # noqa: E402
    timed_link_failure_document, timed_link_failure_expectations,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path,
                        default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=55)
    args = parser.parse_args()
    inventory_path, engine_root = args.inventory.resolve(), args.engine_root.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    results = []
    baseline = timed_link_failure_document(broken=False)
    broken = timed_link_failure_document(broken=True)
    recovered = timed_link_failure_document(recovered=True)
    for name in ("elements", "relations", "simulation"):
        if baseline[name] != broken[name] or baseline[name] != recovered[name]:
            raise RuntimeError("fault control changed physical topology or simulation seed")
    if baseline["facts"] != broken["facts"][:-1] or broken["facts"] != recovered["facts"][:-1]:
        raise RuntimeError("only the scheduled link event may differ")
    for label, raw, expected, breaking, restoring in (
        ("link-intact-baseline", baseline, timed_link_failure_expectations(broken=False), False, False),
        ("link-down-at-39s", broken, timed_link_failure_expectations(broken=True), True, False),
        ("link-up-at-41s", recovered, timed_link_failure_expectations(recovered=True), True, True),
    ):
        document = validate_document(raw, inventory)
        output_model = compile_document(document, inventory)
        if "scenarioManager: ScenarioManager" not in output_model.ned_source:
            raise RuntimeError("ScenarioManager must be a declared real INET NED instance")
        if breaking:
            for marker in ('scenarioManager.script', 'disconnect', '39s',
                           "PingApp", "OSPFASConfig"):
                if marker not in output_model.ini_source:
                    raise RuntimeError("missing executed link-failure binding: " + marker)
        elif 'scenarioManager.script' in output_model.ini_source:
            raise RuntimeError("control must not contain a link break")
        if restoring:
            for marker in ('connect', '41s', 'src-gate', 'dest-gate',
                           'inet.node.ethernet.Eth100M'):
                if marker not in output_model.ini_source:
                    raise RuntimeError("missing exact gate-level reconnect binding: " + marker)
        report = _verified_case(
            label, document, expected, output=output,
            engine_root=engine_root, inventory_path=inventory_path,
            timeout=args.timeout,
        )
        results.append(report)
        print(json.dumps({"id":label, "status":report["status"],
                          "commitSha":report["commitSha"]}, sort_keys=True), flush=True)
    if len({r["commitSha"] for r in results}) != 1 or len({r["seed"] for r in results}) != 1:
        raise RuntimeError("fault control changed source commit or seed")
    if not all(r["workingTreeClean"] for r in results):
        raise RuntimeError("INET source tree not clean for fault proof")
    suite = {
        "schemaVersion": 1, "suite": "v3-native-inet-timed-link-transitions",
        "status": "PASS", "cases": len(results), "commitSha": results[0]["commitSha"],
        "scope": "intact, 39s disconnect and 41s reconnect of the same host/router cable",
        "results": results,
    }
    (output / "suite-report.json").write_text(json.dumps(suite, indent=2, sort_keys=True) + "\n",
                                                encoding="utf-8")
    print(json.dumps({"status":"PASS","cases":len(results),
                      "commitSha":results[0]["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
