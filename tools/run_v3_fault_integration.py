#!/usr/bin/env python3
"""Real pinned INET proof for cable transitions plus OSPF non-regression.

Two OSPF control cases preserve the earlier verified link-down behavior.
Three direct IPv4/ICMP cases independently prove physically reconnected
traffic returns; no OSPF convergence is silently assumed.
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
    direct_link_document, direct_link_expectations,
    high_volume_direct_link_document, high_volume_direct_link_expectations,
    parallel_link_document, parallel_link_expectations,
    cross_pod_local_ethernet_fault_document,
    cross_pod_local_ethernet_fault_expectations,
    directed_arc_and_physical_fault_document,
    directed_arc_and_physical_fault_expectations,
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

    ospf_base = timed_link_failure_document(broken=False)
    ospf_down = timed_link_failure_document(broken=True)
    direct_base = direct_link_document(broken=False)
    high_volume = high_volume_direct_link_document()
    direct_down = direct_link_document(broken=True)
    direct_up = direct_link_document(recovered=True)
    parallel_base = parallel_link_document(broken=False)
    parallel_down = parallel_link_document(broken=True)
    parallel_up = parallel_link_document(recovered=True)
    mixed_base = cross_pod_local_ethernet_fault_document(broken=False)
    mixed_down = cross_pod_local_ethernet_fault_document(broken=True)
    mixed_up = cross_pod_local_ethernet_fault_document(recovered=True)
    functional_base = directed_arc_and_physical_fault_document(broken=False)
    functional_down = directed_arc_and_physical_fault_document(broken=True)
    functional_up = directed_arc_and_physical_fault_document(recovered=True)
    for group in ((ospf_base, ospf_down),
                  (direct_base, direct_down, direct_up),
                  (parallel_base, parallel_down, parallel_up),
                  (mixed_base, mixed_down, mixed_up),
                  (functional_base, functional_down, functional_up)):
        if len({doc["id"] for doc in group}) != 1:
            raise RuntimeError("controlled product fault cases changed document identity")
    # The stress run is a controlled increase of explicitly authored
    # INET traffic facts on the SAME physical graph, not a second engine.
    for field in ("elements", "relations", "simulation", "inetOverrides"):
        if high_volume[field] != direct_base[field]:
            raise RuntimeError("kernel stress changed baseline topology, seed or settings")
    if (high_volume["facts"][:len(direct_base["facts"])] != direct_base["facts"]
            or len(high_volume["facts"]) != len(direct_base["facts"]) + 5):
        raise RuntimeError("kernel stress is not exactly five extra PingApps")
    for name in ("elements", "relations", "simulation"):
        if ospf_base[name] != ospf_down[name]:
            raise RuntimeError("OSPF control changed topology, seed or time axis")
        if direct_base[name] != direct_down[name] or direct_base[name] != direct_up[name]:
            raise RuntimeError("direct-link controls changed topology, seed or time axis")
    for name in ("elements", "relations", "simulation"):
        if (parallel_base[name] != parallel_down[name]
                or parallel_base[name] != parallel_up[name]):
            raise RuntimeError("parallel-link controls changed topology, seed or time axis")
    if (parallel_base["facts"] != parallel_down["facts"][:-1]
            or parallel_down["facts"] != parallel_up["facts"][:-1]):
        raise RuntimeError("parallel-link controls differ in more than fault events")
    if ospf_base["facts"] != ospf_down["facts"][:-1]:
        raise RuntimeError("OSPF controls differ in more than the disconnect")
    if (direct_base["facts"] != direct_down["facts"][:-1]
            or direct_down["facts"] != direct_up["facts"][:-1]):
        raise RuntimeError("direct-link controls differ in more than link-state events")
    for field in ("elements", "relations", "simulation"):
        if (mixed_base[field] != mixed_down[field]
                or mixed_base[field] != mixed_up[field]):
            raise RuntimeError("mixed cross-pod control changed topology, seed or time axis")
    if (mixed_base["facts"] != mixed_down["facts"][:-1]
            or mixed_down["facts"] != mixed_up["facts"][:-1]):
        raise RuntimeError("mixed cross-pod controls differ beyond fault events")

    for name in ("elements", "relations", "simulation"):
        if (functional_base[name] != functional_down[name]
                or functional_base[name] != functional_up[name]):
            raise RuntimeError("directed/physical controls changed topology, seed or time axis")
    if (functional_base["facts"] != functional_down["facts"][:-1]
            or functional_down["facts"] != functional_up["facts"][:-1]):
        raise RuntimeError("directed/physical controls differ beyond fault events")
    if not any(row["kind"] == "network.directed-connection"
               for row in functional_base["relations"]):
        raise RuntimeError("directed/physical control has no real functional NED connection")

    results = []
    cases = (
        ("link-intact-baseline", ospf_base, timed_link_failure_expectations(broken=False), False, False),
        ("link-down-at-39s", ospf_down, timed_link_failure_expectations(broken=True), True, False),
        ("direct-link-intact-baseline", direct_base, direct_link_expectations(broken=False), False, False),
        ("direct-link-high-volume-405plus", high_volume, high_volume_direct_link_expectations(), False, False),
        ("direct-link-down-at-39s", direct_down, direct_link_expectations(broken=True), True, False),
        ("link-up-direct-at-41s", direct_up, direct_link_expectations(recovered=True), True, True),
        ("parallel-intact-baseline", parallel_base, parallel_link_expectations(broken=False), False, False),
        ("parallel-secondary-down-at-39s", parallel_down, parallel_link_expectations(broken=True), True, False),
        ("parallel-secondary-up-at-41s", parallel_up, parallel_link_expectations(recovered=True), True, True),
        ("cross-pod-local-intact-baseline", mixed_base,
         cross_pod_local_ethernet_fault_expectations(broken=False), False, False),
        ("cross-pod-local-down-at-39s", mixed_down,
         cross_pod_local_ethernet_fault_expectations(broken=True), True, False),
        ("cross-pod-local-up-at-41s", mixed_up,
         cross_pod_local_ethernet_fault_expectations(recovered=True), True, True),
        ("directed-physical-intact-baseline", functional_base,
         directed_arc_and_physical_fault_expectations(broken=False), False, False),
        ("directed-physical-down-at-39s", functional_down,
         directed_arc_and_physical_fault_expectations(broken=True), True, False),
        ("directed-physical-up-at-41s", functional_up,
         directed_arc_and_physical_fault_expectations(recovered=True), True, True),
    )
    for label, raw, expected, breaking, restoring in cases:
        document = validate_document(raw, inventory)
        output_model = compile_document(document, inventory)
        if "scenarioManager: ScenarioManager" not in output_model.ned_source:
            raise RuntimeError("explicit ScenarioManager not present in real NED graph")
        if breaking:
            for marker in ('scenarioManager.script', 'disconnect', '39s', 'PingApp'):
                if marker not in output_model.ini_source:
                    raise RuntimeError("missing executed cable transition binding: " + marker)
        elif 'scenarioManager.script' in output_model.ini_source:
            raise RuntimeError("intact control contains unexpected fault script")
        if label.startswith("directed-physical-"):
            if "packet-producer" not in output_model.module_names:
                raise RuntimeError("functional source missing from combined native NED graph")
            if "-->" not in output_model.ned_source:
                raise RuntimeError("source-authored functional directed arc was not lowered")
        if label.startswith("parallel-") and breaking:
            if "ethg[1]" not in output_model.ini_source:
                raise RuntimeError("secondary cable was not gate-addressed")
        if restoring:
            for marker in ('connect', '41s', 'src-gate', 'dest-gate',
                           'inet.node.ethernet.Eth100M'):
                if marker not in output_model.ini_source:
                    raise RuntimeError("missing gate-level link-recovery command: " + marker)
        if label.startswith("link-") and not restoring and "OSPFASConfig" not in output_model.ini_source:
            raise RuntimeError("OSPF control lost its genuine OSPF configuration")
        report = _verified_case(
            label, document, expected, output=output,
            engine_root=engine_root, inventory_path=inventory_path,
            timeout=args.timeout,
            record_eventlog=(label in {"direct-link-intact-baseline",
                                        "direct-link-high-volume-405plus"}),
            record_pcap=(label=="direct-link-intact-baseline"),
        )
        if label == "direct-link-high-volume-405plus":
            # Require >400 ACTUAL kernel SendHops sourced from the six
            # independent, verified PingApps. A 405-hop synthetic fixture
            # or a source-only PASS can never satisfy this native gate.
            from sim.kernel_cable_hops import MAX_VISIBLE_CABLE_HOPS
            proof = report.get("kernelCableHops")
            if (not isinstance(proof, dict)
                    or proof.get("matchedHops", 0) <= MAX_VISIBLE_CABLE_HOPS
                    or proof.get("truncatedForDisplay") is not True
                    or len(proof.get("observations", [])) != MAX_VISIBLE_CABLE_HOPS
                    or proof.get("receiverModuleArrivalsScope") != "displayedObservationsOnly"
                    or proof.get("receiverModuleArrivals", 0) < 1
                    or any(hop["relationId"] != "access-cable"
                           for hop in proof["observations"])
                    or proof.get("packetDeliveryVerified") is not False):
                raise RuntimeError(
                    "real INET stress did not produce >400 source-bound kernel cable hops")
        results.append(report)
        print(json.dumps({"id": label, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    if len({r["commitSha"] for r in results}) != 1 or len({r["seed"] for r in results}) != 1:
        raise RuntimeError("fault controls changed source commit or seed")
    if not all(r["workingTreeClean"] for r in results):
        raise RuntimeError("INET source tree not clean for fault proof")
    suite = {
        "schemaVersion": 1, "suite": "v3-native-inet-timed-link-transitions",
        "status": "PASS", "cases": len(results), "commitSha": results[0]["commitSha"],
        "scope": ("OSPF controls, direct IPv4 recovery and six-PingApp "
                  "real INET >400 kernel-cable-hop display-bound stress, independent dual-cable "
                  "gate-specific faults, controlled nested-PPP/local-Ethernet "
                  "break/restoration and independent functional directed arcs "
                  "in the same OMNeT++ timeline with native raw replay"),
        "results": results,
    }
    (output / "suite-report.json").write_text(json.dumps(suite, indent=2, sort_keys=True) + "\n",
                                                encoding="utf-8")
    print(json.dumps({"status":"PASS","cases":len(results),
                      "commitSha":results[0]["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
