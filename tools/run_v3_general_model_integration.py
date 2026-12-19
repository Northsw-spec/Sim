#!/usr/bin/env python3
"""Pinned native proof for opt-in AST contracts on a real source/sink graph."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sim.assess import validate_expectations  # noqa: E402
from sim.compiler import compile_document  # noqa: E402


def _native_icmp_application(identity: str, source: str, destination: str,
                              count: int) -> dict[str, Any]:
    return {
        "id": identity, "kind": "network.traffic.icmp", "kindVersion": 2,
        "modulePath": source,
        "data": {"destinationModule": destination, "count": count},
    }


def _native_root_single_packet_expectations() -> dict[str, Any]:
    """Validate the exact causal PingApp rubric against the product evaluator."""
    return validate_expectations({"schemaVersion": 1, "assertions": [
        {"moduleId": "client", "moduleSuffix": "app[0]",
         "scalar": scalar, "operator": "=", "value": 1}
        for scalar in ("pingTxSeq:count", "pingRxSeq:count")
    ]})
from sim.ned_source_classification import CONTRACT_ID, load_classification  # noqa: E402
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_directed_fixture import (  # noqa: E402
    directed_packet_document, directed_packet_expectations,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path,
                        default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=40)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    classified = {row["type"]: row for row in load_classification()["models"]}
    results = []
    for label, slow in (("general-source-sink-positive", False),
                        ("general-source-sink-slow-control", True)):
        document = directed_packet_document(slow=slow)
        for item in document["elements"]:
            if item["kind"] == "network.module":
                model_type = item["properties"]["binding"]["nedType"]
                if not classified[model_type]["genericInstantiationEligible"]:
                    raise RuntimeError("selected native model lacks a complete source contract")
                item["properties"]["binding"]["modelContract"] = CONTRACT_ID
        model = compile_document(document, inventory)
        if ("ActivePacketSource" not in model.ned_source
                or "PassivePacketSink" not in model.ned_source
                or "packetLength = 100B;" not in model.ned_source):
            raise RuntimeError("general model contract did not produce source-bound NED")
        report = _verified_case(
            label, document, directed_packet_expectations(slow=slow),
            output=output, engine_root=args.engine_root.resolve(),
            inventory_path=args.inventory.resolve(), timeout=args.timeout,
        )
        results.append(report)
        print(json.dumps({"case": label, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # A pinned OMNeT++ built-in channel base and one INET channel type use the
    # same source-lineage contract as generic modules. This verifies a typed
    # inherited datarate parameter through a real directed NED connection.
    channel_type = "inet.common.misc.ThruputMeteringChannel"
    if not classified[channel_type]["genericChannelEligible"]:
        raise RuntimeError("selected native channel lacks a complete source contract")
    channel_document = directed_packet_document(slow=False)
    channel_relation = next(item for item in channel_document["relations"]
                            if item["kind"] == "network.directed-connection")
    channel_relation["properties"].update({
        "channelType": channel_type,
        "channelModelContract": CONTRACT_ID,
        "channelParameters": {"datarate": {"type": "quantity", "value": "1Mbps"}},
    })
    channel_model = compile_document(channel_document, inventory)
    if ("ThruputMeteringChannel" not in channel_model.ned_source
            or "datarate = 1Mbps;" not in channel_model.ned_source):
        raise RuntimeError("generic channel contract did not preserve the native NED channel")
    report = _verified_case(
        "general-thruput-metering-channel-positive", channel_document,
        directed_packet_expectations(slow=False), output=output,
        engine_root=args.engine_root.resolve(), inventory_path=args.inventory.resolve(),
        timeout=args.timeout,
    )
    results.append(report)
    print(json.dumps({"case": "general-thruput-metering-channel-positive",
                      "status": report["status"],
                      "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # INET `network` declarations are compound module types. Preserve their
    # internal topology as native-owned and verify one can be instantiated
    # opaquely inside the generated network. Root selection is separately tested.
    network_type = "inet.networks.ethernet.LinearNetwork"
    if not classified[network_type]["genericInstantiationEligible"]:
        raise RuntimeError("selected INET network lacks a complete instance schema")
    network_document = {
        "schemaVersion": 3, "id": "generic-network-linear-instance", "revision": 0,
        "elements": [{"id": "topology", "kind": "network.module", "properties": {
            "binding": {"engine": "inet", "nedType": network_type,
                        "modelContract": CONTRACT_ID,
                        "gateSizes": {}, "parameters": {}}
        }}],
        "relations": [], "facts": [],
        "simulation": {"simTimeLimit": "1s", "seed": 17},
        "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
    }
    network_model = compile_document(network_document, inventory)
    if "LinearNetwork" not in network_model.ned_source:
        raise RuntimeError("generic network contract did not preserve the INET type")
    report = _verified_case(
        "general-inet-linear-network-module-engine-tested", network_document,
        {"schemaVersion": 1, "assertions": []}, output=output,
        engine_root=args.engine_root.resolve(), inventory_path=args.inventory.resolve(),
        timeout=args.timeout, expected_status="ENGINE_TESTED",
    )
    results.append(report)
    print(json.dumps({"case": "general-inet-linear-network-module-engine-tested",
                      "status": report["status"],
                      "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Select the actual pinned INET network declaration as the OMNeT++
    # simulation root, not as a generated child. This is native construction
    # evidence only; an empty behavioral rubric cannot prove packet delivery.
    direct_root = {
        "schemaVersion": 3, "id": "generic-inet-linear-native-root", "revision": 0,
        "elements": [], "relations": [], "facts": [],
        "simulation": {"simTimeLimit": "1s", "seed": 17,
                       "nativeRoot": {"nedType": network_type,
                                      "modelContract": CONTRACT_ID,
                                      "parameters": {}}},
        "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
    }
    selected = compile_document(direct_root, inventory)
    if (selected.network_type != network_type
            or "network = " + network_type not in selected.ini_source
            or "network = sim.generated." in selected.ini_source):
        raise RuntimeError("native root selector did not preserve the upstream network")
    report = _verified_case(
        "general-inet-linear-network-native-root-engine-tested", direct_root,
        {"schemaVersion": 1, "assertions": []}, output=output,
        engine_root=args.engine_root.resolve(), inventory_path=args.inventory.resolve(),
        timeout=args.timeout, expected_status="ENGINE_TESTED",
    )
    results.append(report)
    print(json.dumps({"case": "general-inet-linear-network-native-root-engine-tested",
                      "status": report["status"],
                      "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Direct native submodules are configured only through pinned NED slot and
    # parameter contracts; this exercises the product compiler and native runner,
    # never a separately generated topology. An empty rubric proves native
    # construction, not a particular protocol exchange.
    configured_root = copy.deepcopy(direct_root)
    configured_root["id"] = "generic-inet-linear-native-child-parameters"
    configured_root["simulation"]["nativeRoot"]["moduleParameters"] = {
        "client": {"numApps": 0},
        "server": {"numApps": 0},
    }
    configured = compile_document(configured_root, inventory)
    if ("*.client.numApps = 0" not in configured.ini_source
            or "*.server.numApps = 0" not in configured.ini_source
            or configured.network_type != network_type):
        raise RuntimeError("native source-bound child parameters did not reach the engine")
    report = _verified_case(
        "general-inet-linear-native-child-parameters-engine-tested",
        configured_root, {"schemaVersion": 1, "assertions": []},
        output=output, engine_root=args.engine_root.resolve(),
        inventory_path=args.inventory.resolve(), timeout=args.timeout,
        expected_status="ENGINE_TESTED",
    )
    results.append(report)
    print(json.dumps({"case": "general-inet-linear-native-child-parameters-engine-tested",
                      "status": report["status"],
                      "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Native two-hop path: literal-default StandardHost, then inherited static
    # InterfaceTable. Empty behavior rubric means construction only.
    nested_root = copy.deepcopy(configured_root)
    nested_root["id"] = "generic-inet-linear-native-nested-child-parameters"
    nested_root["simulation"]["nativeRoot"]["moduleParameters"][
        "client.interfaceTable"] = {"displayAddresses": True}
    nested_model = compile_document(nested_root, inventory)
    if ("*.client.interfaceTable.displayAddresses = true" not in nested_model.ini_source
            or nested_model.network_type != network_type):
        raise RuntimeError("native source-bound nested module path did not reach INI")
    report = _verified_case(
        "general-inet-linear-native-nested-child-parameters-engine-tested",
        nested_root, {"schemaVersion": 1, "assertions": []},
        output=output, engine_root=args.engine_root.resolve(),
        inventory_path=args.inventory.resolve(), timeout=args.timeout,
        expected_status="ENGINE_TESTED",
    )
    results.append(report)
    print(json.dumps({
        "case": "general-inet-linear-native-nested-child-parameters-engine-tested",
        "status": report["status"], "commitSha": report["commitSha"],
    }, sort_keys=True), flush=True)

    # A conditional native slot is eligible only when its source-typed parent
    # boolean has been explicitly set true. No arbitrary NED condition is run.
    conditional_root = copy.deepcopy(nested_root)
    conditional_root["id"] = "generic-inet-linear-native-conditional-child"
    conditional_params = conditional_root["simulation"]["nativeRoot"]["moduleParameters"]
    conditional_params["client"]["hasStatus"] = True
    conditional_params["client.status"] = {"initialStatus": "UP"}
    conditional_model = compile_document(conditional_root, inventory)
    if ('*.client.status.initialStatus = "UP"' not in conditional_model.ini_source
            or "*.client.hasStatus = true" not in conditional_model.ini_source):
        raise RuntimeError("native source-gated conditional child did not reach INI")
    report = _verified_case(
        "general-inet-linear-native-conditional-child-engine-tested",
        conditional_root, {"schemaVersion": 1, "assertions": []},
        output=output, engine_root=args.engine_root.resolve(),
        inventory_path=args.inventory.resolve(), timeout=args.timeout,
        expected_status="ENGINE_TESTED",
    )
    results.append(report)
    print(json.dumps({
        "case": "general-inet-linear-native-conditional-child-engine-tested",
        "status": report["status"], "commitSha": report["commitSha"],
    }, sort_keys=True), flush=True)

    # An existing compound INET type is emitted as one native module instance.
    # Its internal children/connection graph belongs to INET's NED definition;
    # this case checks native construction only and deliberately has no
    # behavior assertion.
    compound_type = "inet.node.inet.StandardHost"
    if not classified[compound_type]["genericInstantiationEligible"]:
        raise RuntimeError("compound module lacks a complete source schema")
    compound = {
        "schemaVersion": 3, "id": "generic-compound-standard-host", "revision": 0,
        "elements": [{"id": "host", "kind": "network.module", "properties": {
            "binding": {"engine": "inet", "nedType": compound_type,
                        "modelContract": CONTRACT_ID,
                        "gateSizes": {}, "parameters": {}}
        }}],
        "relations": [], "facts": [],
        "simulation": {"simTimeLimit": "1s", "seed": 17},
        "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
    }
    generated = compile_document(compound, inventory)
    if "StandardHost" not in generated.ned_source:
        raise RuntimeError("generic compound type was not preserved as a native NED instance")
    report = _verified_case(
        "general-compound-standard-host-engine-tested", compound,
        {"schemaVersion": 1, "assertions": []},
        output=output, engine_root=args.engine_root.resolve(),
        inventory_path=args.inventory.resolve(), timeout=args.timeout,
        expected_status="ENGINE_TESTED",
    )
    results.append(report)
    print(json.dumps({"case": "general-compound-standard-host-engine-tested",
                      "status": report["status"],
                      "commitSha": report["commitSha"]}, sort_keys=True), flush=True)
    # The pinned INET network root now has a real source-bound PingApp.
    # This is behavior proof, unlike the six empty-rubric construction runs.
    ping_root = copy.deepcopy(direct_root)
    ping_root["id"] = "general-linear-native-icmp-positive"
    ping_root["simulation"]["simTimeLimit"] = "4s"
    ping_root["simulation"]["nativeRoot"]["applications"] = [
        _native_icmp_application("native-icmp-client", "client", "server", 3)
    ]
    ping_model = compile_document(ping_root, inventory)
    if (ping_model.network_type != network_type
            or ping_model.module_names.get("client") != "client"
            or '*.client.app[0].typename = "PingApp"' not in ping_model.ini_source
            or '*.client.app[0].destAddr = "server"' not in ping_model.ini_source):
        raise RuntimeError("pinned native root lost source-bound PingApp")
    ping_expectations = {"schemaVersion": 1, "assertions": [
        {"moduleId": "client", "moduleSuffix": "app[0]",
         "scalar": "pingTxSeq:count", "operator": ">=", "value": 2},
        {"moduleId": "client", "moduleSuffix": "app[0]",
         "scalar": "pingRxSeq:count", "operator": ">=", "value": 2},
    ]}
    report = _verified_case(
        "general-linear-native-icmp-positive", ping_root, ping_expectations,
        output=output, engine_root=args.engine_root.resolve(),
        inventory_path=args.inventory.resolve(), timeout=args.timeout,
    )
    results.append(report)
    print(json.dumps({"case": "general-linear-native-icmp-positive",
                      "status": report["status"],
                      "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Causal one-packet control: preserve the same source, destination,
    # topology, engine and run window while changing only the adapter-owned
    # PingApp count from three to one. The real counters must reflect that
    # exact native parameter effect, and replay checks the original .sca.
    single_packet_root = copy.deepcopy(ping_root)
    single_packet_root["id"] = "general-linear-native-icmp-single-packet-control"
    single_packet_root["simulation"]["nativeRoot"]["applications"][0]["data"]["count"] = 1
    single_packet_expectations = _native_root_single_packet_expectations()
    report = _verified_case(
        "general-linear-native-icmp-single-packet-control",
        single_packet_root, single_packet_expectations,
        output=output, engine_root=args.engine_root.resolve(),
        inventory_path=args.inventory.resolve(), timeout=args.timeout,
    )
    results.append(report)
    print(json.dumps({"case": report["id"], "status": report["status"],
                      "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Verify both native endpoints, not just the original client-to-server
    # orientation. Source-owned network wiring is unchanged and packets come
    # exclusively from the real INET PingApp on the selected child.
    reverse_root = copy.deepcopy(ping_root)
    reverse_root["id"] = "general-linear-native-icmp-reverse-positive"
    reverse_root["simulation"]["nativeRoot"]["applications"] = [
        _native_icmp_application("native-icmp-server", "server", "client", 3)
    ]
    reverse_model = compile_document(reverse_root, inventory)
    if (reverse_model.network_type != network_type
            or reverse_model.module_names != {"server": "server"}
            or '*.server.app[0].typename = "PingApp"' not in reverse_model.ini_source
            or '*.server.app[0].destAddr = "client"' not in reverse_model.ini_source
            or '*.client.app[0].typename = "PingApp"' in reverse_model.ini_source):
        raise RuntimeError("native reverse ICMP source/target binding drift")
    reverse_expectations = {"schemaVersion": 1, "assertions": [
        {"moduleId": "server", "moduleSuffix": "app[0]",
         "scalar": "pingTxSeq:count", "operator": ">=", "value": 2},
        {"moduleId": "server", "moduleSuffix": "app[0]",
         "scalar": "pingRxSeq:count", "operator": ">=", "value": 2},
    ]}
    report = _verified_case(
        "general-linear-native-icmp-reverse-positive",
        reverse_root, reverse_expectations,
        output=output, engine_root=args.engine_root.resolve(),
        inventory_path=args.inventory.resolve(), timeout=args.timeout,
    )
    results.append(report)
    print(json.dumps({"case": report["id"], "status": report["status"],
                      "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Prove real PingApp traffic through native inherited/nested modules and
    # a source-gated conditional Status submodule, not just construction.
    conditional_ping = copy.deepcopy(conditional_root)
    conditional_ping["id"] = "general-linear-native-conditional-icmp-positive"
    conditional_ping["simulation"]["simTimeLimit"] = "4s"
    root = conditional_ping["simulation"]["nativeRoot"]
    root["moduleParameters"]["client"].pop("numApps")
    root["applications"] = [
        _native_icmp_application("native-icmp-client", "client", "server", 3)
    ]
    nested_model = compile_document(conditional_ping, inventory)
    if (nested_model.network_type != network_type
            or nested_model.module_names != {"client": "client"}
            or '*.client.app[0].typename = "PingApp"' not in nested_model.ini_source
            or '*.client.interfaceTable.displayAddresses = true' not in nested_model.ini_source
            or '*.client.hasStatus = true' not in nested_model.ini_source
            or '*.client.status.initialStatus = "UP"' not in nested_model.ini_source):
        raise RuntimeError("native conditional/nested PingApp source contract drift")
    report = _verified_case(
        "general-linear-native-conditional-icmp-positive",
        conditional_ping, ping_expectations,
        output=output, engine_root=args.engine_root.resolve(),
        inventory_path=args.inventory.resolve(), timeout=args.timeout,
    )
    results.append(report)
    print(json.dumps({"case": report["id"], "status": report["status"],
                      "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Two independent native StandardHost PingApps on a single, real
    # INET event timeline. The compiled v3 document owns both probe sources,
    # and four exact raw .sca counters must survive independent replay.
    dual_root = copy.deepcopy(ping_root)
    dual_root["id"] = "general-dual-native-icmp-positive"
    native_root = dual_root["simulation"]["nativeRoot"]
    native_root["applications"] = [
        _native_icmp_application("native-icmp-client", "client", "server", 3),
        _native_icmp_application("native-icmp-server", "server", "client", 3),
    ]
    dual_model = compile_document(dual_root, inventory)
    if (dual_model.network_type != network_type
            or dual_model.module_names != {"client": "client", "server": "server"}
            or sum("app[0].typename" in line for line in dual_model.ini_source.splitlines()) != 2
            or '*.client.app[0].destAddr = "server"' not in dual_model.ini_source
            or '*.server.app[0].destAddr = "client"' not in dual_model.ini_source):
        raise RuntimeError("native dual-source PingApp topology/source contract drift")
    dual_expectations = {"schemaVersion": 1, "assertions": [
        {"moduleId": host, "moduleSuffix": "app[0]",
         "scalar": scalar, "operator": ">=", "value": 2}
        for host in ("client", "server")
        for scalar in ("pingTxSeq:count", "pingRxSeq:count")
    ]}
    report = _verified_case(
        "general-dual-native-icmp-positive", dual_root, dual_expectations,
        output=output, engine_root=args.engine_root.resolve(),
        inventory_path=args.inventory.resolve(), timeout=args.timeout,
    )
    results.append(report)
    print(json.dumps({"case": report["id"], "status": report["status"],
                      "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    if not all(row["workingTreeClean"] for row in results):
        raise RuntimeError("native evidence used an uncommitted source tree")
    if len({row["commitSha"] for row in results}) != 1:
        raise RuntimeError("native evidence spans different commits")
    # General model and native-root cases are mandatory release evidence, not
    # a sidecar invoked by CI but invisible to the same-commit proof ledger.
    # ENGINE_TESTED rows prove only construction; never promote them to
    # assertions-passed merely because the native subprocess exited zero.
    expected_cases = (
        "general-source-sink-positive",
        "general-source-sink-slow-control",
        "general-thruput-metering-channel-positive",
        "general-inet-linear-network-module-engine-tested",
        "general-inet-linear-network-native-root-engine-tested",
        "general-inet-linear-native-child-parameters-engine-tested",
        "general-inet-linear-native-nested-child-parameters-engine-tested",
        "general-inet-linear-native-conditional-child-engine-tested",
        "general-compound-standard-host-engine-tested",
        "general-linear-native-icmp-positive",
        "general-linear-native-icmp-single-packet-control",
        "general-linear-native-icmp-reverse-positive",
        "general-linear-native-conditional-icmp-positive",
        "general-dual-native-icmp-positive",
    )
    if tuple(item["id"] for item in results) != expected_cases:
        raise RuntimeError("mandatory general-model native-case identities changed")
    behavior_cases = {
        "general-source-sink-positive", "general-source-sink-slow-control",
        "general-thruput-metering-channel-positive",
        "general-linear-native-icmp-positive",
        "general-linear-native-icmp-reverse-positive",
        "general-linear-native-conditional-icmp-positive",
        "general-dual-native-icmp-positive",
        "general-linear-native-icmp-single-packet-control",
    }
    if any((row["status"] != ("CUSTOM_ASSERTIONS_PASSED" if row["id"] in behavior_cases
                              else "ENGINE_TESTED")
            or bool(row["assertions"]) != (row["id"] in behavior_cases))
           for row in results):
        raise RuntimeError("general-model evidence status/behavior boundary drift")
    report = {
        "schemaVersion": 1,
        "suite": "v3-general-model-evidence",
        "status": "PASS",
        "cases": len(results),
        "commitSha": results[0]["commitSha"],
        "results": results,
        "claim": "8 independently replayed behavior cases including concurrent "
                 "bidirectional native PingApps and a one-packet causal control; "
                 "6 native NED construction-only cases",
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps({"status": report["status"], "cases": report["cases"],
                      "commitSha": report["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
