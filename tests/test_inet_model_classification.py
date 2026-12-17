"""Pinned native AST classification and opt-in v3 model contract gate."""
from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path
import re
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.ned_source_classification import (
    CONTRACT_ID, classify_index, load_classification,
    validate_general_model_bindings, validate_generic_model_gate,
    get_generic_model_contract, _validate_generic_parameters,
    _generic_value_matches_unit,
)
from sim.physical_bindings import validate_physical_execution
from tools.typed_v3_directed_fixture import directed_packet_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


def opted_document() -> dict:
    document = directed_packet_document()
    for item in document["elements"]:
        if item["kind"] == "network.module":
            item["properties"]["binding"]["modelContract"] = CONTRACT_ID
    return document


class InetModelClassificationTests(unittest.TestCase):
    def test_pinned_tcp_integer_seconds_match_omnet_conversion_rules(self):
        # INET 4.7.0 Tcp.ned declares msl as int @unit(s). OMNeT++ 6.4.0
        # cValue::intValueInUnit rejects ms -> s because the conversion factor
        # is below one, even when 1000ms is mathematically one second.
        tcp = get_generic_model_contract("inet.transportlayer.tcp.Tcp", INVENTORY)
        self.assertEqual(tcp["effective"]["parameters"]["msl"]["type"], "int")
        self.assertEqual(tcp["effective"]["parameters"]["msl"]["unit"], "s")
        _validate_generic_parameters(
            tcp, {"msl": {"type": "duration", "value": "1s"}})
        with self.assertRaisesRegex(DocumentError, "INVALID_NED_PARAMETER"):
            _validate_generic_parameters(
                tcp, {"msl": {"type": "duration", "value": "1000ms"}})

    def test_generic_unit_check_accepts_same_unit_for_unreviewed_dimensions(self):
        self.assertTrue(_generic_value_matches_unit(
            "double", {"type": "quantity", "value": "1.5m"}, "m"))
        self.assertFalse(_generic_value_matches_unit(
            "double", {"type": "quantity", "value": "1Mbps"}, "m"))
        self.assertTrue(_generic_value_matches_unit(
            "int", {"type": "quantity", "value": "64B"}, "B"))
        self.assertTrue(_generic_value_matches_unit(
            "int", {"type": "quantity", "value": "100B"}, "b"))
        self.assertFalse(_generic_value_matches_unit(
            "int", {"type": "quantity", "value": "100.1B"}, "b"))
        self.assertFalse(_generic_value_matches_unit(
            "int", {"type": "quantity", "value": "8b"}, "B"))
        self.assertFalse(_generic_value_matches_unit(
            "int", {"type": "quantity", "value": "0.5B"}, "b"))
        self.assertTrue(_generic_value_matches_unit(
            "int", {"type": "duration", "value": "1s"}, "s"))
        self.assertFalse(_generic_value_matches_unit(
            "int", {"type": "duration", "value": "1000ms"}, "s"))
        self.assertTrue(_generic_value_matches_unit(
            "int", {"type": "duration", "value": "1s"}, "ms"))
        self.assertTrue(_generic_value_matches_unit(
            "int", {"type": "quantity", "value": "1KiB"}, "b"))
        self.assertTrue(_generic_value_matches_unit(
            "int", {"type": "quantity", "value": "1kbps"}, "bps"))
        self.assertFalse(_generic_value_matches_unit(
            "int", {"type": "quantity", "value": "1Kbps"}, "bps"))
        self.assertFalse(_generic_value_matches_unit(
            "int", {"type": "quantity", "value": "64.5B"}, "B"))
        self.assertFalse(_generic_value_matches_unit(
            "double", {"type": "quantity", "value": "1e999999999m"}, "m"))

    def test_all_pinned_declarations_classified_without_execution_claims(self):
        result = load_classification()
        rows = result["models"]
        self.assertEqual(len(rows), len(INVENTORY["declarations"]))
        self.assertEqual({row["type"] for row in rows},
                         {row["type"] for row in INVENTORY["declarations"]})
        self.assertTrue(all(row["discoveryStatus"] == "DISCOVERED"
                            and row["sourceStatus"] in {"DISCOVERED", "STRUCTURALLY_CLASSIFIED"}
                            and row["engineStatus"] == "NOT_TESTED"
                            and row["behaviorStatus"] == "NOT_VERIFIED"
                            for row in rows))
        self.assertTrue(all(row["blockers"] for row in rows
                            if row["status"] == "BLOCKED"))
        by_type = {row["type"]: row for row in rows}
        source = by_type["inet.queueing.source.ActivePacketSource"]
        self.assertEqual(source["requiredParameters"],
                         ["packetLength", "productionInterval"])
        self.assertEqual(source["effective"]["parameters"]["packetLength"]["unit"], "b")
        self.assertEqual(source["effective"]["gates"]["out"]["direction"], "output")
        interface = by_type["inet.queueing.contract.IActivePacketSource"]
        self.assertTrue(interface["abstract"])
        self.assertIn("ABSTRACT_INTERFACE",
                      {item["code"] for item in interface["blockers"]})
        host = by_type["inet.node.inet.StandardHost"]
        self.assertEqual(host["configurationStatus"], "BLOCKED")
        self.assertTrue(host["genericInstantiationEligible"])
        self.assertTrue(host["contextCoverage"][0]["nativeOwnedInternals"])
        self.assertEqual(host["contextCoverage"][0]["status"], "SOURCE_SCHEMA_READY")
        self.assertEqual(host["compileStatus"], "NOT_TESTED")
        self.assertEqual(result["coverageSummary"]["declarationCount"], 1274)
        self.assertGreater(result["coverageSummary"]["genericModuleInstanceReady"], 900)
        self.assertEqual(result["coverageSummary"]["nativeExecutionStatus"],
                         "NOT_TESTED_BY_SOURCE_CLASSIFICATION")
        object_parameter = by_type["inet.queueing.classifier.ContentBasedClassifier"]
        self.assertFalse(object_parameter["genericInstantiationEligible"])
        self.assertEqual(object_parameter["contextCoverage"][0]["blockers"], [{
            "code": "UNSUPPORTED_REQUIRED_PARAMETER_TYPE",
            "reference": "packetFilters",
        }])

    def test_unresolved_inheritance_has_specific_blocker(self):
        source = next(row for row in load_classification()["models"]
                      if row["type"] == "inet.queueing.source.ActivePacketSource")
        row = {"type": source["type"], "kind": source["kind"],
               "source": source["source"], "sourceSha256": source["sourceSha256"],
               "inventoryMatched": True, "extends": ["MissingBase"],
               "implements": [], "imports": [], "parameters": [], "gates": [],
               "submodules": [], "connections": None}
        index = {"inetVersion": "4.7.0", "declarations": [row],
                 "inventoryMismatches": [], "inventoryOnlyDeclarations": []}
        inventory = {"inet": {"version": "4.7.0"}, "declarations": [row]}
        result = classify_index(index, inventory)["models"][0]
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["blockers"], [
            {"code": "UNRESOLVED_BASE_TYPE", "reference": "MissingBase"},
        ])
        altered = copy.deepcopy(inventory)
        altered["declarations"][0]["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "unmatched AST source"):
            classify_index(index, altered)
        no_base = copy.deepcopy(index)
        no_base["declarations"][0]["extends"] = []
        no_base["declarations"][0]["gates"] = [{
            "name": "unreviewed", "direction": "output", "isVector": False,
            "sizeExpression": None,
        }]
        gated = classify_index(no_base, inventory)["models"][0]
        self.assertIn("UNBOUND_GATE_CONTRACT",
                      {item["code"] for item in gated["blockers"]})

    def test_opt_in_v3_compilation_reuses_existing_engine_ir_and_renderers(self):
        source = directed_packet_document()
        general = opted_document()
        previous = compile_document(source, INVENTORY)
        model = compile_document(general, INVENTORY)
        # The source-contract ID is fingerprinted, so it intentionally changes
        # the generated network identity while leaving rendered native content
        # (other than that identity) and INI configuration untouched.
        network = re.compile(r"network SimNetwork_[0-9a-f]{12}")
        self.assertEqual(network.sub("network SimNetwork_<fingerprint>", model.ned_source),
                         network.sub("network SimNetwork_<fingerprint>", previous.ned_source))
        ini_network = re.compile(r"sim\.generated\.SimNetwork_[0-9a-f]{12}")
        self.assertEqual(ini_network.sub("sim.generated.SimNetwork_<fingerprint>", model.ini_source),
                         ini_network.sub("sim.generated.SimNetwork_<fingerprint>", previous.ini_source))

    def test_pinned_source_schema_exposes_native_owned_compound_instance(self):
        host_type = "inet.node.inet.StandardHost"
        doc = {
            "schemaVersion": 3, "id": "generic-compound-instance", "revision": 0,
            "elements": [{"id": "host", "kind": "network.module", "properties": {
                "binding": {"engine": "inet", "nedType": host_type,
                            "modelContract": CONTRACT_ID,
                            "gateSizes": {}, "parameters": {}}
            }}],
            "relations": [], "facts": [],
            "simulation": {"simTimeLimit": "1s", "seed": 1},
            "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
        }
        validate_general_model_bindings(doc, INVENTORY)
        model = compile_document(doc, INVENTORY)
        self.assertIn("StandardHost", model.ned_source)
        self.assertNotIn("module SimGroup_", model.ned_source)
        from sim.engine_ir import EngineIR
        plan = EngineIR.from_graph(doc)
        node = next(item for item in plan.nodes if item.identity == "host")
        host_contract = next(row for row in load_classification()["models"]
                             if row["type"] == host_type)
        self.assertEqual(node.model_contract, CONTRACT_ID)
        self.assertEqual(node.model_source_contract_sha256,
                         host_contract["genericSourceContractSha256"])
        self.assertEqual(plan.stable_fingerprint()["modules"][0]["modelSourceContractSha256"],
                         node.model_source_contract_sha256)
        altered = replace(node, model_source_contract_sha256="0" * 64)
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            from sim.engine_ir import validate_engine_ir
            validate_engine_ir(replace(plan, nodes=(altered,)), INVENTORY)

    def test_inet_network_declarations_are_opaque_generic_module_instances(self):
        catalogue = load_classification()
        network_type = "inet.networks.ethernet.LinearNetwork"
        network = next(row for row in catalogue["models"]
                       if row["type"] == network_type)
        self.assertEqual(catalogue["coverageSummary"]["genericModuleInstanceReady"], 1030)
        self.assertTrue(network["genericInstantiationEligible"])
        self.assertEqual(network["contextCoverage"][0]["context"], "module_instance")
        self.assertEqual(network["contextCoverage"][0]["status"], "SOURCE_SCHEMA_READY")
        root = next(context for context in network["contextCoverage"]
                    if context["context"] == "simulation_root")
        self.assertEqual(root["status"], "SOURCE_SCHEMA_READY")
        self.assertEqual(root["nativeValidation"], "REQUIRED")
        self.assertEqual(root["blockers"], [])

        document = {
            "schemaVersion": 3, "id": "generic-network-compound-instance", "revision": 0,
            "elements": [{"id": "topology", "kind": "network.module", "properties": {
                "binding": {"engine": "inet", "nedType": network_type,
                            "modelContract": CONTRACT_ID,
                            "gateSizes": {}, "parameters": {}}
            }}],
            "relations": [], "facts": [],
            "simulation": {"simTimeLimit": "1s", "seed": 1},
            "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
        }
        model = compile_document(document, INVENTORY)
        self.assertIn("LinearNetwork", model.ned_source)
        from sim.engine_ir import EngineIR, validate_engine_ir
        plan = EngineIR.from_graph(document)
        node = next(item for item in plan.nodes if item.identity == "topology")
        self.assertEqual(node.model_source_contract_sha256,
                         network["genericSourceContractSha256"])
        altered = replace(node, model_source_contract_sha256="0" * 64)
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            validate_engine_ir(replace(plan, nodes=(altered,)), INVENTORY)

    def test_general_model_gate_scan_has_bounded_full_document_passes(self):
        # Regression guard for the formerly quadratic N*E gate scan.
        # The general-schema validator is called directly, so the extra
        # source-valid module instances do not need graph-edge fixtures.
        doc = opted_document()
        prototype = next(item for item in doc["elements"]
                         if item["kind"] == "network.module"
                         and item["properties"].get("binding", {}).get("modelContract")
                         == CONTRACT_ID)
        for index in range(12):
            item = copy.deepcopy(prototype)
            item["id"] = "additional-generic-" + str(index)
            doc["elements"].append(item)

        class IterationTracked(list):
            def __init__(self, iterable):
                super().__init__(iterable)
                self.passes = 0

            def __iter__(self):
                self.passes += 1
                return super().__iter__()

        tracked = IterationTracked(doc["elements"])
        doc["elements"] = tracked
        validate_general_model_bindings(doc, INVENTORY)
        self.assertEqual(tracked.passes, 2,
                         "gate validation must index elements once, not rescan per module")

        # Indexing must not silently skip an invalid gate attached to a
        # generic module; unrelated parent gates are not that module's gates.
        broken = copy.deepcopy(doc)
        broken["elements"] = list(broken["elements"])
        broken["elements"].append({
            "id": "invalid-protocol-gate",
            "kind": "network.gate",
            "parentId": prototype["id"],
            "properties": {"binding": {"gate": "nonexistentGate"},
                           "direction": "input"},
        })
        with self.assertRaisesRegex(DocumentError, "INVALID_NED_GATE"):
            validate_general_model_bindings(broken, INVENTORY)

    def test_general_source_index_preserves_drift_and_is_linear_in_inventory(self):
        # The source catalogue has a cached type index; each compilation
        # must nevertheless build a FRESH index of its own pinned inventory.
        # This counts iterations rather than timing, avoiding flaky CI.
        from sim.engine_ir import EngineIR, validate_engine_ir

        class TrackedDeclarations(list):
            def __init__(self, iterable):
                super().__init__(iterable)
                self.passes = 0

            def __iter__(self):
                self.passes += 1
                return super().__iter__()

        doc = opted_document()
        original = next(row for row in doc["elements"]
                        if row["kind"] == "network.module"
                        and row["properties"]["binding"].get("modelContract")
                        == CONTRACT_ID)
        for count in range(10):
            new_node = copy.deepcopy(original)
            new_node["id"] = "indexed-model-" + str(count)
            doc["elements"].append(new_node)
        tracked = TrackedDeclarations(INVENTORY["declarations"])
        indexed_inventory = dict(INVENTORY, declarations=tracked)
        validate_general_model_bindings(doc, indexed_inventory)
        self.assertEqual(tracked.passes, 1)
        tracked.passes = 0
        validate_engine_ir(EngineIR.from_graph(doc), indexed_inventory)
        self.assertEqual(tracked.passes, 1)

        # Neither the cached model index nor an earlier successful call may
        # make a caller-provided inventory mutation invisible.
        tampered = copy.deepcopy(INVENTORY)
        ancestor = next(row for row in tampered["declarations"]
                        if row["type"] == "inet.queueing.base.PacketSourceBase")
        ancestor["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            validate_general_model_bindings(doc, tampered)
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            validate_engine_ir(EngineIR.from_graph(doc), tampered)

    def test_repeated_generic_models_verify_source_once_per_invocation(self):
        from unittest.mock import patch
        from sim import ned_source_classification as source
        from sim.engine_ir import EngineIR, validate_engine_ir

        doc = opted_document()
        prototype = next(item for item in doc["elements"]
                         if item["kind"] == "network.module"
                         and item["properties"]["binding"].get("modelContract")
                         == CONTRACT_ID)
        for index in range(20):
            node = copy.deepcopy(prototype)
            node["id"] = "repeat-source-" + str(index)
            doc["elements"].append(node)
        types = {
            item["properties"]["binding"]["nedType"]
            for item in doc["elements"]
            if item["kind"] == "network.module"
            and item["properties"]["binding"].get("modelContract") == CONTRACT_ID
        }
        original = source._validate_generic_source_lineage
        with patch.object(source, "_validate_generic_source_lineage",
                          wraps=original) as spy:
            validate_general_model_bindings(doc, INVENTORY)
            self.assertEqual(spy.call_count, len(types))
        plan = EngineIR.from_graph(doc)
        with patch.object(source, "_validate_generic_source_lineage",
                          wraps=original) as spy:
            validate_engine_ir(plan, INVENTORY)
            self.assertEqual(spy.call_count, len(types))

        # A new invocation must revalidate every source lineage.
        altered = copy.deepcopy(INVENTORY)
        ancestor = next(row for row in altered["declarations"]
                        if row["type"] == "inet.queueing.base.PacketSourceBase")
        ancestor["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            validate_general_model_bindings(doc, altered)
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            validate_engine_ir(plan, altered)

    def test_native_inet_network_selected_as_actual_simulation_root(self):
        from sim.engine_ir import EngineIR, validate_engine_ir
        network_type = "inet.networks.ethernet.LinearNetwork"
        model_contract = next(row for row in load_classification()["models"]
                              if row["type"] == network_type)
        document = {
            "schemaVersion": 3, "id": "native-inet-network-root", "revision": 0,
            "elements": [], "relations": [], "facts": [],
            "simulation": {
                "simTimeLimit": "1s", "seed": 17,
                "nativeRoot": {"nedType": network_type,
                               "modelContract": CONTRACT_ID,
                               "parameters": {"hasGlobalArp": False}},
            },
            "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
        }
        generated = compile_document(document, INVENTORY)
        self.assertEqual(generated.network_type, network_type)
        self.assertIn("network = " + network_type, generated.ini_source)
        self.assertIn("*.hasGlobalArp = false", generated.ini_source)
        self.assertNotIn("network = sim.generated.", generated.ini_source)
        plan = EngineIR.from_graph(document)
        self.assertEqual(plan.native_root.source_contract_sha256,
                         model_contract["genericSourceContractSha256"])
        self.assertEqual(plan.stable_fingerprint()["nativeRoot"]["nedType"],
                         network_type)
        forged = replace(plan.native_root, source_contract_sha256="0" * 64)
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            validate_engine_ir(replace(plan, native_root=forged), INVENTORY)

        for root_type in ("inet.node.inet.StandardHost",
                          "inet.common.Cable", "inet.queueing.contract.IPacketFlow"):
            invalid = copy.deepcopy(document)
            invalid["simulation"]["nativeRoot"]["nedType"] = root_type
            with self.assertRaises(DocumentError):
                compile_document(invalid, INVENTORY)

        mixed = copy.deepcopy(document)
        mixed["elements"] = [{"id": "unexpected", "kind": "network.module",
                               "properties": {}}]
        with self.assertRaisesRegex(DocumentError, "ROOT_GRAPH_CONFLICT"):
            compile_document(mixed, INVENTORY)
        overridden = copy.deepcopy(document)
        overridden["inetOverrides"] = {
            "status": "NOT_SEMANTICALLY_BOUND", "settings": [{
                "scope": "global", "path": "foo", "value": 1,
            }],
        }
        with self.assertRaisesRegex(DocumentError, "UNOWNED_MODEL_OVERRIDE"):
            compile_document(overridden, INVENTORY)
        captured = copy.deepcopy(document)
        captured["simulation"]["nativeRoot"]["parameters"] = {"recordPcap": True}
        with self.assertRaisesRegex(DocumentError, "UNSAFE_NATIVE_ROOT_PARAMETER"):
            compile_document(captured, INVENTORY)
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_NATIVE_ROOT_CAPTURE"):
            compile_document(document, INVENTORY, record_pcap=True)

    def test_native_linear_root_icmp_probe_is_strict_and_source_attested(self):
        from sim.engine_ir import EngineIR, validate_engine_ir
        source = {
            "schemaVersion": 3, "id": "native-ping-proof", "revision": 0,
            "elements": [], "relations": [], "facts": [],
            "simulation": {"simTimeLimit": "4s", "seed": 17,
                           "nativeRoot": {
                               "nedType": "inet.networks.ethernet.LinearNetwork",
                               "modelContract": CONTRACT_ID,
                               "parameters": {},
                               "applications": [{
                                   "id": "probe-client", "kind": "network.traffic.icmp",
                                   "kindVersion": 2, "modulePath": "client",
                                   "data": {"destinationModule": "server", "count": 3},
                               }]}},
            "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
        }
        model = compile_document(source, INVENTORY)
        self.assertEqual(model.network_type, "inet.networks.ethernet.LinearNetwork")
        self.assertEqual(model.module_names, {"client": "client"})
        for expected in (
            '*.client.numApps = 1',
            '*.client.app[0].typename = "PingApp"',
            '*.client.app[0].destAddr = "server"',
            '*.client.app[0].count = 3',
            '*.client.app[0].startTime = 1s',
            '*.client.app[0].sendInterval = 0.25s',
        ):
            self.assertIn(expected, model.ini_source)
        # Reverse source/destination must bind distinct native scalar paths;
        # this is a compiler contract, not a claim of native reply proof.
        inverse = copy.deepcopy(source)
        inverse["simulation"]["nativeRoot"]["applications"] = [{
            "id": "probe-server", "kind": "network.traffic.icmp",
            "kindVersion": 2, "modulePath": "server",
            "data": {"destinationModule": "client", "count": 2},
        }]
        reverse = compile_document(inverse, INVENTORY)
        self.assertEqual(reverse.module_names, {"server": "server"})
        self.assertIn('*.server.app[0].typename = "PingApp"', reverse.ini_source)
        self.assertIn('*.server.app[0].destAddr = "client"', reverse.ini_source)
        self.assertIn('*.server.app[0].count = 2', reverse.ini_source)
        self.assertNotIn('*.client.app[0].typename = "PingApp"', reverse.ini_source)
        conditional = copy.deepcopy(source)
        conditional["simulation"]["nativeRoot"]["moduleParameters"] = {
            "client": {"hasStatus": True},
            "server": {"numApps": 0},
            "client.interfaceTable": {"displayAddresses": True},
            "client.status": {"initialStatus": "UP"},
        }
        merged = compile_document(conditional, INVENTORY)
        self.assertEqual(merged.module_names, {"client": "client"})
        self.assertIn('*.client.app[0].typename = "PingApp"', merged.ini_source)
        self.assertIn('*.client.interfaceTable.displayAddresses = true', merged.ini_source)
        self.assertIn('*.client.hasStatus = true', merged.ini_source)
        self.assertIn('*.client.status.initialStatus = "UP"', merged.ini_source)
        # Requiring a second authored numApps contradicts probe ownership.
        rejected = copy.deepcopy(conditional)
        rejected["simulation"]["nativeRoot"]["moduleParameters"]["client"]["numApps"] = 1
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(rejected, INVENTORY)
        plan = EngineIR.from_graph(source)
        self.assertEqual(plan.native_root.applications[0].data["count"], 3)
        self.assertEqual(plan.stable_fingerprint()["nativeRoot"]["applications"][0]["data"]["count"], 3)
        for edit, code in (
            (lambda doc: doc["simulation"]["nativeRoot"]["applications"][0]["data"].update({"count": True}),
             "INVALID_NATIVE_ROOT_APPLICATION"),
            (lambda doc: doc["simulation"]["nativeRoot"]["applications"][0]["data"].update({"count": 17}),
             "INVALID_NATIVE_ROOT_APPLICATION"),
            (lambda doc: doc["simulation"]["nativeRoot"]["applications"][0]["data"].update({"destinationModule": "client"}),
             "INVALID_NATIVE_ROOT_APPLICATION"),
            (lambda doc: doc["simulation"]["nativeRoot"]["applications"][0].update({"modulePath": "switch"}),
             "NOT_SEMANTICALLY_BOUND"),
            (lambda doc: doc["simulation"]["nativeRoot"]["applications"][0]["data"].update({"ini": "arbitrary"}),
             "INVALID_NATIVE_ROOT_APPLICATION"),
            (lambda doc: doc["simulation"]["nativeRoot"].update({
                "nedType": "inet.networks.ppp.LinearNetwork"}),
             "UNSUPPORTED_ROOT_APPLICATION"),
            (lambda doc: doc["simulation"]["nativeRoot"].update({
                "moduleParameters": {"client": {"numApps": 1}}}),
             "DUPLICATE_SEMANTIC_AUTHORITY"),
        ):
            with self.subTest(code=code):
                invalid = copy.deepcopy(source)
                edit(invalid)
                with self.assertRaisesRegex(DocumentError, code):
                    compile_document(invalid, INVENTORY)
        from sim.binding_registry import GRAPH_BINDINGS
        from sim.inet_icmp_traffic_binding import BINDING_ID
        adapterless = tuple(item for item in GRAPH_BINDINGS if item.id != BINDING_ID)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(source, INVENTORY, bindings=adapterless)
        wrong_kind_version = copy.deepcopy(source)
        wrong_kind_version["simulation"]["nativeRoot"]["applications"][0]["kindVersion"] = 1
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(wrong_kind_version, INVENTORY)
        unknown_app = copy.deepcopy(source)
        unknown_app["simulation"]["nativeRoot"]["applications"][0]["kind"] = "network.traffic.unknown"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(unknown_app, INVENTORY)
        wrong_engine = copy.deepcopy(INVENTORY)
        wrong_engine["inet"]["version"] = "4.8.0"
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            compile_document(source, wrong_engine)
        from dataclasses import replace as dataclass_replace
        icmp = next(item for item in GRAPH_BINDINGS if item.id == BINDING_ID)
        duplicate_owner = dataclass_replace(icmp, id="duplicate-icmp-owner")
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
            compile_document(source, INVENTORY, bindings=(*GRAPH_BINDINGS, duplicate_owner))
        self.assertNotIn("PingApp", __import__("pathlib").Path("sim/ini_renderer.py").read_text())

    def test_native_linear_root_two_concurrent_ping_apps_are_source_bound(self):
        from sim.engine_ir import EngineIR, validate_engine_ir
        doc = {
            "schemaVersion": 3, "id": "native-two-ping-apps", "revision": 0,
            "elements": [], "relations": [], "facts": [],
            "simulation": {"simTimeLimit": "4s", "seed": 17,
                           "nativeRoot": {
                               "nedType": "inet.networks.ethernet.LinearNetwork",
                               "modelContract": CONTRACT_ID,
                               "parameters": {},
                               "applications": [
                                   {"id": "probe-client", "kind": "network.traffic.icmp",
                                    "kindVersion": 2, "modulePath": "client",
                                    "data": {"destinationModule": "server", "count": 3}},
                                   {"id": "probe-server", "kind": "network.traffic.icmp",
                                    "kindVersion": 2, "modulePath": "server",
                                    "data": {"destinationModule": "client", "count": 3}},
                               ]}},
            "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
        }
        model = compile_document(doc, INVENTORY)
        self.assertEqual(model.module_names, {"client": "client", "server": "server"})
        for source, target in (("client", "server"), ("server", "client")):
            for expected in (
                f"*.{source}.numApps = 1",
                f'*.{source}.app[0].typename = "PingApp"',
                f'*.{source}.app[0].destAddr = "{target}"',
                f"*.{source}.app[0].count = 3",
                f"*.{source}.app[0].startTime = 1s",
                f"*.{source}.app[0].sendInterval = 0.25s",
            ):
                self.assertIn(expected, model.ini_source)
        backward = copy.deepcopy(doc)
        backward["simulation"]["nativeRoot"]["applications"].reverse()
        self.assertEqual(compile_document(backward, INVENTORY).ini_source, model.ini_source)
        self.assertEqual(EngineIR.from_graph(backward).stable_fingerprint(),
                         EngineIR.from_graph(doc).stable_fingerprint())
        plan = EngineIR.from_graph(doc)
        self.assertEqual(len(plan.native_root.applications), 2)
        empty = copy.deepcopy(doc)
        empty["simulation"]["nativeRoot"]["applications"] = []
        self.assertEqual(compile_document(empty, INVENTORY).compile_manifest["support"]
                         ["configuredNativeRootApplications"], [])
        for kind in ("three", "duplicate_source", "legacy_conflict",
                     "wrong_count", "bad_source", "authored_numapps", "wrong_type"):
            changed = copy.deepcopy(doc)
            root = changed["simulation"]["nativeRoot"]
            if kind == "empty":
                root["applications"] = []
            elif kind == "three":
                extra = copy.deepcopy(root["applications"][0])
                extra["id"] = "probe-third"
                extra["modulePath"] = "client"
                root["applications"].append(extra)
            elif kind == "duplicate_source":
                root["applications"][1]["modulePath"] = "client"
                root["applications"][1]["data"]["destinationModule"] = "server"
            elif kind == "legacy_conflict":
                root["applications"][1]["id"] = root["applications"][0]["id"]
            elif kind == "wrong_count":
                root["applications"][1]["data"]["count"] = True
            elif kind == "bad_source":
                root["applications"][1]["modulePath"] = "switch"
            elif kind == "authored_numapps":
                root["moduleParameters"] = {"server": {"numApps": 1}}
            else:
                root["applications"] = {"source": "client"}
            with self.subTest(kind=kind):
                with self.assertRaises(DocumentError):
                    compile_document(changed, INVENTORY)

    def test_native_root_source_bound_direct_submodule_parameters(self):
        from sim.engine_ir import EngineIR, validate_engine_ir
        from sim.native_root_contract import (resolve_native_direct_child,
                                              resolve_native_module_path)
        ethernet = "inet.networks.ethernet.LinearNetwork"
        self.assertEqual(resolve_native_direct_child(ethernet, "client"),
                         "inet.node.inet.StandardHost")
        self.assertEqual(resolve_native_direct_child(ethernet, "switch"),
                         "inet.node.ethernet.EthernetSwitch")
        self.assertEqual(resolve_native_direct_child("inet.networks.ppp.LinearNetwork",
                                                     "router"),
                         "inet.node.inet.Router")
        self.assertEqual(resolve_native_module_path(ethernet, "client.interfaceTable"),
                         ("inet.node.inet.StandardHost",
                          "inet.networklayer.common.InterfaceTable"))
        with self.assertRaisesRegex(DocumentError, "INVALID_ROOT_CHILD"):
            resolve_native_direct_child(ethernet, "client.interfaceTable")
        doc = {
            "schemaVersion": 3, "id": "pinned-native-submodules", "revision": 0,
            "elements": [], "relations": [], "facts": [],
            "simulation": {"simTimeLimit": "1s", "seed": 19,
                           "nativeRoot": {
                               "nedType": ethernet, "modelContract": CONTRACT_ID,
                               "parameters": {"hasGlobalArp": False},
                               "moduleParameters": {
                                   "server": {"numApps": 0},
                                   "client": {"numApps": 0, "hasIpv4": True,
                                              "hasStatus": True},
                                   "client.status": {"initialStatus": "UP"},
                                   "switch": {"numApps": 0},
                                   "client.interfaceTable": {"displayAddresses": True},
                               },
                           }},
            "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
        }
        generated = compile_document(doc, INVENTORY)
        self.assertEqual(generated.network_type, ethernet)
        self.assertIn("*.client.hasIpv4 = true", generated.ini_source)
        self.assertIn("*.client.numApps = 0", generated.ini_source)
        self.assertIn("*.server.numApps = 0", generated.ini_source)
        self.assertIn("*.switch.numApps = 0", generated.ini_source)
        self.assertIn("*.client.interfaceTable.displayAddresses = true",
                      generated.ini_source)
        self.assertIn("*.client.hasStatus = true", generated.ini_source)
        self.assertIn('*.client.status.initialStatus = "UP"', generated.ini_source)
        self.assertLess(generated.ini_source.index("*.client.numApps"),
                        generated.ini_source.index("*.server.numApps"))
        plan = EngineIR.from_graph(doc)
        fingerprint = plan.stable_fingerprint()["nativeRoot"]["moduleParameters"]
        self.assertEqual([x["slot"] for x in fingerprint],
                         ["client", "client.interfaceTable", "client.status",
                          "server", "switch"])
        nested = next(x for x in fingerprint if x["slot"] == "client.interfaceTable")
        self.assertEqual([x["slot"] for x in nested["pathSourceLineage"]],
                         ["client", "interfaceTable"])
        self.assertTrue(all(x["modelSourceContractSha256"]
                            for x in nested["pathSourceLineage"]))
        self.assertTrue(all(x["modelSourceContractSha256"]
                            for x in fingerprint))
        forged = replace(plan.native_root.module_bindings[0],
                         source_contract_sha256="0" * 64)
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            validate_engine_ir(replace(plan, native_root=replace(
                plan.native_root,
                module_bindings=(forged,) + plan.native_root.module_bindings[1:]
            )), INVENTORY)
        nested_binding = next(x for x in plan.native_root.module_bindings
                              if x.slot == "client.interfaceTable")
        broken_steps = list(nested_binding.path_source_lineage)
        broken_steps[0] = (broken_steps[0][0], broken_steps[0][1], "0" * 64)
        broken_binding = replace(nested_binding,
                                 path_source_lineage=tuple(broken_steps))
        broken_bindings = tuple(broken_binding if x is nested_binding else x
                                for x in plan.native_root.module_bindings)
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            validate_engine_ir(replace(plan, native_root=replace(
                plan.native_root, module_bindings=broken_bindings
            )), INVENTORY)
        reordered = copy.deepcopy(doc)
        bindings = reordered["simulation"]["nativeRoot"]["moduleParameters"]
        reordered["simulation"]["nativeRoot"]["moduleParameters"] = {
            k: bindings[k] for k in reversed(list(bindings))
        }
        self.assertEqual(EngineIR.from_graph(reordered).stable_fingerprint(),
                         plan.stable_fingerprint())
        # A caller cannot spoof condition truth by tampering with EngineIR
        # after validated document compilation.
        conditional_off = []
        for binding in plan.native_root.module_bindings:
            if binding.slot == "client":
                parameters = dict(binding.parameters)
                parameters["hasStatus"] = False
                conditional_off.append(replace(binding, parameters=parameters))
            else:
                conditional_off.append(binding)
        with self.assertRaisesRegex(DocumentError, "UNVERIFIED_ROOT_CHILD"):
            validate_engine_ir(replace(plan, native_root=replace(
                plan.native_root, module_bindings=tuple(conditional_off)
            )), INVENTORY)
        ppp = copy.deepcopy(doc)
        ppp["simulation"]["nativeRoot"]["nedType"] = "inet.networks.ppp.LinearNetwork"
        ppp["simulation"]["nativeRoot"]["moduleParameters"] = {
            "client": {"numApps": 0}, "router": {"hasIpv4": True},
        }
        self.assertIn("*.router.hasIpv4 = true",
                      compile_document(ppp, INVENTORY).ini_source)

        for edit, code in (
            (lambda root: root["moduleParameters"].update({"absent": {"numApps": 0}}),
             "UNKNOWN_ROOT_CHILD"),
            (lambda root: root["moduleParameters"].update({"client[0]": {"numApps": 0}}),
             "INVALID_ROOT_CHILD"),
            (lambda root: root["moduleParameters"].update({"client.foo": {"numApps": 0}}),
             "UNKNOWN_ROOT_CHILD"),
            (lambda root: root["moduleParameters"].update({"client..interfaceTable": {"displayAddresses": True}}),
             "INVALID_ROOT_CHILD"),
            (lambda root: root["moduleParameters"]["client"].update({"hasStatus": False}),
             "UNVERIFIED_ROOT_CHILD"),
            (lambda root: root["moduleParameters"]["client"].pop("hasStatus"),
             "UNVERIFIED_ROOT_CHILD"),
            (lambda root: root["moduleParameters"]["client"].update({"hasStatus": 1}),
             "UNVERIFIED_ROOT_CHILD"),
            (lambda root: root["moduleParameters"].update({"client.environment": {"namespace": "demo"}}),
             "UNVERIFIED_ROOT_CHILD"),
            (lambda root: root["moduleParameters"].update({"client.tcp": {"displayStringTextFormat": ""}}),
             "UNVERIFIED_ROOT_CHILD"),
            (lambda root: root["moduleParameters"].update({"client.interfaceTable.foo": {"displayAddresses": True}}),
             "UNVERIFIED_ROOT_CHILD"),
            (lambda root: root["moduleParameters"].update({"client.interfaceTable.unknown.leaf.next": {"foo": True}}),
             "INVALID_ROOT_CHILD"),
            (lambda root: root["moduleParameters"].update({"client.interfaceTable": {"recordPcap": True}}),
             "UNSAFE_NATIVE_ROOT_PARAMETER"),
            (lambda root: root["moduleParameters"].update({"pcapRecorder": {"numApps": 0}}),
             "UNVERIFIED_ROOT_CHILD"),
            # Preserve the independent client.status conditional parent.
            # Replacing the complete client mapping would trigger that
            # unrelated guard first and mask the requested diagnostic.
            (lambda root: root["moduleParameters"]["client"].update({"numApps": True}),
             "INVALID_NED_PARAMETER"),
            (lambda root: root["moduleParameters"]["client"].update({"imaginary": 1}),
             "UNKNOWN_NED_PARAMETER"),
            (lambda root: root["moduleParameters"]["client"].update({"recordPcap": True}),
             "UNSAFE_NATIVE_ROOT_PARAMETER"),
            (lambda root: root["moduleParameters"]["client"].update({"numPcapRecorders": 1}),
             "UNSAFE_NATIVE_ROOT_PARAMETER"),
            (lambda root: root.update({"moduleParameters": []}),
             "INVALID_GRAPH"),
            (lambda root: root["moduleParameters"].update({"client": []}),
             "INVALID_GRAPH"),
        ):
            with self.subTest(code=code):
                invalid = copy.deepcopy(doc)
                edit(invalid["simulation"]["nativeRoot"])
                with self.assertRaisesRegex(DocumentError, code):
                    compile_document(invalid, INVENTORY)
        # The positive fixture explicitly enables hasIpv4. To test the
        # conditional gate, disable it first instead of asserting that an
        # enabled IPv4 child is absent (an unrelated required-parameter error).
        ipv4_disabled = copy.deepcopy(doc)
        ipv4_bindings = ipv4_disabled["simulation"]["nativeRoot"]["moduleParameters"]
        ipv4_bindings["client"]["hasIpv4"] = False
        ipv4_bindings["client.ipv4"] = {"displayAddresses": True}
        with self.assertRaisesRegex(DocumentError, "UNVERIFIED_ROOT_CHILD"):
            compile_document(ipv4_disabled, INVENTORY)

        altered = copy.deepcopy(INVENTORY)
        row = next(item for item in altered["declarations"]
                   if item["type"] == "inet.node.inet.StandardHost")
        row["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            compile_document(doc, altered)
        altered_intermediate = copy.deepcopy(INVENTORY)
        intermediate = next(row for row in altered_intermediate["declarations"]
                            if row["type"] == "inet.node.inet.StandardHost")
        intermediate["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            compile_document(doc, altered_intermediate)
        baseline = copy.deepcopy(doc)
        del baseline["simulation"]["nativeRoot"]["moduleParameters"]
        self.assertNotEqual(compile_document(doc, INVENTORY).network_type,
                            "sim.generated")
        self.assertNotIn("*.client.numApps", compile_document(baseline, INVENTORY).ini_source)

    def test_pinned_omnet_channel_lineage_compiles_with_typed_inherited_parameters(self):
        catalogue = load_classification()
        channel_type = "inet.common.misc.ThruputMeteringChannel"
        channel = next(row for row in catalogue["models"]
                       if row["type"] == channel_type)
        self.assertTrue(channel["genericChannelEligible"])
        self.assertEqual(catalogue["coverageSummary"]["genericConnectionChannelReady"], 13)
        self.assertEqual(channel["effective"]["parameters"]["datarate"]["type"], "double")
        self.assertEqual(channel["effective"]["parameters"]["datarate"]["unit"], "bps")
        self.assertTrue(channel["effective"]["parameters"]["datarate"]["isMutable"])
        self.assertEqual(channel["sourceLineage"][-1]["type"], "ned.DatarateChannel")

        document = directed_packet_document()
        relation = next(item for item in document["relations"]
                        if item["kind"] == "network.directed-connection")
        relation["properties"].update({
            "channelType": channel_type,
            "channelModelContract": CONTRACT_ID,
            "channelParameters": {"datarate": {"type": "quantity", "value": "1Mbps"}},
        })
        model = compile_document(document, INVENTORY)
        self.assertIn("ThruputMeteringChannel", model.ned_source)
        self.assertIn("datarate = 1Mbps;", model.ned_source)
        from sim.engine_ir import EngineIR, validate_engine_ir
        plan = EngineIR.from_graph(document)
        connection = plan.connections[0]
        self.assertEqual(connection.channel_source_contract_sha256,
                         channel["genericSourceContractSha256"])
        forged = replace(connection, channel_source_contract_sha256="0" * 64)
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            validate_engine_ir(replace(plan, connections=(forged,)), INVENTORY)

        invalid = copy.deepcopy(document)
        invalid["relations"][0]["properties"]["channelParameters"] = {"datarate": 1}
        with self.assertRaisesRegex(DocumentError, "INVALID_NED_PARAMETER"):
            compile_document(invalid, INVENTORY)
        for incompatible in (
            {"type": "quantity", "value": "100B"},
            {"type": "duration", "value": "1s"},
        ):
            invalid = copy.deepcopy(document)
            invalid["relations"][0]["properties"]["channelParameters"] = {
                "datarate": incompatible}
            with self.subTest(datarate=incompatible):
                with self.assertRaisesRegex(DocumentError, "INVALID_NED_PARAMETER"):
                    compile_document(invalid, INVENTORY)

        physical = copy.deepcopy(document)
        physical["relations"][0]["kind"] = "network.physical-link"
        with self.assertRaisesRegex(DocumentError, "INVALID_CHANNEL_CONTRACT"):
            compile_document(physical, INVENTORY)

        drifted = copy.deepcopy(INVENTORY)
        base = next(row for row in drifted["declarations"]
                    if row["type"] == "inet.common.Cable")
        base["sourceSha256"] = "0" * 64
        eth = copy.deepcopy(document)
        eth["relations"][0]["properties"].update({
            "channelType": "inet.node.ethernet.Eth100M",
            "channelParameters": {},
        })
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            compile_document(eth, drifted)

    def test_unreviewed_application_gates_use_exact_generic_source_contract(self):
        app_type = "inet.applications.udpapp.UdpBasicApp"
        doc = {
            "schemaVersion": 3, "id": "generic-udp-socket-gates", "revision": 0,
            "elements": [{"id": "app", "kind": "network.module", "properties": {
                "binding": {"engine": "inet", "nedType": app_type,
                            "modelContract": CONTRACT_ID, "gateSizes": {},
                            "parameters": {
                                "destPort": 9000,
                                "interfaceTableModule": "interfaceTable",
                                "messageLength": {"type": "quantity", "value": "100B"},
                                "sendInterval": {"type": "duration", "value": "1s"},
                            }}
            }},
                {"id": "app-in", "kind": "network.gate", "parentId": "app",
                 "properties": {"direction": "input", "binding": {"gate": "socketIn"}}},
                {"id": "app-out", "kind": "network.gate", "parentId": "app",
                 "properties": {"direction": "output", "binding": {"gate": "socketOut"}}},
            ],
            "relations": [], "facts": [],
            "simulation": {"simTimeLimit": "1s", "seed": 1},
            "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
        }
        app = next(row for row in load_classification()["models"]
                   if row["type"] == app_type)
        self.assertIn("UNBOUND_GATE_CONTRACT", {x["code"] for x in app["blockers"]})
        self.assertTrue(app["genericInstantiationEligible"])
        validate_general_model_bindings(doc, INVENTORY)
        validate_physical_execution(doc, INVENTORY)
        model = compile_document(doc, INVENTORY)
        self.assertIn("UdpBasicApp", model.ned_source)
        for incompatible in ("1Mbps", "1.5B"):
            invalid = copy.deepcopy(doc)
            invalid["elements"][0]["properties"]["binding"]["parameters"][
                "messageLength"]["value"] = incompatible
            with self.subTest(messageLength=incompatible):
                with self.assertRaisesRegex(DocumentError, "INVALID_NED_PARAMETER"):
                    compile_document(invalid, INVENTORY)
        with self.assertRaisesRegex(DocumentError, "INVALID_NED_GATE"):
            validate_generic_model_gate(app_type, "socketOut", "input",
                                        indexed=False, inventory=INVENTORY)

    def test_wildcard_imports_resolve_top_level_source_inheritance(self):
        base = {
            "type": "inet.testbase.Parent", "kind": "module",
            "source": "src/test/Parent.ned", "sourceSha256": "a" * 64,
            "inventoryMatched": True, "extends": [], "implements": [],
            "imports": [], "innerTypes": [],
            "parameters": [{"name": "required", "type": "int",
                            "declaredValue": None, "isDefault": False,
                            "isPattern": False, "properties": []}],
            "gates": [], "submodules": [], "connections": None,
        }
        child = {**base, "type": "inet.testchild.Child",
                 "source": "src/test/Child.ned", "sourceSha256": "b" * 64,
                 "imports": ["inet.testbase.*"], "extends": ["Parent"],
                 "parameters": []}
        inventory = {"inet": {"version": "4.7.0"}, "declarations": [
            {key: base[key] for key in ("type", "kind", "source", "sourceSha256")},
            {key: child[key] for key in ("type", "kind", "source", "sourceSha256")},
        ]}
        index = {"inetVersion": "4.7.0", "declarations": [base, child],
                 "inventoryMismatches": [], "inventoryOnlyDeclarations": []}
        rows = {row["type"]: row for row in classify_index(index, inventory)["models"]}
        resolved = rows[child["type"]]
        self.assertEqual(resolved["effective"]["ancestry"], [base["type"]])
        self.assertEqual(resolved["requiredParameters"], ["required"])
        self.assertTrue(resolved["genericInstantiationEligible"])

    def test_source_completeness_does_not_inherit_product_gate_blockers(self):
        base = {"type": "inet.test.Base", "kind": "simple", "source": "src/test.ned",
                "sourceSha256": "a" * 64, "inventoryMatched": True,
                "extends": [], "implements": [], "imports": [], "parameters": [],
                "gates": [{"name": "unreviewed", "direction": "output",
                           "isVector": False, "sizeExpression": None}],
                "submodules": [], "connections": None}
        child = {**base, "type": "inet.test.Child", "extends": ["Base"],
                 "gates": []}
        inventory = {"inet": {"version": "4.7.0"},
                     "declarations": [base, child]}
        for order in ([base, child], [child, base]):
            index = {"inetVersion": "4.7.0", "declarations": order,
                     "inventoryMismatches": [], "inventoryOnlyDeclarations": []}
            rows = {item["type"]: item for item in classify_index(index, inventory)["models"]}
            self.assertTrue(rows["inet.test.Child"]["effective"]["complete"])
            self.assertEqual(rows["inet.test.Child"]["sourceStatus"],
                             "STRUCTURALLY_CLASSIFIED")
            self.assertIn("UNBOUND_GATE_CONTRACT",
                          {item["code"] for item in rows["inet.test.Child"]["blockers"]})

    def test_missing_and_wrong_typed_parameters_fail_before_render(self):
        for edit, code in (
            (lambda binding: binding["parameters"].pop("packetLength"),
             "MISSING_NED_PARAMETER"),
            (lambda binding: binding["parameters"].__setitem__("packetLength", True),
             "INVALID_NED_PARAMETER"),
            (lambda binding: binding["parameters"].__setitem__("unknownField", 1),
             "UNKNOWN_NED_PARAMETER"),
        ):
            with self.subTest(code=code):
                doc = opted_document()
                binding = doc["elements"][0]["properties"]["binding"]
                edit(binding)
                with self.assertRaisesRegex(DocumentError, code):
                    compile_document(doc, INVENTORY)

    def test_abstract_model_and_source_drift_are_rejected(self):
        doc = opted_document()
        doc["elements"][0]["properties"]["binding"]["nedType"] = (
            "inet.queueing.contract.IActivePacketSource")
        with self.assertRaisesRegex(DocumentError, "INVALID_MODULE_TYPE"):
            compile_document(doc, INVENTORY)
        doc = opted_document()
        tampered = copy.deepcopy(INVENTORY)
        row = next(item for item in tampered["declarations"]
                   if item["type"] == "inet.queueing.source.ActivePacketSource")
        row["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            compile_document(doc, tampered)

    def test_unknown_module_wrong_gate_and_reversed_connection_fail(self):
        doc = opted_document()
        doc["elements"][0]["properties"]["binding"]["nedType"] = (
            "inet.queueing.source.AbsentModel")
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_MODEL"):
            compile_document(doc, INVENTORY)
        doc = opted_document()
        gate = next(item for item in doc["elements"] if item["id"] == "producer-out")
        gate["properties"]["binding"]["gate"] = "missingGate"
        with self.assertRaises(DocumentError):
            compile_document(doc, INVENTORY)
        doc = opted_document()
        doc["relations"][0]["sourceId"] = "consumer-in"
        doc["relations"][0]["targetId"] = "producer-out"
        with self.assertRaisesRegex(DocumentError, "INVALID_GATE_DIRECTION"):
            compile_document(doc, INVENTORY)

    def test_unowned_ini_override_cannot_bypass_model_contract(self):
        doc = opted_document()
        doc["inetOverrides"] = {"status": "NOT_SEMANTICALLY_BOUND", "settings": [
            {"scope": "module", "moduleId": "packet-producer",
             "path": "productionInterval", "value": {"type": "duration", "value": "1s"}},
        ]}
        with self.assertRaisesRegex(DocumentError, "UNOWNED_MODEL_OVERRIDE"):
            validate_general_model_bindings(doc, INVENTORY)


if __name__ == "__main__":
    unittest.main()
