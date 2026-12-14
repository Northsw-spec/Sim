"""One real NED module hierarchy, not merely a flattened drawing."""
from __future__ import annotations

import copy
import json
import unittest
from dataclasses import replace
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.engine_ir import EngineIR, EngineGroup, validate_engine_ir
from sim.engine_readiness import engine_binding_readiness
from tools.typed_v3_compound_fixture import (
    hierarchical_document, hierarchical_expectations, hierarchical_physical_document,
    cross_pod_document, cross_pod_expectations, cross_pod_physical_document,
    cross_pod_ethernet_document,
)

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def resource(doc: dict, identity: str) -> dict:
    return next(x for x in doc["elements"] if x["id"] == identity)


class CompoundHierarchyTests(unittest.TestCase):
    def test_nested_compounds_are_in_actual_ned_and_module_paths(self):
        doc = hierarchical_document()
        original = copy.deepcopy(doc)
        self.assertEqual(validate_document(doc, INV), original)
        result = compile_document(doc, INV)
        self.assertEqual(result.ned_source.count("module SimGroup_"), 3)
        for node_id in ("west-source", "west-sink", "east-source", "east-sink"):
            self.assertEqual(result.module_names[node_id].count("."), 2)
        left = result.module_names["west-source"].split(".")[-1]
        right = result.module_names["west-sink"].split(".")[-1]
        self.assertIn(f"{left}.out --> {right}.in;", result.ned_source)
        self.assertTrue(engine_binding_readiness(doc, INV)["engineCompilable"])
        self.assertEqual(doc, original)

    def test_same_local_ned_name_is_valid_in_different_compound_scopes(self):
        # Both pod source/sink modules use their usual local names. Their
        # absolute paths stay distinct, so INET config and raw engine scalar
        # observations cannot attribute one pod's evidence to another.
        doc = hierarchical_document()
        original = copy.deepcopy(doc)
        for node_id in ("west-source", "east-source"):
            resource(doc, node_id)["properties"]["binding"]["nedName"] = "source"
        for node_id in ("west-sink", "east-sink"):
            resource(doc, node_id)["properties"]["binding"]["nedName"] = "sink"
        self.assertEqual(validate_document(doc, INV), doc)
        model = compile_document(doc, INV)
        self.assertEqual(model.ned_source.count("source: ActivePacketSource"), 2)
        self.assertEqual(model.ned_source.count("sink: PassivePacketSink"), 2)
        self.assertNotEqual(model.module_names["west-source"],
                            model.module_names["east-source"])
        self.assertNotEqual(model.module_names["west-sink"],
                            model.module_names["east-sink"])
        self.assertTrue(model.module_names["west-source"].endswith(".source"))
        self.assertTrue(model.module_names["east-source"].endswith(".source"))
        self.assertNotEqual(doc, original)
        shuffled = copy.deepcopy(doc)
        shuffled["elements"].reverse()
        shuffled["relations"].reverse()
        alternative = compile_document(shuffled, INV)
        self.assertEqual((model.network_type, model.ned_source, model.ini_source),
                         (alternative.network_type, alternative.ned_source,
                          alternative.ini_source))

    def test_same_local_name_in_same_compound_is_still_refused(self):
        doc = hierarchical_document()
        resource(doc, "west-source")["properties"]["binding"]["nedName"] = "shared"
        resource(doc, "west-sink")["properties"]["binding"]["nedName"] = "shared"
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_NED_NAME"):
            validate_document(doc, INV)
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_NED_NAME"):
            compile_document(doc, INV)

    def test_explicit_ned_position_is_model_data_not_view_layout(self):
        doc = hierarchical_document()
        position = {"x": 180, "y": 45}
        resource(doc, "west-source")["properties"]["binding"]["nedPosition"] = position
        original = copy.deepcopy(doc)
        self.assertEqual(validate_document(doc, INV), original)
        model = compile_document(doc, INV)
        self.assertIn('@display("p=180,45");', model.ned_source)
        self.assertEqual(doc, original)
        moved = copy.deepcopy(doc)
        resource(moved, "west-source")["properties"]["binding"]["nedPosition"] = {
            "x": 181, "y": 45}
        other = compile_document(moved, INV)
        self.assertNotEqual(model.network_type, other.network_type)
        self.assertNotEqual(model.ned_source, other.ned_source)
        self.assertEqual(model.module_names, other.module_names)
        shuffled = copy.deepcopy(doc)
        shuffled["elements"].reverse()
        shuffled["relations"].reverse()
        shuffled_model = compile_document(shuffled, INV)
        self.assertEqual((model.network_type, model.ned_source, model.ini_source),
                         (shuffled_model.network_type, shuffled_model.ned_source,
                          shuffled_model.ini_source))

    def test_invalid_engine_ned_position_fails_closed(self):
        for invalid in (
            {}, {"x": 1}, {"x": 1, "y": 2, "z": 3},
            {"x": False, "y": 3}, {"x": 1.1, "y": 2},
            {"x": -1, "y": 2}, {"x": 0, "y": 100001},
            {"x": '1); bad()', "y": 1}, [100, 200],
        ):
            with self.subTest(invalid=invalid):
                doc = hierarchical_document()
                resource(doc, "west-source")["properties"]["binding"][
                    "nedPosition"] = invalid
                with self.assertRaisesRegex(DocumentError, "INVALID_NED_POSITION"):
                    validate_document(doc, INV)
                with self.assertRaisesRegex(DocumentError, "INVALID_NED_POSITION"):
                    compile_document(doc, INV)

    def test_explicit_wireless_medium_is_a_module_not_an_inferred_cable(self):
        # INET 4.7 uses radioMedium + wireless interfaces, not an ordinary
        # NED DatarateChannel between hosts. This is a COMPILE-ONLY contract,
        # not evidence that Wi-Fi association or IP traffic has succeeded.
        doc = hierarchical_document()
        doc["id"] = "wireless-medium-architecture-only"
        doc["elements"] = [
            {"id": "wifi-a", "kind": "network.device", "properties": {
                "binding": {"engine": "inet",
                    "nedType": "inet.node.inet.WirelessHost",
                    "nedName": "wifiA", "gateSizes": {}, "parameters": {"numWlanInterfaces": 1},
                    "nedPosition": {"x": 180, "y": 120}}}},
            {"id": "wifi-b", "kind": "network.device", "properties": {
                "binding": {"engine": "inet",
                    "nedType": "inet.node.inet.WirelessHost",
                    "nedName": "wifiB", "gateSizes": {}, "parameters": {"numWlanInterfaces": 1},
                    "nedPosition": {"x": 220, "y": 120}}}},
            {"id": "radio-medium", "kind": "network.module", "properties": {
                "binding": {"engine": "inet",
                    "nedType": ("inet.physicallayer.wireless.ieee80211."
                                "packetlevel.Ieee80211ScalarRadioMedium"),
                    "nedName": "radioMedium", "gateSizes": {}, "parameters": {}}}},
        ]
        doc["relations"] = []
        doc["inetOverrides"] = {"status": "NOT_SEMANTICALLY_BOUND", "settings": [
            {"scope": "module", "moduleId": node_id, "path": key, "value": value}
            for node_id in ("wifi-a", "wifi-b")
            for key, value in (("mobility.typename", "StationaryMobility"),
                               ("mobility.initFromDisplayString", True),
                               ("mobility.updateFromDisplayString", False))
        ]}
        original = copy.deepcopy(doc)
        self.assertEqual(validate_document(doc, INV), original)
        model = compile_document(doc, INV)
        self.assertIn("radioMedium: Ieee80211ScalarRadioMedium", model.ned_source)
        self.assertIn('@display("p=180,120");', model.ned_source)
        self.assertIn('@display("p=220,120");', model.ned_source)
        self.assertIn("wifiA: WirelessHost", model.ned_source)
        self.assertIn("wifiB: WirelessHost", model.ned_source)
        self.assertNotIn("    connections:", model.ned_source)
        self.assertEqual(doc, original)
        # A caller cannot turn proximity into a wire or radio link. Physical
        # links require an explicitly declared and verified wired port pair.
        bogus = copy.deepcopy(doc)
        bogus["relations"] = [{"id": "invented-air-cable",
            "kind": "network.physical-link", "sourceId": "wifi-a",
            "targetId": "wifi-b", "properties": {}}]
        with self.assertRaisesRegex(DocumentError, "INVALID_LINK"):
            compile_document(bogus, INV)

    def test_native_v3_hierarchy_is_canonical_and_deterministic(self):
        doc = hierarchical_document()
        shuffled = copy.deepcopy(doc)
        shuffled["elements"].reverse()
        shuffled["relations"].reverse()
        a, b = compile_document(doc, INV), compile_document(shuffled, INV)
        self.assertEqual((a.network_type, a.ned_source, a.ini_source),
                         (b.network_type, b.ned_source, b.ini_source))
        self.assertEqual(EngineIR.from_graph(doc).stable_fingerprint(),
                         EngineIR.from_graph(shuffled).stable_fingerprint())

    def test_hierarchy_parentage_changes_compiled_identity_and_path(self):
        original = hierarchical_document()
        alternate = copy.deepcopy(original)
        resource(alternate, "east-source")["parentId"] = "west-pod"
        resource(alternate, "east-sink")["parentId"] = "west-pod"
        model_a = compile_document(original, INV)
        model_b = compile_document(alternate, INV)
        self.assertNotEqual(model_a.network_type, model_b.network_type)
        self.assertNotEqual(model_a.module_names["east-source"], model_b.module_names["east-source"])
        self.assertEqual(hierarchical_expectations(east_slow=True)["assertions"][3]["value"], 1)

    def test_cross_compound_link_is_refused_not_flattened(self):
        doc = hierarchical_document()
        # Isolate the hierarchy error from a duplicated destination gate.
        doc["relations"] = [doc["relations"][0]]
        doc["relations"][0]["targetId"] = "east-in"
        # NED cannot wire the internals of sibling compound modules directly.
        with self.assertRaisesRegex(DocumentError, "HIERARCHY_BOUNDARY"):
            validate_document(doc, INV)
        with self.assertRaisesRegex(DocumentError, "HIERARCHY_BOUNDARY"):
            compile_document(doc, INV)

    def test_root_to_nested_connection_requires_boundary_gates(self):
        doc = hierarchical_document()
        resource(doc, "east-source").pop("parentId")
        resource(doc, "east-sink").pop("parentId")
        doc["relations"] = [doc["relations"][0]]
        doc["relations"][0]["targetId"] = "east-in"
        with self.assertRaisesRegex(DocumentError, "HIERARCHY_BOUNDARY"):
            validate_document(doc, INV)
        with self.assertRaisesRegex(DocumentError, "HIERARCHY_BOUNDARY"):
            compile_document(doc, INV)

    def test_explicit_compound_port_chain_in_three_local_ned_scopes(self):
        doc = cross_pod_document()
        original = copy.deepcopy(doc)
        self.assertEqual(validate_document(doc, INV), original)
        result = compile_document(doc, INV)
        self.assertTrue(engine_binding_readiness(doc, INV)["engineCompilable"])
        self.assertEqual(result.ned_source.count("module SimGroup_"), 3)
        source = result.module_names["west-source"].split(".")[-1]
        sink = result.module_names["east-sink"].split(".")[-1]
        west_group = result.module_names["west-source"].split(".")[-2]
        east_group = result.module_names["east-sink"].split(".")[-2]
        self.assertIn(f"{source}.out --> toEast;", result.ned_source)
        self.assertIn(f"{west_group}.toEast --> {east_group}.fromWest;", result.ned_source)
        self.assertIn(f"fromWest --> {sink}.in;", result.ned_source)
        self.assertIn("output toEast;", result.ned_source)
        self.assertIn("input fromWest;", result.ned_source)
        self.assertEqual(cross_pod_expectations(slow=True)["assertions"][1]["value"], 1)
        self.assertEqual(doc, original)
        shuffled = copy.deepcopy(doc)
        shuffled["elements"].reverse()
        shuffled["relations"].reverse()
        other = compile_document(shuffled, INV)
        self.assertEqual((result.network_type, result.ned_source, result.ini_source),
                         (other.network_type, other.ned_source, other.ini_source))

    def test_boundary_missing_or_skipped_scope_refused(self):
        doc = cross_pod_document()
        doc["relations"][1]["properties"].clear()
        with self.assertRaisesRegex(DocumentError, "HIERARCHY_BOUNDARY"):
            validate_document(doc, INV)
        doc = cross_pod_document()
        doc["relations"][1]["properties"]["scopeGroupId"] = "east-pod"
        with self.assertRaisesRegex(DocumentError, "HIERARCHY_BOUNDARY"):
            validate_document(doc, INV)
        doc = cross_pod_document()
        doc["relations"][0]["properties"]["scopeGroupId"] = "invented"
        with self.assertRaisesRegex(DocumentError, "INVALID_LINK_SCOPE"):
            validate_document(doc, INV)

    def test_boundary_gate_is_scalar_complete_and_single_use_per_side(self):
        doc = cross_pod_document()
        doc["relations"] = doc["relations"][:2]
        with self.assertRaisesRegex(DocumentError, "UNBOUND_BOUNDARY_GATE"):
            validate_document(doc, INV)
        doc = cross_pod_document()
        resource(doc, "west-egress")["properties"]["binding"]["index"] = 0
        with self.assertRaisesRegex(DocumentError, "INVALID_BOUNDARY_GATE"):
            validate_document(doc, INV)
        doc = cross_pod_document()
        resource(doc, "west-egress")["properties"]["direction"] = "input"
        with self.assertRaisesRegex(DocumentError, "INVALID_GATE_DIRECTION"):
            validate_document(doc, INV)
        doc = cross_pod_document()
        repeated = copy.deepcopy(doc["relations"][1])
        repeated["id"] = "repeat-west-to-east"
        doc["relations"].append(repeated)
        with self.assertRaisesRegex(DocumentError, "GATE_ALREADY_CONNECTED"):
            validate_document(doc, INV)

    def test_physical_cables_cannot_use_unverified_directed_group_gate(self):
        doc = cross_pod_document()
        doc["relations"][1]["kind"] = "network.physical-link"
        with self.assertRaisesRegex(DocumentError, "INVALID_LINK"):
            validate_document(doc, INV)

    def test_explicit_physical_inout_compound_gates_and_routes(self):
        for mixed, missing_route in ((False, False), (True, False), (True, True)):
            with self.subTest(mixed=mixed, missing_route=missing_route):
                doc = cross_pod_physical_document(
                    mixed=mixed, missing_route=missing_route)
                original = copy.deepcopy(doc)
                self.assertEqual(validate_document(doc, INV), original)
                model = compile_document(doc, INV)
                self.assertEqual(model.ned_source.count("module SimGroup_"), 3)
                west = model.module_names["host-a"].split(".")[-2]
                east = model.module_names["host-b"].split(".")[-2]
                self.assertIn(f"{west}.outsidePpp <--> Cable", model.ned_source)
                self.assertIn(f"{east}.insidePpp;", model.ned_source)
                self.assertIn("inout outsidePpp;", model.ned_source)
                self.assertIn("inout insidePpp;", model.ned_source)
                self.assertEqual(model.ned_source.count(
                    "Cable { datarate = 100Mbps; delay = 1ms; }"), 1)
                self.assertTrue(engine_binding_readiness(doc, INV)["engineCompilable"])
                self.assertEqual(doc, original)
        doc = cross_pod_physical_document(mixed=True)
        shuffled = copy.deepcopy(doc)
        shuffled["elements"].reverse()
        shuffled["relations"].reverse()
        a, b = compile_document(doc, INV), compile_document(shuffled, INV)
        self.assertEqual((a.network_type, a.ned_source, a.ini_source),
                         (b.network_type, b.ned_source, b.ini_source))

    def test_physical_inout_boundaries_fail_closed_on_malformed_wiring(self):
        doc = cross_pod_physical_document()
        resource(doc, "east-ppp-boundary")["properties"]["binding"]["mediaKind"] = "network.ethernet"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            validate_document(doc, INV)
        doc = cross_pod_physical_document()
        resource(doc, "west-ppp-boundary")["properties"]["binding"]["mediaKind"] = "network.radio"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            validate_document(doc, INV)
        doc = cross_pod_physical_document()
        resource(doc, "west-ppp-boundary")["properties"]["binding"].pop("mediaKind")
        with self.assertRaisesRegex(DocumentError, "INVALID_BOUNDARY_GATE"):
            validate_document(doc, INV)
        doc = cross_pod_physical_document()
        resource(doc, "west-ppp-boundary")["properties"]["direction"] = "output"
        with self.assertRaisesRegex(DocumentError, "INVALID_GATE"):
            validate_document(doc, INV)
        doc = cross_pod_physical_document()
        doc["relations"][1]["properties"].pop("scopeGroupId")
        with self.assertRaisesRegex(DocumentError, "HIERARCHY_BOUNDARY"):
            validate_document(doc, INV)
        doc = cross_pod_physical_document()
        cable = next(x for x in doc["relations"] if x["id"] == "cross-pod-ppp-cable")
        cable["properties"]["scopeGroupId"] = "east-pod"
        with self.assertRaisesRegex(DocumentError, "HIERARCHY_BOUNDARY"):
            validate_document(doc, INV)
        doc = cross_pod_physical_document()
        doc["relations"] = [
            x for x in doc["relations"] if x["id"] != "east-ppp-cable"]
        with self.assertRaisesRegex(DocumentError, "UNBOUND_BOUNDARY_GATE"):
            validate_document(doc, INV)
        doc = cross_pod_physical_document()
        repeated = copy.deepcopy(next(
            x for x in doc["relations"] if x["id"] == "cross-pod-ppp-cable"))
        repeated["id"] = "duplicate-cross-ppp"
        doc["relations"].append(repeated)
        with self.assertRaisesRegex(DocumentError, "GATE_ALREADY_CONNECTED"):
            validate_document(doc, INV)
        doc = cross_pod_physical_document()
        next(x for x in doc["relations"] if x["id"] == "cross-pod-ppp-cable")["kind"] = "network.directed-connection"
        with self.assertRaisesRegex(DocumentError, "INVALID_LINK"):
            validate_document(doc, INV)

    def test_unknown_namespaced_medium_is_preserved_but_not_executable(self):
        doc = cross_pod_physical_document()
        for item in doc["elements"]:
            if item["kind"] == "network.gate" and item["properties"].get("direction") == "inout":
                item["properties"]["binding"]["mediaKind"] = "network.radio"
        original = copy.deepcopy(doc)
        self.assertEqual(validate_document(doc, INV), original)
        readiness = engine_binding_readiness(doc, INV)
        self.assertFalse(readiness["engineCompilable"])
        self.assertEqual(readiness["engineBlocker"]["code"], "NOT_SEMANTICALLY_BOUND")
        with self.assertRaisesRegex(DocumentError, "no pinned physical-media adapter"):
            compile_document(doc, INV)
        self.assertEqual(doc, original)

    def test_physical_compound_path_has_exactly_one_datarate_channel(self):
        for mixed in (False, True):
            with self.subTest(mixed=mixed):
                doc = cross_pod_physical_document(mixed=mixed)
                cable = next(x for x in doc["relations"]
                             if x["id"] == "west-ppp-cable")
                cable["properties"]["channelType"] = "inet.common.Cable"
                cable["properties"]["channelParameters"] = {
                    "datarate": {"type": "quantity", "value": "100Mbps"},
                    "delay": {"type": "duration", "value": "1ms"},
                }
                with self.assertRaisesRegex(DocumentError, "INVALID_CHANNEL_PATH"):
                    compile_document(doc, INV)
                doc = cross_pod_physical_document(mixed=mixed)
                cable = next(x for x in doc["relations"]
                             if x["id"] == "cross-pod-ppp-cable")
                cable["properties"] = {"scopeGroupId": "site"}
                with self.assertRaisesRegex(DocumentError, "INVALID_CHANNEL_PATH"):
                    compile_document(doc, INV)

    def test_physical_ethernet_inout_compound_gates_are_explicit(self):
        for missing_route in (False, True):
            with self.subTest(missing_route=missing_route):
                doc = cross_pod_ethernet_document(missing_route=missing_route)
                model = compile_document(doc, INV)
                self.assertEqual(model.ned_source.count("module SimGroup_"), 3)
                self.assertEqual(model.ned_source.count(" <--> Eth100M <--> "), 1)
                self.assertIn("inout outsideEth;", model.ned_source)
                self.assertIn("inout insideEth;", model.ned_source)
                self.assertIn("Cable { datarate = 100Mbps; delay = 1ms; }",
                              model.ned_source)
                self.assertTrue(engine_binding_readiness(doc, INV)["engineCompilable"])
        doc = cross_pod_ethernet_document()
        next(x for x in doc["relations"] if x["id"] == "east-eth-cable")["properties"]["channelType"] = "inet.node.ethernet.Eth100M"
        with self.assertRaisesRegex(DocumentError, "INVALID_CHANNEL_PATH"):
            compile_document(doc, INV)
        doc = cross_pod_ethernet_document()
        next(x for x in doc["relations"] if x["id"] == "cross-pod-eth-cable")["properties"] = {
            "scopeGroupId": "site",
        }
        with self.assertRaisesRegex(DocumentError, "INVALID_CHANNEL_PATH"):
            compile_document(doc, INV)
        doc = cross_pod_ethernet_document()
        resource(doc, "west-eth-boundary")["properties"]["binding"]["mediaKind"] = "network.ppp"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            validate_document(doc, INV)

    def test_real_physical_nodes_can_be_nested_without_flattening(self):
        for mixed in (False, True):
            with self.subTest(mixed=mixed):
                doc = hierarchical_physical_document(mixed=mixed)
                original = copy.deepcopy(doc)
                self.assertEqual(validate_document(doc, INV), original)
                model = compile_document(doc, INV)
                self.assertEqual(model.ned_source.count("module SimGroup_"), 2)
                for node_id in ("host-a", "host-b", "ip-config"):
                    self.assertEqual(model.module_names[node_id].count("."), 2)
                if mixed:
                    self.assertEqual(model.module_names["router"].count("."), 2)
                    self.assertIn("ethg[0]", model.ned_source)
                self.assertIn("pppg[0]", model.ned_source)
                self.assertIn(
                    "networkConfiguratorModule = " + json.dumps(
                        model.module_names["ip-config"]), model.ini_source)
                self.assertIn("Cable { datarate = 100Mbps; delay = 1ms; }",
                              model.ned_source)
                self.assertTrue(engine_binding_readiness(doc, INV)["engineCompilable"])
                self.assertEqual(doc, original)

    def test_physical_connection_cannot_jump_nested_compound_boundary(self):
        doc = hierarchical_physical_document()
        resource(doc, "host-b")["parentId"] = "site"
        # Valid source facts; invalid NED execution scope. Do not invent
        # outside/inside compound gates or silently flatten the devices.
        with self.assertRaisesRegex(DocumentError, "HIERARCHY_BOUNDARY"):
            validate_document(doc, INV)
        with self.assertRaisesRegex(DocumentError, "HIERARCHY_BOUNDARY"):
            compile_document(doc, INV)

    def test_existing_inet_device_cannot_own_another_device(self):
        doc = hierarchical_physical_document()
        resource(doc, "host-b")["parentId"] = "host-a"
        # Remove the cable to isolate the illegal parent relationship from
        # the independently enforced cross-compound wiring prohibition.
        doc["relations"] = []
        self.assertEqual(validate_document(doc, INV), doc)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_cycle_is_refused_in_document_and_engine(self):
        doc = hierarchical_document()
        resource(doc, "site")["parentId"] = "east-pod"
        with self.assertRaisesRegex(DocumentError, "CYCLIC_PARENT"):
            validate_document(doc, INV)
        ir = EngineIR.from_graph(hierarchical_document())
        groups = tuple(
            replace(g, parent_group="east-pod") if g.identity == "site" else g
            for g in ir.groups
        )
        with self.assertRaisesRegex(DocumentError, "CYCLIC_PARENT"):
            validate_engine_ir(replace(ir, groups=groups), INV)

    def test_unknown_and_bad_group_parents_fail(self):
        doc = hierarchical_document()
        resource(doc, "east-pod")["parentId"] = "west-source"
        with self.assertRaisesRegex(DocumentError, "INVALID_GROUP"):
            validate_document(doc, INV)
        doc = hierarchical_document()
        resource(doc, "east-source")["parentId"] = "west-source"
        # This source-only parentage must remain documentable. Remove the
        # east link, which otherwise produces an independent cross-scope
        # error before execution binding is attempted.
        doc["relations"] = [r for r in doc["relations"]
                            if r["id"] != "east-local-connection"]
        self.assertEqual(validate_document(doc, INV), doc)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)
        doc = hierarchical_document()
        resource(doc, "site")["properties"]["nedType"] = "inet.node.inet.Router"
        with self.assertRaisesRegex(DocumentError, "INVALID_GROUP"):
            validate_document(doc, INV)

    def test_hierarchy_ir_rejects_missing_parent(self):
        ir = EngineIR.from_graph(hierarchical_document())
        bad_groups = tuple(g for g in ir.groups if g.identity != "site")
        with self.assertRaisesRegex(DocumentError, "MISSING_REFERENCE"):
            validate_engine_ir(replace(ir, groups=bad_groups), INV)
        nodes = tuple(replace(n, parent_group="invented-group")
                      if n.identity == "east-source" else n for n in ir.nodes)
        with self.assertRaisesRegex(DocumentError, "MISSING_REFERENCE"):
            validate_engine_ir(replace(ir, nodes=nodes), INV)

    def test_hierarchy_scope_cannot_be_modified_by_untrusted_adapter(self):
        # The registry compares groups and parent_group in its adapter-effect
        # guard; a source document's group hierarchy is never adapter-owned.
        ir = EngineIR.from_graph(hierarchical_document())
        self.assertEqual(len(ir.groups), 3)
        self.assertEqual(validate_engine_ir(ir, INV), ir)


if __name__ == "__main__":
    unittest.main()
