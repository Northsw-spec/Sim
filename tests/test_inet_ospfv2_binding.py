"""Declarative OSPFv2 graph facts must be compiled without guessed protocol state."""
from __future__ import annotations

import copy
import json
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.engine_ir import EngineIR
from sim.inet_ospfv2_binding import project_v3_ospfv2_to_ir
from tools.typed_v3_ospf_fixture import typed_ospf_document, nested_typed_ospf_document
from tools.typed_v3_ospf_negative_fixture import typed_ospf_area_mismatch_document

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class OspfSourceBindingTests(unittest.TestCase):
    def test_pinned_reconnect_patch_gates_interface_up_on_down_state(self):
        patch = (ROOT / "tools/inet-4.7.0-ospfv2-carrier.patch").read_text(encoding="utf-8")
        recovery_branch = patch.split("+            else if (ospfRouter != nullptr)", 1)[1]
        guard = "intf->getState() == Ospfv2Interface::DOWN_STATE"
        event = "intf->processEvent(Ospfv2Interface::INTERFACE_UP)"
        self.assertIn(guard, recovery_branch)
        self.assertIn(event, recovery_branch)
        self.assertLess(recovery_branch.index(guard), recovery_branch.index(event))
        # Only DOWN may re-enter the OSPF interface state machine; a repeated
        # UP notification when Full/active cannot initialize it a second time.

    def test_explicit_ospf_xml_and_source_compilation(self):
        doc=typed_ospf_document()
        validated=validate_document(doc,INV)
        generated=compile_document(validated,INV)
        self.assertIn("OSPFASConfig",generated.ini_source)
        self.assertIn("BroadcastInterface",generated.ini_source)
        self.assertIn("PointToPointInterface",generated.ini_source)
        self.assertIn("192.168.60.0",generated.ini_source)
        self.assertIn("RFC1583Compatible",generated.ini_source)

    def test_nested_ospf_xml_uses_exact_scoped_ned_paths_not_leaf_names(self):
        doc = nested_typed_ospf_document()
        original = copy.deepcopy(doc)
        self.assertEqual(validate_document(doc, INV), original)
        plan = EngineIR.from_graph(doc)
        _, _, paths = plan.resolved_ned_names()
        expected = {paths[identity] for identity in ("router-a", "router-b")}
        self.assertEqual(len(expected), 2)
        self.assertTrue(all(name.count(".") == 2 for name in expected))
        configured = project_v3_ospfv2_to_ir(doc, plan, INV)
        xml_settings = [setting for setting in configured.settings
                        if setting.path == "ospf.ospfConfig"]
        self.assertEqual(len(xml_settings), 1)
        root = ET.fromstring(xml_settings[0].value["value"])
        self.assertEqual(root.tag, "OSPFASConfig")
        actual = {node.attrib["name"] for node in root.findall("Router")}
        # INET 4.7 uses Router @name as a node PATH, not merely the
        # NED leaf name. Old code emitted just R1/R2 and would miss
        # the scoped modules or match an unintended same-name peer.
        self.assertEqual(actual, expected)
        self.assertNotIn("R1", actual)
        self.assertNotIn("R2", actual)
        generated = compile_document(doc, INV)
        for router in ("router-a", "router-b"):
            self.assertEqual(generated.module_names[router], paths[router])
            self.assertIn(paths[router], generated.ini_source)
        self.assertEqual(original, doc)

    def test_nested_ospf_xml_node_paths_ignore_fact_and_element_order(self):
        doc = nested_typed_ospf_document()
        shuffled = copy.deepcopy(doc)
        shuffled["elements"].reverse()
        shuffled["relations"].reverse()
        shuffled["facts"].reverse()
        # Canonical v3 projection and OSPF XML must ignore irrelevant
        # element, relation, and fact list order.
        first_plan, second_plan = EngineIR.from_graph(doc), EngineIR.from_graph(shuffled)
        self.assertEqual(first_plan.stable_fingerprint(), second_plan.stable_fingerprint())
        first = project_v3_ospfv2_to_ir(doc, first_plan, INV)
        second = project_v3_ospfv2_to_ir(shuffled, second_plan, INV)
        self.assertEqual(first_plan.resolved_ned_names()[2],
                         second_plan.resolved_ned_names()[2])
        first_xml = next(x.value["value"] for x in first.settings
                         if x.path == "ospf.ospfConfig")
        second_xml = next(x.value["value"] for x in second.settings
                          if x.path == "ospf.ospfConfig")
        self.assertEqual(ET.tostring(ET.fromstring(first_xml)),
                         ET.tostring(ET.fromstring(second_xml)))
        first_compiled = compile_document(doc, INV)
        second_compiled = compile_document(shuffled, INV)
        self.assertEqual(
            (first_compiled.network_type, first_compiled.ned_path,
             first_compiled.ned_source, first_compiled.ini_source,
             first_compiled.module_names),
            (second_compiled.network_type, second_compiled.ned_path,
             second_compiled.ned_source, second_compiled.ini_source,
             second_compiled.module_names),
        )

    def test_two_scoped_ospf_routers_with_same_leaf_name_have_distinct_xml_paths(self):
        # This is an adapter-level structural unit test, NOT an
        # engine-ready full topology: distinct physical pods require
        # explicit wired boundary gates, which are outside this test.
        doc = nested_typed_ospf_document()
        doc["elements"].extend([
            {"id": "ospf-second-pod", "kind": "network.group",
             "parentId": "ospf-site", "properties": {}},
        ])
        for element in doc["elements"]:
            if element["id"] == "router-b":
                element["parentId"] = "ospf-second-pod"
            if element["id"] in {"router-a", "router-b"}:
                element["properties"]["binding"]["nedName"] = "sameRouter"
        plan = EngineIR.from_graph(doc)
        _, _, paths = plan.resolved_ned_names()
        self.assertNotEqual(paths["router-a"], paths["router-b"])
        self.assertTrue(paths["router-a"].endswith(".sameRouter"))
        self.assertTrue(paths["router-b"].endswith(".sameRouter"))
        scoped = project_v3_ospfv2_to_ir(doc, plan, INV)
        config = next(s for s in scoped.settings if s.path == "ospf.ospfConfig")
        actual = {node.attrib["name"] for node in
                  ET.fromstring(config.value["value"]).findall("Router")}
        self.assertEqual(actual, {paths["router-a"], paths["router-b"]})
        self.assertNotIn("sameRouter", actual)

    def test_no_legacy_physical_projection(self):
        doc=typed_ospf_document()
        import sim.semantic_v3 as semantic_v3
        self.assertFalse(hasattr(semantic_v3, "project_v3_physical_only"))
        compile_document(doc,INV)

    def test_missing_area_rejected_fail_closed(self):
        doc=typed_ospf_document()
        doc["facts"]=[f for f in doc["facts"] if f["kind"]!="network.routing.ospfv2.area"]
        with self.assertRaisesRegex(DocumentError,"NOT_SEMANTICALLY_BOUND"):
            compile_document(doc,INV)

    def test_conflicting_raw_xml_rejected(self):
        doc=typed_ospf_document()
        doc["inetOverrides"]["settings"].append({
            "scope":"pattern","pattern":"**","path":"ospf.ospfConfig",
            "value":{"type":"xml","value":"<OSPFASConfig/>"},
        })
        with self.assertRaisesRegex(DocumentError,"DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc,INV)

    def test_unmapped_port_cannot_run(self):
        doc=typed_ospf_document()
        doc["facts"]=[f for f in doc["facts"] if f["id"]!="ospf-router-b-eth1"]
        with self.assertRaisesRegex(DocumentError,"NOT_SEMANTICALLY_BOUND"):
            compile_document(doc,INV)

    def test_malformed_interface_cost_cannot_run(self):
        doc=typed_ospf_document()
        fact=next(f for f in doc["facts"] if f["kind"]=="network.routing.ospfv2.interface")
        fact["data"]["cost"]=0
        with self.assertRaisesRegex(DocumentError,"INVALID_FACT_VALUE"):
            validate_document(doc,INV)

    def test_multi_area_router_v2_compiles_explicit_abr_and_detects_area_mismatch(self):
        doc = typed_ospf_area_mismatch_document()
        validated = validate_document(doc, INV)
        generated = compile_document(validated, INV)
        self.assertIn("0.0.0.1", generated.ini_source)
        self.assertIn("0.0.0.0", generated.ini_source)
        self.assertIn("192.168.60.0", generated.ini_source)

    def test_v1_single_area_ownership_remains_unchanged(self):
        doc = typed_ospf_area_mismatch_document()
        instance = next(f for f in doc["facts"] if f["id"] == "ospf-router-b")
        instance["kindVersion"] = 1
        instance["data"]["areaId"] = "0.0.0.0"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_multi_area_without_declared_area_is_refused(self):
        doc = typed_ospf_area_mismatch_document()
        doc["facts"] = [f for f in doc["facts"] if f["id"] != "ospf-area-1"]
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_multi_area_requires_backbone_without_virtual_link(self):
        doc = typed_ospf_area_mismatch_document()
        doc["facts"].append({
            "id": "ospf-area-2", "kind": "network.routing.ospfv2.area", "kindVersion": 1,
            "data": {"areaId": "0.0.0.2", "ranges": ["192.168.2.0/24"]},
            "references": [],
        })
        next(f for f in doc["facts"] if f["id"] == "ospf-router-b-eth1")["data"]["areaId"] = "0.0.0.2"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)


if __name__=="__main__":
    unittest.main()
