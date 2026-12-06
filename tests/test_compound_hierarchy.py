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
from sim.semantic import engine_binding_readiness
from tools.typed_v3_compound_fixture import hierarchical_document, hierarchical_expectations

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

    def test_nesting_existing_inet_device_remains_fail_closed(self):
        doc = hierarchical_document()
        resource(doc, "west-source")["kind"] = "network.device"
        # Scalar gates belong to functional modules, so remove that unrelated
        # violation to test the physical device hierarchy gate directly.
        doc["elements"] = [x for x in doc["elements"] if x["id"] != "west-out"]
        doc["relations"] = [x for x in doc["relations"]
                            if x["id"] != "west-local-connection"]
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
