"""Canonical-v3 compiler output is stable under irrelevant source order."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from tools.typed_v3_ipv4_fixture import two_router_document
from tools.run_v3_scale_integration import build_typed_scale_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class V3NetworkNamingTests(unittest.TestCase):
    def test_native_v3_ignores_resource_fact_relation_and_setting_list_order(self):
        graph = two_router_document("canonical-v3-identity")
        baseline = copy.deepcopy(graph)
        a = compile_document(graph, INV)
        permuted = copy.deepcopy(graph)
        for field in ("elements", "relations", "facts"):
            permuted[field].reverse()
        permuted["inetOverrides"]["settings"].reverse()
        b = compile_document(permuted, INV)
        self.assertEqual(graph, baseline)
        self.assertEqual((a.network_type, a.ned_path, a.ned_source, a.ini_source),
                         (b.network_type, b.ned_path, b.ned_source, b.ini_source))
        self.assertEqual(a.module_names, b.module_names)

    def test_native_naming_changes_when_model_semantics_change(self):
        graph = two_router_document("canonical-v3-identity")
        a = compile_document(graph, INV)
        changed = copy.deepcopy(graph)
        next(f for f in changed["facts"] if f["kind"] == "network.ipv4.address")["data"]["address"] = "192.168.1.90"
        b = compile_document(changed, INV)
        self.assertNotEqual(a.network_type, b.network_type)

    def test_scale_cases_actually_exercise_native_canonical_naming(self):
        doc, _ = build_typed_scale_document(10, topology="one-switch",
                                             traffic=True, inventory=INV)
        self.assertNotIn("migrationMetadata", doc)
        swapped = copy.deepcopy(doc)
        swapped["elements"].reverse()
        swapped["relations"].reverse()
        swapped["facts"].reverse()
        a, b = compile_document(doc, INV), compile_document(swapped, INV)
        self.assertEqual((a.ned_source, a.ini_source), (b.ned_source, b.ini_source))

    def test_migration_metadata_is_rejected_instead_of_changing_naming_policy(self):
        doc = two_router_document("canonical-v3-identity")
        doc["migrationMetadata"] = {
            "sourceSchemaVersion": 2, "namingPolicy": "legacy-ordered-v1",
        }
        with self.assertRaisesRegex(DocumentError, "INVALID_GRAPH_FIELDS"):
            validate_document(doc, INV)


if __name__ == "__main__":
    unittest.main()
