"""Versioned canonical-v3 network naming without breaking migrated v1/v2 hashes."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.semantic_v3 import migrate_v1_to_v3, migrate_v2_to_v3
from sim.semantic import migrate_v1_to_v2
from tools.typed_v3_ipv4_fixture import two_router_document
from tools.run_v3_scale_integration import build_typed_scale_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class V3NetworkNamingTests(unittest.TestCase):
    def _migrated(self):
        # Migration-only regression from the archived v1 G3 source, not a
        # runtime dependency of the canonical v3 native test suite.
        source = json.loads((ROOT / "tests/fixtures/g3/ospfv2-path.json").read_text(encoding="utf-8"))
        old = migrate_v1_to_v2(source, INV)
        old["inetOverrides"]["settings"] = [
            setting for setting in old["inetOverrides"]["settings"]
            if setting["path"] != "config"
        ]
        return old, migrate_v2_to_v3(old, INV)

    def test_v2_migration_keeps_exact_legacy_network_names(self):
        old, graph = self._migrated()
        self.assertEqual(graph["migrationMetadata"], {
            "sourceSchemaVersion": 2, "namingPolicy": "legacy-ordered-v1",
        })
        a = compile_document(old, INV)
        b = compile_document(graph, INV)
        self.assertEqual((a.ned_path, a.ned_source, a.ini_source),
                         (b.ned_path, b.ned_source, b.ini_source))

    def test_v1_migration_records_correct_origin(self):
        old = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        graph = migrate_v1_to_v3(old, INV)
        self.assertEqual(graph["migrationMetadata"]["sourceSchemaVersion"], 1)
        self.assertEqual(graph["migrationMetadata"]["namingPolicy"], "legacy-ordered-v1")
        self.assertEqual(validate_document(graph, INV), graph)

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

    def test_invalid_migration_metadata_never_changes_policy_silently(self):
        _old, graph = self._migrated()
        for bad in (
            {"sourceSchemaVersion": 3, "namingPolicy": "legacy-ordered-v1"},
            {"sourceSchemaVersion": 2, "namingPolicy": "canonical-v3"},
            {"sourceSchemaVersion": 2, "namingPolicy": "legacy-ordered-v1", "extra": 1},
        ):
            with self.subTest(bad=bad):
                doc = copy.deepcopy(graph)
                doc["migrationMetadata"] = bad
                with self.assertRaises(DocumentError):
                    validate_document(doc, INV)


if __name__ == "__main__":
    unittest.main()
