"""Versioned semantic ingress architecture; no alternative engine."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sim.domain import DocumentError
import sim.semantic_v3 as semantic
from sim import fact_schema, v3_migration

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(
    encoding="utf-8"))


class SemanticLayerArchitectureTests(unittest.TestCase):
    def test_public_migration_boundary_retains_same_canonical_apis(self):
        self.assertIs(semantic.migrate_v1_to_v3, v3_migration.migrate_v1_to_v3)
        self.assertIs(semantic.migrate_v2_to_v3, v3_migration.migrate_v2_to_v3)
        original = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(
            encoding="utf-8"))
        before = copy.deepcopy(original)
        migrated = semantic.migrate_v1_to_v3(original, INV)
        self.assertEqual(original, before)
        self.assertEqual(migrated, v3_migration.migrate_v1_to_v3(original, INV))
        self.assertEqual(
            semantic.project_v3_physical_only(migrated, INV), original)
        self.assertEqual(migrated["schemaVersion"], 3)

    def test_fact_schema_catalogue_path_is_resolved_dynamically(self):
        doc = semantic.migrate_v1_to_v3(json.loads(
            (ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(
                encoding="utf-8")), INV)
        # Fact schema is data. Updating its fixture path must not use a
        # stale global cache or mutate the canonical source document.
        kind = "network.future.demo@1"
        source = json.loads(semantic.FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
        source["kinds"][kind] = {
            "ownerKinds": [], "fields": {
                "count": {"type": "integer", "minimum": 3, "maximum": 5}},
            "required": ["count"], "roles": {},
        }
        doc["facts"].append({
            "id": "future-fact", "kind": "network.future.demo",
            "kindVersion": 1, "data": {"count": 4}, "references": [],
        })
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fact-model.json"
            path.write_text(json.dumps(source), encoding="utf-8")
            with patch.object(semantic, "FACT_SCHEMAS_PATH", path):
                self.assertEqual(semantic.validate_v3(doc, INV), doc)
                doc["facts"][-1]["data"]["count"] = 2
                with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
                    semantic.validate_v3(doc, INV)

    def test_fact_and_migration_layers_do_not_import_compiler_or_engine(self):
        for file in ("sim/fact_schema.py", "sim/v3_migration.py"):
            code = (ROOT / file).read_text(encoding="utf-8")
            self.assertNotIn("from .compiler", code)
            self.assertNotIn("from .protocol_projection", code)
            self.assertNotIn("from .binding_registry", code)
            self.assertNotIn("from .engine_ir", code)
        self.assertIs(semantic.KIND_RE, fact_schema.KIND_RE)
        self.assertEqual(semantic.MIGRATION_COLLECTIONS,
                         v3_migration.MIGRATION_COLLECTIONS)


if __name__ == "__main__":
    unittest.main()
