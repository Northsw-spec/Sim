"""The v3 source-schema validator stays data-driven and engine-independent."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sim.domain import DocumentError
import sim.semantic_v3 as semantic
from sim import fact_schema

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
SOURCE = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/direct-hosts.json").read_text(encoding="utf-8"))


class SemanticLayerArchitectureTests(unittest.TestCase):
    def test_fact_schema_catalogue_path_is_resolved_dynamically(self):
        doc = copy.deepcopy(SOURCE)
        kind = "network.future.demo@1"
        catalogue = json.loads(semantic.FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
        catalogue["kinds"][kind] = {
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
            path.write_text(json.dumps(catalogue), encoding="utf-8")
            with patch.object(semantic, "FACT_SCHEMAS_PATH", path):
                self.assertEqual(semantic.validate_v3(doc, INV), doc)
                doc["facts"][-1]["data"]["count"] = 2
                with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
                    semantic.validate_v3(doc, INV)

    def test_migration_metadata_is_not_a_supported_v3_projection(self):
        candidate = copy.deepcopy(SOURCE)
        candidate["migrationMetadata"] = {
            "sourceSchemaVersion": 2, "namingPolicy": "legacy-ordered-v1",
        }
        with self.assertRaisesRegex(DocumentError, "INVALID_GRAPH_FIELDS"):
            semantic.validate_v3(candidate, INV)

    def test_fact_schema_and_structure_layers_have_no_compatibility_dispatch(self):
        for file in ("sim/fact_schema.py", "sim/v3_structure.py"):
            code = (ROOT / file).read_text(encoding="utf-8")
            self.assertNotIn("from .compiler", code)
            self.assertNotIn("from .protocol_projection", code)
            self.assertNotIn("from .binding_registry", code)
            self.assertNotIn("v3_migration", code)
        self.assertIs(semantic.KIND_RE, fact_schema.KIND_RE)


if __name__ == "__main__":
    unittest.main()
