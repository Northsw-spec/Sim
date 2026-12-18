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
    def test_new_adapter_compiles_through_existing_core_with_independent_oracle(self):
        # A synthetic contract tests the extension boundary. It is not a
        # production protocol or evidence of native packet behavior.
        from dataclasses import replace
        from sim.compiler import compile_document
        from sim.protocol_contracts import GraphBindingContract

        doc = copy.deepcopy(SOURCE)
        doc["elements"] = [e for e in doc["elements"] if e["id"] != "configurator"]
        doc["facts"] = [{"id": "future-forward", "kind": "network.future.forwarding",
                         "kindVersion": 1, "ownerId": "host-a",
                         "data": {"enabled": True}, "references": []}]
        catalogue = json.loads(semantic.FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
        catalogue["kinds"]["network.future.forwarding@1"] = {
            "ownerKinds": ["network.device"], "fields": {"enabled": {"type": "boolean"}},
            "required": ["enabled"], "roles": {},
        }

        def oracle(source):
            fact = source["facts"][0]
            return {fact["ownerId"]: {"forwarding": fact["data"]["enabled"]}}

        def render(source, plan, inventory):
            fact = source["facts"][0]
            return replace(plan, nodes=tuple(
                replace(node, parameters={**node.parameters, "forwarding": fact["data"]["enabled"]})
                if node.identity == fact["ownerId"] else node for node in plan.nodes
            ))

        binding = GraphBindingContract(
            id="test-future-forwarding", inet_version="4.7.0",
            kinds=frozenset({"network.future.forwarding@1"}), renderer=render,
            node_parameter_claims=frozenset({"forwarding"}), node_source_contract=oracle,
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fact-model.json"
            path.write_text(json.dumps(catalogue), encoding="utf-8")
            with patch.object(semantic, "FACT_SCHEMAS_PATH", path):
                result = compile_document(doc, INV, bindings=(binding,))
                self.assertIn("forwarding = true", result.ned_source)
                self.assertIn("test-future-forwarding", str(result.compile_manifest))
                broken = replace(binding, renderer=lambda _doc, plan, _inv: plan)
                with self.assertRaisesRegex(DocumentError, "INVALID_NODE_SEMANTICS"):
                    compile_document(doc, INV, bindings=(broken,))
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    compile_document(doc, INV, bindings=())
            del catalogue["kinds"]["network.future.forwarding@1"]
            path.write_text(json.dumps(catalogue), encoding="utf-8")
            with patch.object(semantic, "FACT_SCHEMAS_PATH", path):
                with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
                    compile_document(doc, INV, bindings=(binding,))

    def test_ipv6_source_values_are_strict_and_uniqueness_is_semantic(self):
        doc = copy.deepcopy(SOURCE)
        catalogue = json.loads(semantic.FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
        catalogue["kinds"]["network.future.address@1"] = {
            "ownerKinds": [], "fields": {"address": {"type": "ipv6"},
                                         "prefix": {"type": "cidr6"}},
            "required": ["address", "prefix"], "roles": {},
            "uniqueFields": [["address"]],
        }
        fact = {"id": "future-a", "kind": "network.future.address", "kindVersion": 1,
                "data": {"address": "2001:0db8:0:0::1", "prefix": "2001:db8::/64"},
                "references": []}
        doc["facts"].append(fact)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fact-model.json"
            path.write_text(json.dumps(catalogue), encoding="utf-8")
            with patch.object(semantic, "FACT_SCHEMAS_PATH", path):
                self.assertEqual(semantic.validate_v3(doc, INV), doc)
                duplicate = copy.deepcopy(fact)
                duplicate["id"] = "future-b"
                duplicate["data"]["address"] = "2001:db8::1"
                doc["facts"].append(duplicate)
                with self.assertRaisesRegex(DocumentError, "DUPLICATE_FACT"):
                    semantic.validate_v3(doc, INV)
                doc["facts"].pop()
                for field, value in (("address", "fe80::1%eth0"),
                                     ("address", "192.0.2.1"),
                                     ("prefix", "2001:db8::1/64"),
                                     ("prefix", "2001:db8::")):
                    original = fact["data"][field]
                    fact["data"][field] = value
                    with self.subTest(value=value), self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
                        semantic.validate_v3(doc, INV)
                    fact["data"][field] = original

    def test_invalid_dormant_catalogue_rules_fail_closed(self):
        catalogue = json.loads(semantic.FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
        base = {"ownerKinds": [], "fields": {"n": {"type": "integer"}},
                "required": ["n"], "roles": {}}
        mutations = (
            {"required": ["missing"]},
            {"roles": {"destination": {"targetKinds": []}}},
            {"roles": {"destination": {"targetKinds": ["network.device"], "minimum": 2, "maximum": 1}}},
            {"uniqueFields": [["missing"]]},
            {"exclusiveRoles": [{"role": "missing", "conflictsWith": "missing"}]},
            {"fields": {"n": {"type": []}}},
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fact-model.json"
            for mutation in mutations:
                catalogue["kinds"]["network.future.invalid@1"] = {**base, **mutation}
                path.write_text(json.dumps(catalogue), encoding="utf-8")
                with self.subTest(mutation=mutation), self.assertRaisesRegex(DocumentError, "INVALID_FACT_CATALOGUE"):
                    fact_schema.load_fact_catalogue(path)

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
