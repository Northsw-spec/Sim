"""The product accepts canonical NetworkDocument v3 only."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, document_seed, validate_document
from sim.engine_ir import EngineIR
from sim.model_binding import executable_ned_types_for_document, model_types_for_document
from sim.semantic_v3 import validate_v3

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
DIRECT_V3 = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/direct-hosts.json").read_text(encoding="utf-8"))


class CanonicalNetworkDocumentTests(unittest.TestCase):
    def test_native_root_channels_and_application_extensions_are_resolved(self):
        from dataclasses import replace
        from unittest.mock import patch
        from sim.binding_registry import GRAPH_BINDINGS
        from sim.inet_icmp_traffic_binding import BINDING_ID
        from tests.test_native_root_legacy_compatibility import typed_native_root_document

        root = typed_native_root_document()
        self.assertIn("inet.networks.ethernet.LinearNetwork", model_types_for_document(root))
        bindings = tuple(
            replace(item, product_types=frozenset({"sim.test.NativeApp"}))
            if item.id == BINDING_ID else item for item in GRAPH_BINDINGS
        )
        with patch("sim.binding_registry.GRAPH_BINDINGS", bindings):
            self.assertIn("sim.test.NativeApp", executable_ned_types_for_document(root))
        self.assertIn("inet.node.ethernet.Eth100M", model_types_for_document(DIRECT_V3))

    def test_domain_and_compiler_reject_v1_and_v2_deterministically(self):
        for version in (1, 2):
            source = {"schemaVersion": version}
            for entry in (validate_document, compile_document):
                with self.subTest(version=version, entry=entry.__name__):
                    for _ in range(2):
                        with self.assertRaises(DocumentError) as caught:
                            entry(source, INVENTORY)
                        self.assertEqual(caught.exception.code, "UNSUPPORTED_SCHEMA")
                        self.assertEqual(caught.exception.path, "$.schemaVersion")

    def test_schema_version_must_be_an_integer_json_value(self):
        for version in (3.0, True):
            source = copy.deepcopy(DIRECT_V3)
            source["schemaVersion"] = version
            for entry in (validate_document, compile_document):
                with self.subTest(version=version, entry=entry.__name__):
                    with self.assertRaises(DocumentError) as caught:
                        entry(source, INVENTORY)
                    self.assertEqual(caught.exception.code, "UNSUPPORTED_SCHEMA")
                    self.assertEqual(caught.exception.path, "$.schemaVersion")
            with self.subTest(version=version, entry="validate_v3"):
                with self.assertRaises(DocumentError) as caught:
                    validate_v3(source, INVENTORY)
                self.assertEqual(caught.exception.code, "UNSUPPORTED_SCHEMA")
            with self.subTest(version=version, entry="document_seed"):
                with self.assertRaises(DocumentError) as caught:
                    document_seed({"schemaVersion": version, "seed": 7})
                self.assertEqual(caught.exception.code, "UNSUPPORTED_SCHEMA")

    def test_direct_v3_validation_and_compile_are_stable(self):
        source = copy.deepcopy(DIRECT_V3)
        validated = validate_document(source, INVENTORY)
        self.assertEqual(validated, source)
        self.assertEqual(document_seed(validated), source["simulation"]["seed"])
        first = compile_document(source, INVENTORY)
        second = compile_document(copy.deepcopy(source), INVENTORY)
        self.assertEqual((first.network_type, first.ned_source, first.ini_source),
                         (second.network_type, second.ned_source, second.ini_source))
        plan = EngineIR.from_graph(validated)
        self.assertEqual(plan.naming_policy, "canonical-v3")
        self.assertFalse(hasattr(EngineIR, "from_legacy"))

    def test_v1_v2_conversion_modules_and_projectors_are_retired(self):
        for module in ("semantic.py", "v3_migration.py"):
            self.assertFalse((ROOT / "sim" / module).exists())
        import sim.semantic_v3 as semantic_v3
        import sim.binding_registry as binding_registry
        self.assertFalse(hasattr(semantic_v3, "migrate_v1_to_v3"))
        self.assertFalse(hasattr(semantic_v3, "migrate_v2_to_v3"))
        self.assertFalse(hasattr(binding_registry, "project_v2_network"))

    def test_seed_accessor_rejects_non_v3_documents(self):
        for version in (1, 2):
            with self.subTest(version=version), self.assertRaises(DocumentError) as caught:
                document_seed({"schemaVersion": version, "seed": 7})
            self.assertEqual(caught.exception.code, "UNSUPPORTED_SCHEMA")

    def test_model_and_extension_resolution_reject_old_document_shapes(self):
        old_documents = {
            1: {"schemaVersion": 1, "modules": [{"nedType": "inet.node.inet.StandardHost"}]},
            2: {"schemaVersion": 2, "devices": [{"binding": {"nedType": "inet.node.inet.StandardHost"}}]},
        }
        for version, document in old_documents.items():
            for resolver in (model_types_for_document, executable_ned_types_for_document):
                with self.subTest(version=version, resolver=resolver.__name__):
                    with self.assertRaises(DocumentError) as caught:
                        resolver(document)
                    self.assertEqual(caught.exception.code, "UNSUPPORTED_SCHEMA")
                    self.assertEqual(caught.exception.path, "$.schemaVersion")


if __name__ == "__main__":
    unittest.main()
