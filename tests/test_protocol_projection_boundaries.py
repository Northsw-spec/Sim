"""Protocol projector modularity and source contract integration.

These are real product source projections, not a second packet engine.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim import adapter_effects, execution_gate, protocol_projection
from sim import source_contracts
from tools.typed_v3_compound_fixture import hierarchical_document
from tools.typed_v3_multiapp_fixture import three_family_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(
    encoding="utf-8"))


class ProtocolProjectionBoundaryTests(unittest.TestCase):
    def test_existing_adapter_contract_imports_are_identity_preserving(self):
        self.assertIs(protocol_projection._assert_adapter_effects,
                      adapter_effects._assert_adapter_effects)
        self.assertIs(protocol_projection._freeze_source_expectation,
                      source_contracts._freeze_source_expectation)
        self.assertIs(protocol_projection._strict_ir_equal,
                      source_contracts._strict_ir_equal)
        self.assertFalse(source_contracts._strict_ir_equal(True, 1))
        self.assertFalse(source_contracts._strict_ir_equal([1], (1,)))
        self.assertTrue(source_contracts._strict_ir_equal(
            {"a": [1, False]}, {"a": [1, False]}))

    def test_unbound_executable_graph_is_rejected_before_renderers(self):
        document = hierarchical_document()
        validated = validate_document(document, INVENTORY)
        execution_gate.validate_executable_graph(validated, INVENTORY)
        unbound = dict(validated)
        unbound["elements"] = list(validated["elements"]) + [{
            "id": "future-unknown", "kind": "network.module",
            "properties": {},
        }]
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            execution_gate.validate_executable_graph(unbound, INVENTORY)

    def test_product_compiles_true_compound_and_multiapp_fixtures(self):
        for factory in (hierarchical_document, three_family_document):
            with self.subTest(fixture=factory.__name__):
                document = factory()
                generated = compile_document(document, INVENTORY)
                self.assertEqual(generated.status, "GENERATED_NOT_RUN")
                self.assertTrue(generated.ned_source.startswith("package "))
                self.assertIn("[General]", generated.ini_source)
                self.assertGreater(len(generated.module_names), 0)
                execution_gate.validate_executable_graph(
                    validate_document(document, INVENTORY), INVENTORY)

    def test_modules_have_one_way_dependencies_not_second_protocol_engines(self):
        expected = {
            "sim/source_contracts.py": ["def _freeze_source_expectation("],
            "sim/adapter_effects.py": ["def _assert_adapter_effects("],
            "sim/execution_gate.py": ["def validate_executable_graph("],
            "sim/adapter_stage.py": [
                "def freeze_adapter_source_fields(",
                "_freeze_source_expectation(",
                "_assert_adapter_effects(",
                "return AdapterStageResult(",
            ],
            "sim/protocol_projection.py": [
                "validate_executable_graph(document, inventory)",
                "AdapterCompilationContext.capture(",
                "result = apply_adapter_stage(",
            ],
        }
        for file, markers in expected.items():
            source = (ROOT / file).read_text(encoding="utf-8")
            for marker in markers:
                self.assertIn(marker, source)
            self.assertNotIn("from .compiler", source)
            self.assertNotIn("from .binding_registry", source)
            self.assertNotIn("from .inet_", source)
        self.assertLess(len((ROOT / "sim/protocol_projection.py").read_text(
            encoding="utf-8").splitlines()), 350)


if __name__ == "__main__":
    unittest.main()
