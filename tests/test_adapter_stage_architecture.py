"""Adapter-stage architecture and regression at the real product boundary."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from sim.adapter_stage import (AdapterCompilationContext, AdapterStageResult,
                               apply_adapter_stage, freeze_adapter_source_fields)
from sim.binding_registry import GRAPH_BINDINGS
from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.engine_ir import EngineIR
from sim.inventory_context import PinnedInventoryContext
from sim.protocol_contracts import GraphBindingContract, plan_graph_bindings
from sim.protocol_projection import lower_protocol_graph
from tools.typed_v3_multiapp_fixture import three_family_document
from tools.typed_v3_mixed_fixture import ospf_icmp_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(
    encoding="utf-8"))


class AdapterStageArchitectureTests(unittest.TestCase):
    def test_document_contracts_frozen_before_individual_adapter_transitions(self):
        document = validate_document(three_family_document(), INV)
        schedule = plan_graph_bindings(document, GRAPH_BINDINGS)
        nodes, apps = freeze_adapter_source_fields(document, schedule)
        self.assertTrue(apps)
        self.assertTrue(set(apps).issubset({item.id for item in schedule}))
        self.assertTrue(set(nodes).issubset({item.id for item in schedule}))
        self.assertTrue(all(isinstance(value, dict) for value in apps.values()))

    def test_real_first_adapter_stage_is_an_explicit_ir_transition(self):
        document = validate_document(ospf_icmp_document(), INV)
        plan = EngineIR.from_graph(document)
        schedule = plan_graph_bindings(document, GRAPH_BINDINGS)
        nodes, apps = freeze_adapter_source_fields(document, schedule)
        context = AdapterCompilationContext.capture(document, INV, schedule)
        first = apply_adapter_stage(
            schedule[0], document, plan, INV, context,
        )
        self.assertIsInstance(first, AdapterStageResult)
        self.assertIsInstance(first.plan, EngineIR)
        self.assertEqual(first.app_bundles, ())
        self.assertEqual(first.plan.identity, plan.identity)
        self.assertEqual(first.plan.seed, plan.seed)
        self.assertNotEqual(first.plan.settings, plan.settings)

    def test_compilation_context_fixes_app_ownership_before_renderers(self):
        from tools.typed_v3_multiapp_fixture import multiapp_document
        document = validate_document(multiapp_document(), INV)
        schedule = plan_graph_bindings(document, GRAPH_BINDINGS)
        context = AdapterCompilationContext.capture(document, INV, schedule)
        self.assertIsInstance(context.inventory, PinnedInventoryContext)
        self.assertEqual(context.app_hosts, frozenset({"host-a", "host-b"}))
        self.assertEqual(context.multi_app_hosts, frozenset({"host-a"}))
        self.assertEqual(sum(context.app_counts["host-a"].values()), 2)
        self.assertEqual(sum(context.app_counts["host-b"].values()), 1)
        self.assertEqual(set(context.multi_app_counts), {"host-a"})
        self.assertTrue(context.app_fields)

    def test_coordinator_compiles_multi_family_provenance_and_is_short(self):
        for factory in (three_family_document, ospf_icmp_document):
            document = factory()
            compiled = compile_document(document, INV)
            self.assertTrue(compiled.ned_source.startswith("package "))
            self.assertIn("[General]", compiled.ini_source)
            self.assertTrue(compiled.module_names)
        source = (ROOT / "sim/protocol_projection.py").read_text(encoding="utf-8")
        stage = (ROOT / "sim/adapter_stage.py").read_text(encoding="utf-8")
        self.assertLess(len(source.splitlines()), 130)
        self.assertIn("result = apply_adapter_stage(", source)
        self.assertIn("return AdapterStageResult(next_plan, tuple(app_bundles))", stage)
        self.assertIn("def freeze_adapter_source_fields(", stage)
        self.assertNotIn("def lower_protocol_graph(", stage)
        self.assertNotIn("from .binding_registry", stage)
        self.assertNotIn("from .inet_", stage)


if __name__ == "__main__":
    unittest.main()
