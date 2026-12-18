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
    def test_adapter_cannot_rewrite_native_root_or_model_provenance(self):
        from dataclasses import replace
        from sim.adapter_effects import _assert_adapter_effects
        from tests.test_native_root_legacy_compatibility import typed_native_root_document

        document = validate_document(typed_native_root_document(), INV)
        plan = EngineIR.from_graph(document)
        owner = plan_graph_bindings(document, GRAPH_BINDINGS)[0]
        self.assertIsNotNone(plan.native_root)
        for root in (None, replace(plan.native_root, parameters={"changed": True}),
                     replace(plan.native_root, applications=())):
            with self.subTest(root=root), self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                _assert_adapter_effects(owner, plan, replace(plan, native_root=root), document)

        document = validate_document(ospf_icmp_document(), INV)
        plan = EngineIR.from_graph(document)
        for field in ("model_contract", "model_source_contract_sha256"):
            altered = replace(plan.nodes[0], **{field: "forged"})
            with self.subTest(field=field), self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                _assert_adapter_effects(owner, plan, replace(plan, nodes=(altered,) + plan.nodes[1:]), document)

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

    def test_renderer_cannot_mutate_shared_baseline_through_closure(self):
        from dataclasses import replace
        document = validate_document(three_family_document(), INV)
        schedule = plan_graph_bindings(document, GRAPH_BINDINGS)
        context = AdapterCompilationContext.capture(document, INV, schedule)
        before = EngineIR.from_graph(document)
        first = schedule[0]
        original = INV["declarations"][0]["sourceSha256"]

        def corrupt_baseline(doc, plan, private):
            result = first.renderer(doc, plan, private)
            context.inventory.baseline["declarations"][0]["sourceSha256"] = "modified"
            return result

        malicious = replace(first, renderer=corrupt_baseline)
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            apply_adapter_stage(malicious, document, before, INV, context)
        self.assertEqual(INV["declarations"][0]["sourceSha256"], original)
        self.assertEqual(context.inventory.fresh_adapter_inventory(), INV)

    def test_profile_includes_nested_validation_and_preserves_rendered_model(self):
        from tools.profile_adapter_pipeline import _profile_once
        document = three_family_document()
        timing = _profile_once(document, INV)
        traced = _profile_once(document, INV, memory=True)
        self.assertEqual(timing["modelDigestSha256"], traced["modelDigestSha256"])
        self.assertEqual(timing["modelStatus"], traced["modelStatus"])
        self.assertNotIn("maxPeakDeltaBytes", timing)
        self.assertGreater(traced["validateEngineIR"]["count"], 0)
        self.assertEqual({row["operation"] for row in traced["inventoryOperations"]},
                         {"captureInventory", "freshInventory", "verifyInventory", "verifyShared"})
        self.assertTrue({"adapter_stage:EngineIR", "adapter_stage:document"}.issubset(
            {row["label"] for row in traced["copies"]}))
        for row in traced["copies"] + traced["inventoryOperations"] + [traced["validateEngineIR"]]:
            self.assertGreaterEqual(row["cpuMs"], 0)
            self.assertGreaterEqual(traced["maxPeakDeltaBytes"], row["maxPeakDeltaBytes"])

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
