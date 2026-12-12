"""Inventory snapshot fanout and exact typed adapter context contracts."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.inventory_context import PinnedInventoryContext
from tools.typed_v3_multiapp_fixture import three_family_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(
    encoding="utf-8"))


class InventoryContextTests(unittest.TestCase):
    def test_adapter_snapshots_share_baseline_but_not_mutable_working_copy(self):
        original = {"inet": {"version": "4.7.0"}, "declarations": [
            {"type": "inet.A", "tags": ["first"]},
        ]}
        context = PinnedInventoryContext.capture(original, "example")
        first = context.fresh_adapter_inventory()
        second = context.fresh_adapter_inventory()
        self.assertIsNot(first, second)
        self.assertIsNot(first, context.baseline)
        first["declarations"][0]["tags"].append("local")
        self.assertEqual(second["declarations"][0]["tags"], ["first"])
        self.assertEqual(context.baseline["declarations"][0]["tags"], ["first"])
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            context.verify_after_adapter(first, original, "example")
        context.verify_after_adapter(second, original, "example")

    def test_capture_preserves_internal_aliases_but_never_caller_containers(self):
        shared = {"values": [True, 1, 1.0, -0.0, None, "åäö"]}
        source = {"left": shared, "right": shared}
        context = PinnedInventoryContext.capture(source, "example")
        self.assertIs(context.baseline["left"], context.baseline["right"])
        self.assertIsNot(context.baseline["left"], shared)
        shared["values"].append("drift")
        self.assertNotIn("drift", context.baseline["left"]["values"])
        self.assertEqual(context.fresh_adapter_inventory(), context.baseline)
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            context.verify_shared_sources(source, "example")

    def test_capture_rejects_cycles_and_coercions_before_adapter_execution(self):
        class PretendJson(dict):
            def __deepcopy__(self, memo):
                return {}

        cycle = []
        cycle.append(cycle)
        for value in (cycle, PretendJson(), {1: "not a string key"}, (1,),
                      float("inf"), float("nan")):
            with self.subTest(value=value), self.assertRaisesRegex(
                    DocumentError, "UNSAFE_BINDING_EFFECT"):
                PinnedInventoryContext.capture({"nested": value}, "example")

    def test_snapshot_parser_preserves_order_values_and_adapter_isolation(self):
        from unittest.mock import patch

        original = {
            "declarations": [
                {"z": "åäö", "type": "inet.Example",
                 "nested": [True, 1, 1.0, -0.0, None, {"b": "second", "a": "first"}]}
            ],
            "inet": {"version": "4.7.0"},
        }
        context = PinnedInventoryContext.capture(original, "example")
        self.assertIsNotNone(context.clone_payload)
        # A fresh adapter must use the validated serialized snapshot, not
        # silently reintroduce a full deepcopy for every protocol adapter.
        with patch("sim.inventory_context.deepcopy",
                   side_effect=AssertionError("unexpected adapter deepcopy")):
            first = context.fresh_adapter_inventory()
            second = context.fresh_adapter_inventory()
        self.assertEqual(first, original)
        self.assertEqual(list(first), list(original))
        self.assertEqual(list(first["declarations"][0]), list(original["declarations"][0]))
        self.assertEqual(list(first["declarations"][0]["nested"][-1]),
                         ["b", "a"])
        self.assertIs(type(first["declarations"][0]["nested"][0]), bool)
        self.assertIs(type(first["declarations"][0]["nested"][1]), int)
        self.assertIs(type(first["declarations"][0]["nested"][2]), float)
        self.assertIs(type(first["declarations"][0]["nested"][3]), float)
        first["declarations"][0]["nested"][-1]["b"] = "mutated"
        self.assertEqual(second["declarations"][0]["nested"][-1]["b"], "second")
        self.assertEqual(context.baseline, original)
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            context.verify_after_adapter(first, original, "example")
        context.verify_after_adapter(second, original, "example")

    def test_snapshot_preserves_exact_inventory_json_types(self):
        original = {"kind": {"count": 1, "active": True}}
        context = PinnedInventoryContext.capture(original, "test")
        cloned = context.fresh_adapter_inventory()
        cloned["kind"]["count"] = True
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            context.verify_after_adapter(cloned, original, "test")
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            PinnedInventoryContext.capture(
                {"kind": {"nested": {1: "not-string-key"}}}, "test")
        original["kind"]["active"] = 1
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            context.verify_after_adapter(context.fresh_adapter_inventory(),
                                         original, "test")

    def test_source_oracles_share_no_inventory_references_and_skip_recursive_copy(self):
        from copy import deepcopy as real_deepcopy
        from unittest.mock import patch
        from sim import adapter_stage
        from sim.binding_registry import GRAPH_BINDINGS
        from sim.engine_ir import EngineIR
        from sim.protocol_contracts import plan_graph_bindings
        from sim.domain import validate_document

        document = validate_document(three_family_document(), INV)
        schedule = plan_graph_bindings(document, GRAPH_BINDINGS)
        context = adapter_stage.AdapterCompilationContext.capture(
            document, INV, schedule)
        before = EngineIR.from_graph(document)
        def intercept(value, *args, **kwargs):
            if isinstance(value, dict) and "declarations" in value:
                raise AssertionError("NED source oracle still deepcopying the inventory")
            return real_deepcopy(value, *args, **kwargs)

        with patch("sim.adapter_stage.deepcopy", side_effect=intercept):
            result = adapter_stage.apply_adapter_stage(
                schedule[0], document, before, INV, context)
        self.assertNotEqual(result.plan.settings, before.settings)
        self.assertEqual(context.inventory.baseline, INV)
        first = context.inventory.fresh_adapter_inventory()
        second = context.inventory.fresh_adapter_inventory()
        first["declarations"][0]["sourceSha256"] = "modified"
        self.assertNotEqual(first, second)
        self.assertEqual(second, INV)
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            context.inventory.verify_after_adapter(first, INV, schedule[0].id)

    def test_deferred_validation_rejects_shared_mutation_before_output(self):
        from copy import deepcopy
        from dataclasses import replace
        from sim.binding_registry import GRAPH_BINDINGS
        from sim.domain import validate_document
        from sim.engine_ir import EngineIR
        from sim.protocol_contracts import plan_graph_bindings
        from sim.protocol_projection import lower_protocol_graph

        # A standalone stage still checks ALL copies unless the coordinator
        # explicitly owns the final shared check.
        inventory = deepcopy(INV)
        context = PinnedInventoryContext.capture(inventory, "fixture")
        working = context.fresh_adapter_inventory()
        inventory["inet"]["version"] = "modified"
        context.verify_after_adapter(
            working, inventory, "fixture", defer_shared_verification=True)
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            context.verify_shared_sources(inventory, "fixture")
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            context.verify_after_adapter(working, inventory, "fixture")

        # A renderer can close over the original inventory. Even though its
        # *own* inventory clone is unchanged, shared drift must be caught
        # by the real coordinator before EngineIR is returned.
        inventory = deepcopy(INV)
        document = validate_document(three_family_document(), inventory)
        plan = EngineIR.from_graph(document)
        schedule = plan_graph_bindings(document, GRAPH_BINDINGS)
        last = schedule[-1]

        def mutate_shared(doc, ir, cloned):
            result = last.renderer(doc, ir, cloned)
            inventory["inet"]["version"] = "9.9"
            return result

        malicious = tuple(
            replace(binding, renderer=mutate_shared)
            if binding.id == last.id else binding
            for binding in GRAPH_BINDINGS
        )
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            lower_protocol_graph(document, plan, inventory, bindings=malicious)

        # A renderer mutating its private copy must still fail immediately,
        # without requiring the final shared-boundary check.
        inventory = deepcopy(INV)
        document = validate_document(three_family_document(), inventory)
        plan = EngineIR.from_graph(document)
        schedule = plan_graph_bindings(document, GRAPH_BINDINGS)
        first = schedule[0]

        def mutate_private(doc, ir, cloned):
            result = first.renderer(doc, ir, cloned)
            cloned["inet"]["version"] = "9.9"
            return result

        malicious = tuple(
            replace(binding, renderer=mutate_private)
            if binding.id == first.id else binding
            for binding in GRAPH_BINDINGS
        )
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            lower_protocol_graph(document, plan, inventory, bindings=malicious)

    def test_actual_multi_protocol_compiler_uses_shared_snapshot(self):
        import inspect
        from sim.protocol_projection import lower_protocol_graph
        from sim.adapter_stage import AdapterCompilationContext, apply_adapter_stage
        coordinator = inspect.getsource(lower_protocol_graph)
        stage = inspect.getsource(apply_adapter_stage)
        captured = inspect.getsource(AdapterCompilationContext.capture)
        self.assertIn("AdapterCompilationContext.capture(document, inventory, schedule)",
                      coordinator)
        self.assertIn("PinnedInventoryContext.capture(inventory, schedule[0].id)",
                      captured)
        self.assertIn("context.inventory.fresh_adapter_inventory()", stage)
        self.assertIn("context.inventory.verify_after_adapter(", stage)
        self.assertNotIn("inventory_baseline = deepcopy(dict(inventory))", stage)
        product = compile_document(three_family_document(), INV)
        self.assertEqual(product.status, "GENERATED_NOT_RUN")
        self.assertIn("app[1].typename", product.ini_source)


if __name__ == "__main__":
    unittest.main()
