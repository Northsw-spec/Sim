"""Static architecture tests for real directed NED composition.

The pinned engine workflow is independently required for packet behavior.
"""
from __future__ import annotations

import copy
import json
import unittest
from dataclasses import replace
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.engine_ir import EngineIR, EngineEndpoint, validate_engine_ir
from sim.physical_bindings import resolve_directed_gate
from sim.engine_readiness import engine_binding_readiness
from tools.typed_v3_directed_fixture import directed_packet_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class DirectedCompositionTests(unittest.TestCase):
    def _fixture(self):
        return directed_packet_document()

    def test_pinned_inventory_defines_real_source_and_sink(self):
        declared = {d["type"]: d["kind"] for d in INV["declarations"]}
        self.assertEqual(declared["inet.queueing.source.ActivePacketSource"], "simple")
        self.assertEqual(declared["inet.queueing.sink.PassivePacketSink"], "simple")

    def test_scalar_module_pipeline_generates_true_unidirectional_ned(self):
        original = self._fixture()
        preserved = copy.deepcopy(original)
        self.assertEqual(validate_document(original, INV), preserved)
        model = compile_document(original, INV)
        left, right = model.module_names["packet-producer"], model.module_names["packet-consumer"]
        self.assertIn(f"{left}.out --> {right}.in;", model.ned_source)
        self.assertNotIn(f"{left}.out <--> {right}.in;", model.ned_source)
        self.assertIn("packetLength = 100B;", model.ned_source)
        self.assertIn("productionInterval = 0.5s;", model.ned_source)
        self.assertNotIn("out[0]", model.ned_source)
        self.assertEqual(original, preserved)
        self.assertTrue(engine_binding_readiness(original, INV)["engineCompilable"])

    def test_slow_fixture_does_not_infer_faster_traffic(self):
        slow = directed_packet_document(slow=True)
        a = compile_document(self._fixture(), INV)
        b = compile_document(slow, INV)
        self.assertNotEqual(a.ned_source, b.ned_source)
        self.assertIn("productionInterval = 5s;", b.ned_source)
        self.assertNotEqual(a.network_type, b.network_type)

    def test_reversed_scalar_gate_roles_fail_closed(self):
        doc = self._fixture()
        doc["relations"][0]["sourceId"] = "consumer-in"
        doc["relations"][0]["targetId"] = "producer-out"
        with self.assertRaisesRegex(DocumentError, "INVALID_GATE_DIRECTION"):
            validate_document(doc, INV)

    def test_scalar_gate_cannot_be_a_physical_cable(self):
        doc = self._fixture()
        doc["relations"][0]["kind"] = "network.physical-link"
        with self.assertRaisesRegex(DocumentError, "INVALID_LINK"):
            validate_document(doc, INV)

    def test_unverified_directional_gate_cannot_execute(self):
        doc = self._fixture()
        port = next(x for x in doc["elements"] if x["id"] == "producer-out")
        port["properties"]["binding"]["gate"] = "inventedOut"
        self.assertEqual(validate_document(doc, INV), doc)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_unverified_source_model_cannot_claim_packet_output(self):
        doc = self._fixture()
        module = next(x for x in doc["elements"] if x["id"] == "packet-producer")
        module["properties"]["binding"]["nedType"] = "inet.queueing.server.InstantServer"
        self.assertEqual(validate_document(doc, INV), doc)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_scalar_ownership_and_connections_cannot_be_duplicated(self):
        doc = self._fixture()
        duplicate = copy.deepcopy(next(x for x in doc["elements"] if x["id"] == "producer-out"))
        duplicate["id"] = "producer-duplicate"
        doc["elements"].append(duplicate)
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_BINDING"):
            validate_document(doc, INV)
        doc["elements"].pop()
        cloned = copy.deepcopy(doc["relations"][0])
        cloned["id"] = "duplicate-link"
        doc["relations"].append(cloned)
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_INTERFACE_LINK"):
            validate_document(doc, INV)

    def test_scalar_hierarchy_must_belong_to_functional_module(self):
        doc = self._fixture()
        gate = next(x for x in doc["elements"] if x["id"] == "producer-out")
        gate["parentId"] = "packet-consumer"
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_BINDING|INVALID_GATE_DIRECTION|NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_directional_link_does_not_accept_undocumented_channel(self):
        doc = self._fixture()
        doc["relations"][0]["properties"]["channelType"] = "inet.common.Cable"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_directed_engine_ir_rejects_reversed_ends_and_spoofed_mode(self):
        doc = validate_document(self._fixture(), INV)
        ir = EngineIR.from_graph(doc)
        self.assertEqual(ir.connections[0].direction, "directed")
        self.assertEqual(ir.connections[0].source.index, None)
        self.assertEqual(ir.connections[0].target.index, None)
        bad = replace(ir, connections=(replace(ir.connections[0],
                                               source=ir.connections[0].target,
                                               target=ir.connections[0].source),))
        with self.assertRaisesRegex(DocumentError, "INVALID_GATE_DIRECTION"):
            validate_engine_ir(bad, INV)
        bad = replace(ir, connections=(replace(ir.connections[0],
                                               direction="bidirectional"),))
        with self.assertRaisesRegex(DocumentError, "GATE_OUT_OF_RANGE"):
            validate_engine_ir(bad, INV)
        bad = replace(ir, connections=(replace(ir.connections[0],
                                               source=EngineEndpoint("packet-producer", "out", 0)),))
        with self.assertRaisesRegex(DocumentError, "INVALID_GATE_DIRECTION"):
            validate_engine_ir(bad, INV)

    def test_ned_identifier_and_mode_stable_across_document_order(self):
        doc = self._fixture()
        shuffled = copy.deepcopy(doc)
        shuffled["elements"].reverse()
        shuffled["relations"].reverse()
        a, b = compile_document(doc, INV), compile_document(shuffled, INV)
        self.assertEqual((a.network_type, a.ned_source, a.ini_source),
                         (b.network_type, b.ned_source, b.ini_source))

    def test_directed_registry_exact_version_and_duplicate_binding(self):
        current = resolve_directed_gate(
            "inet.queueing.source.ActivePacketSource", "out", "output", INV,
        )
        self.assertEqual(current.gate, "out")
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            resolve_directed_gate("inet.queueing.source.ActivePacketSource", "in", "input", INV)
        changed = copy.deepcopy(INV)
        changed["inet"]["version"] = "9.0.0"
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            resolve_directed_gate("inet.queueing.source.ActivePacketSource", "out", "output", changed)
        with self.assertRaisesRegex(DocumentError, "AMBIGUOUS_PHYSICAL_BINDING"):
            resolve_directed_gate(
                "inet.queueing.source.ActivePacketSource", "out", "output", INV,
                contracts=(current, current),
            )


if __name__ == "__main__":
    unittest.main()
