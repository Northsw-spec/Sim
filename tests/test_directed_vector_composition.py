"""Directed gate vector topology through one v3/EngineIR/INET compiler.

Source tests verify representation, ownership and fail-closed boundaries.
Only the pinned real-engine suite verifies actual packet behavior.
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
from tools.typed_v3_directed_fixture import (
    directed_vector_document, directed_vector_expectations, MULTIPLEXER,
)

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def get(doc: dict, identity: str) -> dict:
    return next(x for x in doc["elements"] if x["id"] == identity)


class DirectedVectorCompositionTests(unittest.TestCase):
    def test_pinned_mux_is_real_inet_module(self):
        declared = {x["type"]: x["kind"] for x in INV["declarations"]}
        self.assertEqual(declared[MULTIPLEXER], "simple")
        contract = resolve_directed_gate(
            MULTIPLEXER, "in", "input", INV, indexed=True,
        )
        self.assertTrue(contract.vector)
        self.assertFalse(resolve_directed_gate(
            MULTIPLEXER, "out", "output", INV,
        ).vector)

    def test_both_vector_indices_and_scalar_gates_compile_to_actual_ned(self):
        source = directed_vector_document()
        original = copy.deepcopy(source)
        self.assertEqual(validate_document(source, INV), original)
        model = compile_document(source, INV)
        mux = model.module_names["packet-mux"]
        a = model.module_names["producer-a"]
        b = model.module_names["producer-b"]
        sink = model.module_names["consumer"]
        self.assertIn(f"{a}.out --> {mux}.in[0];", model.ned_source)
        self.assertIn(f"{b}.out --> {mux}.in[1];", model.ned_source)
        self.assertIn(f"{mux}.out --> {sink}.in;", model.ned_source)
        self.assertIn("in[2];", model.ned_source)
        self.assertNotIn("in++", model.ned_source)
        self.assertEqual(original, source)
        self.assertTrue(engine_binding_readiness(source, INV)["engineCompilable"])

    def test_canonical_identity_and_vector_order_are_deterministic(self):
        doc = directed_vector_document()
        shuffled = copy.deepcopy(doc)
        shuffled["elements"].reverse()
        shuffled["relations"].reverse()
        old = compile_document(doc, INV)
        new = compile_document(shuffled, INV)
        self.assertEqual((old.network_type,old.ned_source,old.ini_source),
                         (new.network_type,new.ned_source,new.ini_source))

    def test_source_paced_control_changes_real_module_parameter_not_mux_semantics(self):
        fast = directed_vector_document()
        slow = directed_vector_document(slow_second=True)
        a,b = compile_document(fast, INV),compile_document(slow, INV)
        self.assertIn("productionInterval = 5s;", b.ned_source)
        self.assertIn("productionInterval = 0.7s;", a.ned_source)
        self.assertNotEqual(a.network_type,b.network_type)
        self.assertEqual(
            directed_vector_expectations(slow_second=True)["assertions"][1]["value"],1)

    def test_missing_indexed_gate_is_not_autofilled(self):
        doc=directed_vector_document()
        doc["elements"]=[x for x in doc["elements"] if x["id"]!="mux-in-1"]
        # Also remove the edge: isolate missing gate from missing reference.
        doc["relations"]=[x for x in doc["relations"] if x["sourceId"]!="producer-b-out"]
        with self.assertRaisesRegex(DocumentError,"UNBOUND_INTERFACE"):
            validate_document(doc,INV)

    def test_skipped_duplicate_or_out_of_range_index_is_rejected(self):
        for index in (0,2,True,-1,None):
            with self.subTest(index=index):
                doc=directed_vector_document()
                gate=get(doc,"mux-in-1")
                gate["properties"]["binding"]["index"]=index
                with self.assertRaisesRegex(DocumentError,
                    "DUPLICATE_BINDING|UNBOUND_INTERFACE|INVALID_GATE"):
                    validate_document(doc,INV)

    def test_scalar_gate_cannot_be_renamed_into_indexed_gate(self):
        doc=directed_vector_document()
        get(doc,"producer-a-out")["properties"]["binding"]["index"]=0
        with self.assertRaisesRegex(DocumentError,"UNBOUND_INTERFACE"):
            validate_document(doc,INV)
        with self.assertRaisesRegex(DocumentError,"NOT_SEMANTICALLY_BOUND"):
            resolve_directed_gate(
                "inet.queueing.source.ActivePacketSource","out","output",INV,indexed=True)


    def test_extra_scalar_alias_of_vector_is_rejected_before_ir_loses_source_port(self):
        # The complete valid mux.in[0]/in[1] vector must not conceal an
        # additional, disconnected mux.in scalar source resource. The old
        # source equality check counted all vector indices but never checked
        # a *separate* scalar declaration with the same gate name. EngineIR
        # would flatten both shapes into one scalar_gates["in"] entry.
        for reverse in (False, True):
            with self.subTest(reverse_elements=reverse):
                doc = directed_vector_document()
                hidden = copy.deepcopy(get(doc, "mux-in-0"))
                hidden["id"] = "mux-in-unindexed-alias"
                del hidden["properties"]["binding"]["index"]
                doc["elements"].append(hidden)
                if reverse:
                    doc["elements"].reverse()
                with self.assertRaisesRegex(DocumentError, "AMBIGUOUS_GATE_SHAPE"):
                    validate_document(doc, INV)

    def test_extra_vector_alias_of_scalar_is_rejected_before_ir(self):
        # Symmetric attack: mux.out is an existing scalar; an additional
        # mux.out[0] source object must be rejected even when unconnected.
        # The gate-name rule belongs to the source graph, not to the
        # version-specific INET module registry.
        for reverse in (False, True):
            with self.subTest(reverse_elements=reverse):
                doc = directed_vector_document()
                hidden = copy.deepcopy(get(doc, "mux-out"))
                hidden["id"] = "mux-out-indexed-alias"
                hidden["properties"]["binding"]["index"] = 0
                doc["elements"].append(hidden)
                if reverse:
                    doc["elements"].reverse()
                with self.assertRaisesRegex(DocumentError, "AMBIGUOUS_GATE_SHAPE"):
                    validate_document(doc, INV)

    def test_vector_cannot_be_bound_as_an_unindexed_scalar(self):
        doc=directed_vector_document()
        get(doc,"mux-in-0")["properties"]["binding"].pop("index")
        # A scalar mux.in alongside indexed mux.in[1] is now rejected
        # immediately as an ambiguous local NED gate shape; it must not
        # reach the later vector-completeness or IR-lowering checks.
        with self.assertRaisesRegex(DocumentError,"AMBIGUOUS_GATE_SHAPE"):
            validate_document(doc,INV)
        with self.assertRaisesRegex(DocumentError,"NOT_SEMANTICALLY_BOUND"):
            resolve_directed_gate(MULTIPLEXER,"in","input",INV)

    def test_vector_gate_direction_must_be_consistent(self):
        doc=directed_vector_document()
        get(doc,"mux-in-1")["properties"]["direction"]="output"
        with self.assertRaisesRegex(DocumentError,"INVALID_GATE_DIRECTION"):
            validate_document(doc,INV)

    def test_directed_engine_ir_enforces_vector_range_even_if_graph_skipped(self):
        doc=validate_document(directed_vector_document(),INV)
        plan=EngineIR.from_graph(doc)
        self.assertEqual(validate_engine_ir(plan,INV),plan)
        arc=next(x for x in plan.connections if x.identity=="producer-b-to-mux")
        for index in (-1,2,None,True):
            with self.subTest(index=index):
                bad=replace(plan,connections=tuple(
                    replace(c,target=EngineEndpoint("packet-mux","in",index))
                    if c.identity==arc.identity else c for c in plan.connections
                ))
                with self.assertRaisesRegex(DocumentError,"GATE_OUT_OF_RANGE"):
                    validate_engine_ir(bad,INV)

    def test_misdeclared_vector_count_is_not_implicitly_resized(self):
        doc=directed_vector_document()
        get(doc,"packet-mux")["properties"]["binding"]["gateSizes"]["in"]=1
        with self.assertRaisesRegex(DocumentError,"UNBOUND_INTERFACE"):
            validate_document(doc,INV)
        get(doc,"packet-mux")["properties"]["binding"]["gateSizes"]["in"]=3
        with self.assertRaisesRegex(DocumentError,"UNBOUND_INTERFACE"):
            validate_document(doc,INV)

    def test_cannot_use_physical_link_for_functional_vector(self):
        doc=directed_vector_document()
        doc["relations"][0]["kind"]="network.physical-link"
        with self.assertRaisesRegex(DocumentError,"INVALID_LINK"):
            validate_document(doc,INV)

    def test_unregistered_vector_module_is_preservable_but_not_executable(self):
        doc=directed_vector_document()
        get(doc,"packet-mux")["properties"]["binding"]["nedType"]="inet.queueing.common.PacketDemultiplexer"
        self.assertEqual(validate_document(doc,INV),doc)
        with self.assertRaisesRegex(DocumentError,"NOT_SEMANTICALLY_BOUND"):
            compile_document(doc,INV)


if __name__=="__main__":
    unittest.main()
