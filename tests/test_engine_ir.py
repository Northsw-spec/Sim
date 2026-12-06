"""End-to-end contracts for typed physical EngineIR ingress and compilation."""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.engine_ir import EngineIR
from sim.semantic_v3 import migrate_v1_to_v3

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class EngineIRBoundaryTests(unittest.TestCase):
    def _fixture(self):
        return json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))

    def test_digest_compatible_with_prior_validated_v1_model(self):
        original = self._fixture()
        plan = EngineIR.from_legacy(original)
        self.assertEqual(plan.stable_fingerprint(), original)
        expected = hashlib.sha256(json.dumps(original, ensure_ascii=False, sort_keys=True,
                                              separators=(",", ":")).encode("utf-8")).hexdigest()[:12]
        generated = compile_document(original, INVENTORY)
        self.assertEqual(generated.network_type, "sim.generated.SimNetwork_" + expected)

    def test_graph_lowers_without_a_legacy_network_document(self):
        original = self._fixture()
        graph = migrate_v1_to_v3(original, INVENTORY)
        graph_plan = EngineIR.from_graph(graph)
        self.assertEqual(graph_plan.stable_fingerprint(), original)
        self.assertEqual(compile_document(graph, INVENTORY).ned_source,
                         compile_document(original, INVENTORY).ned_source)
        self.assertEqual(compile_document(graph, INVENTORY).ini_source,
                         compile_document(original, INVENTORY).ini_source)

    def test_v3_cannot_execute_unknown_versioned_fact(self):
        graph = migrate_v1_to_v3(self._fixture(), INVENTORY)
        owner = next(x["id"] for x in graph["elements"] if x["kind"] == "network.device")
        graph["facts"].append({"id": "future", "kind": "network.routing.bgp", "kindVersion": 1,
                               "ownerId": owner, "data": {"asn": 64512}, "references": []})
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(graph, INVENTORY)

    def test_runner_owns_vector_memory_options_in_v3(self):
        graph = migrate_v1_to_v3(self._fixture(), INVENTORY)
        graph["inetOverrides"]["settings"].append(
            {"scope": "global", "path": "output-vectors-memory-limit", "value": 9000000})
        graph["inetOverrides"]["status"] = "NOT_SEMANTICALLY_BOUND"
        with self.assertRaisesRegex(DocumentError, "UNSAFE_INI_SETTING"):
            compile_document(graph, INVENTORY)


if __name__ == "__main__":
    unittest.main()
