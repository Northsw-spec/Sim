"""End-to-end contracts for typed physical EngineIR ingress and compilation."""
from __future__ import annotations

import hashlib
import json
import unittest
from unittest.mock import patch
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

    def _executable_graph(self):
        graph = migrate_v1_to_v3(self._fixture(), INVENTORY)
        graph["inetOverrides"]["settings"] = [
            setting for setting in graph["inetOverrides"]["settings"]
            if not (setting["scope"] == "module" and setting["path"] == "config")
        ]
        return graph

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
        graph = self._executable_graph()
        without_xml = dict(original)
        without_xml["settings"] = [
            setting for setting in original["settings"]
            if not (setting["scope"] == "module" and setting["path"] == "config")
        ]
        graph_plan = EngineIR.from_graph(graph)
        self.assertEqual(graph_plan.stable_fingerprint(), without_xml)
        self.assertEqual(compile_document(graph, INVENTORY).ned_source,
                         compile_document(without_xml, INVENTORY).ned_source)
        self.assertEqual(compile_document(graph, INVENTORY).ini_source,
                         compile_document(without_xml, INVENTORY).ini_source)

    def test_v3_validation_and_execution_never_use_legacy_projection(self):
        from sim.domain import validate_document
        graph = self._executable_graph()
        with patch("sim.semantic_v3._legacy_topology",
                   side_effect=AssertionError("v1 projection reached")):
            validate_document(graph, INVENTORY)
            compile_document(graph, INVENTORY)

    def test_malformed_v3_properties_are_controlled_document_errors(self):
        import copy
        from sim.domain import validate_document
        valid = self._executable_graph()
        first_device = next(x for x in valid["elements"] if x["kind"] == "network.device")
        first_link = valid["relations"][0]
        mutations = [
            ("bad-model", lambda d: d["elements"][0]["properties"]["binding"].__setitem__("nedType", 123)),
            ("bad-parameters", lambda d: d["elements"][0]["properties"]["binding"].__setitem__("parameters", [1, 2])),
            ("bad-channel", lambda d: d["relations"][0]["properties"].__setitem__("channelParameters", [1])),
            ("bad-override", lambda d: d["inetOverrides"]["settings"].append({"scope": "module", "path": "foo", "value": 1})),
            ("bad-override-type", lambda d: d["inetOverrides"]["settings"].append([1])),
        ]
        for label, change in mutations:
            with self.subTest(case=label):
                graph = copy.deepcopy(valid)
                change(graph)
                with self.assertRaises(DocumentError):
                    validate_document(graph, INVENTORY)

    def test_graph_rejects_noncanonical_physical_binding(self):
        from sim.domain import validate_document
        graph = migrate_v1_to_v3(self._fixture(), INVENTORY)
        device = next(x for x in graph["elements"] if x["kind"] == "network.device")
        device["properties"]["binding"]["mysteryGate"] = "unverified"
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING"):
            validate_document(graph, INVENTORY)

    def test_graph_physical_gate_budget_is_bounded_before_materializing_ports(self):
        from sim.domain import validate_document
        graph = migrate_v1_to_v3(self._fixture(), INVENTORY)
        devices = [
            x for x in graph["elements"] if x["kind"] == "network.device"
            and x["properties"]["binding"].get("gateSizes", {}).get("ethg")
        ]
        for device in devices:
            device["properties"]["binding"]["gateSizes"]["ethg"] = 5000
        with self.assertRaisesRegex(DocumentError, "RESOURCE_LIMIT"):
            validate_document(graph, INVENTORY)

    def test_v3_cannot_execute_unknown_versioned_fact(self):
        graph = migrate_v1_to_v3(self._fixture(), INVENTORY)
        owner = next(x["id"] for x in graph["elements"] if x["kind"] == "network.device")
        graph["facts"].append({"id": "future", "kind": "network.routing.bgp", "kindVersion": 1,
                               "ownerId": owner, "data": {"asn": 64512}, "references": []})
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(graph, INVENTORY)


    def test_nested_bound_device_is_documentation_only_not_silently_flattened(self):
        import copy
        from sim.domain import validate_document
        from sim.semantic import engine_binding_readiness

        graph = self._executable_graph()
        devices = [item for item in graph["elements"]
                   if item["kind"] == "network.device"
                   and item["properties"].get("binding", {}).get("gateSizes", {}).get("ethg")]
        self.assertGreaterEqual(len(devices), 2)
        child, parent = devices[:2]
        child["parentId"] = parent["id"]
        original = copy.deepcopy(graph)
        # The source document must retain legitimate nested ownership without
        # pretending that current NED generation can preserve that hierarchy.
        self.assertEqual(validate_document(graph, INVENTORY), original)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND.*nested"):
            compile_document(graph, INVENTORY)
        readiness = engine_binding_readiness(graph, INVENTORY)
        self.assertFalse(readiness["engineCompilable"])
        self.assertEqual(readiness["engineBlocker"]["code"], "NOT_SEMANTICALLY_BOUND")
        self.assertEqual(graph, original)

    def test_explicit_zero_gate_vector_is_valid_but_has_no_connectable_endpoint(self):
        from sim.domain import validate_document
        from sim.engine_ir import EngineNode, EngineConnection, EngineEndpoint, validate_engine_ir
        from dataclasses import replace

        graph = {
            "schemaVersion": 3, "id": "zero-gate-vector", "revision": 0,
            "elements": [{
                "id": "isolated-node", "kind": "network.device",
                "properties": {"binding": {
                    "engine": "inet", "nedType": "inet.node.inet.StandardHost",
                    "gateSizes": {"ethg": 0}, "parameters": {},
                }},
            }],
            "relations": [], "facts": [],
            "simulation": {"simTimeLimit": "1s", "seed": 1},
            "inetOverrides": {"settings": [], "status": "NO_OVERRIDES"},
        }
        self.assertEqual(validate_document(graph, INVENTORY), graph)
        result = compile_document(graph, INVENTORY)
        self.assertIn("ethg[0];", result.ned_source)
        self.assertEqual(result.status, "GENERATED_NOT_RUN")

        ir = EngineIR.from_graph(graph)
        self.assertEqual(validate_engine_ir(ir, INVENTORY), ir)
        node = ir.nodes[0]
        bad = replace(ir, nodes=(replace(node, gate_sizes={"ethg": -1}),))
        with self.assertRaisesRegex(DocumentError, "INVALID_GATE_SIZE"):
            validate_engine_ir(bad, INVENTORY)
        invalid_connection = EngineConnection(
            "unbound-gate", EngineEndpoint("isolated-node", "ethg", 0),
            EngineEndpoint("isolated-node", "ethg", 1), None, {},
        )
        with self.assertRaisesRegex(DocumentError, "GATE_OUT_OF_RANGE"):
            validate_engine_ir(replace(ir, connections=(invalid_connection,)), INVENTORY)

    def test_runner_owns_vector_memory_options_in_v3(self):
        graph = self._executable_graph()
        graph["inetOverrides"]["settings"].append(
            {"scope": "global", "path": "output-vectors-memory-limit", "value": 9000000})
        graph["inetOverrides"]["status"] = "NOT_SEMANTICALLY_BOUND"
        with self.assertRaisesRegex(DocumentError, "UNSAFE_INI_SETTING"):
            compile_document(graph, INVENTORY)


if __name__ == "__main__":
    unittest.main()
