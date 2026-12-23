"""Adversarial architecture contracts for NetworkDocument v3.

No OMNeT++ process is simulated in these tests. Engine execution is checked
separately by the real hosted motor gate.
"""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.semantic_v3 import FACT_SCHEMAS_PATH, validate_v3
import sim.semantic_v3 as graph

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class GraphArchitectureTests(unittest.TestCase):
    def _graph(self):
        source = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/direct-hosts.json").read_text(encoding="utf-8"))
        return validate_v3(source, INVENTORY)

    def _first_port(self, doc):
        return next(e for e in doc["elements"] if e["kind"] == "network.interface")

    def test_malformed_override_fields_are_domain_errors(self):
        for invalid in ([], {}):
            doc = self._graph()
            doc["inetOverrides"]["status"] = invalid
            with self.subTest(status=invalid), self.assertRaisesRegex(DocumentError, "INVALID_OVERRIDE"):
                validate_document(doc, INVENTORY)
            for field, code in (("moduleId", "MISSING_REFERENCE"),
                                ("path", "INVALID_PARAMETER_PATH")):
                doc = self._graph()
                setting = {"scope": "module", "moduleId": "host-a", "path": "test", "value": 1}
                setting[field] = invalid
                doc["inetOverrides"]["settings"].append(setting)
                with self.subTest(field=field, value=invalid), self.assertRaisesRegex(DocumentError, code):
                    validate_document(doc, INVENTORY)

    def test_validation_precedence_and_per_document_port_state(self):
        valid = self._graph()
        doc = copy.deepcopy(valid)
        doc["simulation"]["seed"] = -1
        doc["relations"][0]["sourceId"] = "missing"
        doc["facts"].append({"id": "invalid"})
        for code, restore in (("MISSING_REFERENCE", "relations"),
                              ("INVALID_SEED", "simulation"),
                              ("INVALID_GRAPH_FIELDS", "facts")):
            before = copy.deepcopy(doc)
            with self.subTest(code=code), self.assertRaises(DocumentError) as error:
                validate_v3(doc, INVENTORY)
            self.assertEqual(error.exception.code, code)
            self.assertEqual(before, doc)
            doc[restore] = valid[restore]
            self.assertEqual(validate_v3(valid, INVENTORY), valid)

    def test_structured_reference_ids_return_domain_errors(self):
        for field, collection in (("parentId", "elements"), ("ownerId", "facts"),
                                  ("sourceId", "relations"), ("targetId", "relations")):
            for invalid in ([], {}):
                doc = self._graph()
                doc["facts"] = [{"id": "future", "kind": "future.test", "kindVersion": 1,
                                 "references": [], "data": {}}]
                doc[collection][0][field] = invalid
                with self.subTest(field=field, value=invalid):
                    with self.assertRaises(DocumentError) as caught:
                        validate_v3(doc, INVENTORY)
                    self.assertEqual(caught.exception.code, "INVALID_IDENTIFIER")
                    self.assertEqual(caught.exception.path, f"$.{collection}.{field}")

    def test_unknown_prototype_features_preserved_but_never_executed(self):
        doc = self._graph()
        device = next(x for x in doc["elements"] if x["kind"] == "network.device")
        doc["facts"].append({"id": "bgp-1", "kindVersion": 1, "kind": "network.routing.bgp",
                             "ownerId": device["id"], "references": [],
                             "data": {"asn": 64512, "timers": {"hold": 180}}})
        doc["elements"].append({"id": "medium-1", "kind": "network.wireless-medium",
                                "properties": {"frequencyHz": 2412000000}})
        validate_document(doc, INVENTORY)
        self.assertEqual(next(f for f in doc["facts"] if f["id"] == "bgp-1")["data"]["asn"], 64512)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INVENTORY)

    def test_new_kind_schema_is_data_not_central_if_chain(self):
        catalogue = json.loads(FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
        catalogue["kinds"]["network.routing.bgp@1"] = {
            "ownerKinds": ["network.device"], "required": ["asn"],
            "fields": {"asn": {"type": "integer", "minimum": 1, "maximum": 4294967295}},
            "roles": {"peer": {"targetKinds": ["network.device"]}},
        }
        doc = self._graph()
        device = next(x for x in doc["elements"] if x["kind"] == "network.device")
        doc["facts"].append({"id": "bgp-1", "kindVersion": 1, "kind": "network.routing.bgp",
                             "ownerId": device["id"], "references": [],
                             "data": {"asn": 64512}})
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "fact-model.json"
            path.write_text(json.dumps(catalogue), encoding="utf-8")
            with patch.object(graph, "FACT_SCHEMAS_PATH", path):
                validate_document(doc, INVENTORY)
                next(f for f in doc["facts"] if f["id"] == "bgp-1")["data"]["asn"] = -1
                with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
                    validate_document(doc, INVENTORY)

    def test_schema_driven_fact_to_fact_same_owner_reference(self):
        catalogue = json.loads(FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
        catalogue["kinds"]["network.unregistered.pool@1"] = {
            "ownerKinds": ["network.device"], "fields": {}, "roles": {},
        }
        catalogue["kinds"]["network.unregistered.client@1"] = {
            "ownerKinds": ["network.device"], "fields": {},
            "roles": {"pool": {"targetKinds": ["network.unregistered.pool"],
                                "sameOwner": True, "minimum": 1, "maximum": 1}},
        }
        doc = self._graph()
        nodes = [item["id"] for item in doc["elements"] if item["kind"] == "network.device"]
        doc["facts"].extend([
            {"id": "pool", "kind": "network.unregistered.pool", "kindVersion": 1,
             "ownerId": nodes[0], "data": {}, "references": []},
            {"id": "client", "kind": "network.unregistered.client", "kindVersion": 1,
             "ownerId": nodes[0], "data": {},
             "references": [{"role": "pool", "targetId": "pool"}]},
        ])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "fact-model.json"
            path.write_text(json.dumps(catalogue), encoding="utf-8")
            with patch.object(graph, "FACT_SCHEMAS_PATH", path):
                validate_document(doc, INVENTORY)
                doc["facts"][-1]["ownerId"] = nodes[1]
                with self.assertRaisesRegex(DocumentError, "INVALID_FACT_REFERENCE"):
                    validate_document(doc, INVENTORY)

    def test_schema_structured_unique_field_fails_closed(self):
        catalogue = json.loads(FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
        catalogue["kinds"]["network.unregistered.payload@1"] = {
            "ownerKinds": [], "fields": {"config": {"type": "object"}},
            "required": ["config"], "uniqueFields": [["config"]], "roles": {},
        }
        doc = self._graph()
        for identity, value in [("u1", {"a": 1, "b": [2]}),
                                ("u2", {"b": [2], "a": 1})]:
            doc["facts"].append({
                "id": identity, "kind": "network.unregistered.payload",
                "kindVersion": 1, "data": {"config": value}, "references": [],
            })
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "fact-model.json"
            path.write_text(json.dumps(catalogue), encoding="utf-8")
            with patch.object(graph, "FACT_SCHEMAS_PATH", path):
                with self.assertRaisesRegex(DocumentError, "DUPLICATE_FACT"):
                    validate_document(doc, INVENTORY)

    def test_dangling_ownership_and_cycles_are_rejected(self):
        doc = self._graph()
        doc["elements"].append({"id": "logical-a", "kind": "network.logical-interface",
                                "parentId": "logical-b", "properties": {}})
        doc["elements"].append({"id": "logical-b", "kind": "network.logical-interface",
                                "parentId": "logical-a", "properties": {}})
        with self.assertRaisesRegex(DocumentError, "CYCLIC_PARENT"):
            validate_document(doc, INVENTORY)
        doc["elements"][-1]["parentId"] = "missing"
        with self.assertRaisesRegex(DocumentError, "MISSING_REFERENCE"):
            validate_document(doc, INVENTORY)

    def test_fact_ownership_cycle_rejected_without_protocol_special_cases(self):
        doc = self._graph()
        doc["facts"].extend([
            {"id": "future-a", "kind": "network.unregistered.alpha", "kindVersion": 1,
             "ownerId": "future-b", "data": {}, "references": []},
            {"id": "future-b", "kind": "network.unregistered.beta", "kindVersion": 1,
             "ownerId": "future-a", "data": {}, "references": []},
        ])
        with self.assertRaisesRegex(DocumentError, "CYCLIC_OWNER"):
            validate_document(doc, INVENTORY)
        doc["facts"][-2].pop("ownerId")
        doc["facts"][-1].pop("ownerId")
        validated = validate_document(doc, INVENTORY)
        facts_by_id = {fact["id"]: fact for fact in validated["facts"]}
        self.assertIn("future-a", facts_by_id)
        self.assertIn("future-b", facts_by_id)
        self.assertNotIn("ownerId", facts_by_id["future-a"])
        self.assertNotIn("ownerId", facts_by_id["future-b"])

    def test_global_identity_and_missing_reference_fail_closed(self):
        doc = self._graph()
        doc["facts"].append({"id": doc["elements"][0]["id"], "kindVersion": 1, "kind": "network.custom.unsupported",
                             "data": {}, "references": []})
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_ID"):
            validate_document(doc, INVENTORY)
        doc = self._graph()
        doc["relations"][0]["id"] = doc["elements"][0]["id"]
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_ID"):
            validate_document(doc, INVENTORY)
        doc = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/missing-route.repaired.json").read_text(encoding="utf-8"))
        route = next(f for f in doc["facts"] if f["kind"] == "network.ipv4.static-route")
        route["references"][0]["targetId"] = "missing"
        with self.assertRaisesRegex(DocumentError, "MISSING_REFERENCE"):
            validate_document(doc, INVENTORY)

    def test_link_down_fault_owns_a_direct_v3_physical_relation(self):
        doc = self._graph()
        doc["facts"].append({
            "id": "fault-link-down", "kind": "network.fault.link-down",
            "kindVersion": 2, "ownerId": "host-link", "data": {"at": "1s"},
            "references": [],
        })
        validated = validate_document(doc, INVENTORY)
        fault = next(item for item in validated["facts"] if item["id"] == "fault-link-down")
        self.assertEqual(fault["ownerId"], "host-link")
        invalid = copy.deepcopy(validated)
        next(item for item in invalid["facts"] if item["id"] == "fault-link-down")["ownerId"] = "if-host-a-eth0"
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_OWNER"):
            validate_document(invalid, INVENTORY)

    def test_vlan_uniqueness_and_cross_fact_access_conflicts(self):
        doc = self._graph()
        port = self._first_port(doc)["id"]
        doc["facts"] = [
            {"id": "vlan-a", "kindVersion": 1, "kind": "network.layer2.vlan",
             "data": {"vlanId": 10}, "references": [{"role": "member.access", "targetId": port}]},
            {"id": "vlan-b", "kindVersion": 1, "kind": "network.layer2.vlan",
             "data": {"vlanId": 10}, "references": []},
        ]
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_FACT"):
            validate_document(doc, INVENTORY)
        doc["facts"][1]["data"]["vlanId"] = 20
        doc["facts"][1]["references"] = [{"role": "member.access", "targetId": port}]
        with self.assertRaisesRegex(DocumentError, "CONFLICTING_MEMBERSHIP"):
            validate_document(doc, INVENTORY)

    def test_cross_device_interface_reference_is_rejected(self):
        doc = self._graph()
        port = self._first_port(doc)
        other = next(x for x in doc["elements"] if x["kind"] == "network.device" and x["id"] != port["parentId"])
        doc["facts"].append({"id": "route-a", "kindVersion": 1, "kind": "network.ipv4.static-route",
                             "ownerId": other["id"],
                             "data": {"destination": "198.51.100.0/24", "nextHop": "192.0.2.1"},
                             "references": [{"role": "outgoing-interface", "targetId": port["id"]}]})
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_REFERENCE"):
            validate_document(doc, INVENTORY)

    def test_fact_contract_version_pinned_and_cannot_silently_change_semantics(self):
        doc = self._graph()
        port = self._first_port(doc)
        fact = {"id": "future-ip", "kind": "network.ipv4.address", "kindVersion": 2,
                "ownerId": port["id"], "data": {"address": "192.0.2.9", "prefixLength": 24},
                "references": []}
        doc["facts"].append(fact)
        validate_document(doc, INVENTORY)  # Unknown version remains source-faithful documentation.
        with self.assertRaisesRegex(DocumentError, "network.ipv4.address@2"):
            compile_document(doc, INVENTORY)
        doc["facts"][0]["kindVersion"] = 0
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VERSION"):
            validate_document(doc, INVENTORY)

    def test_offline_bundle_includes_complete_graph_runtime(self):
        manifest = json.loads((ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8"))
        for path in ("capabilities/fact-model-v3.json", "sim/model_binding.py", "sim/semantic_v3.py"):
            self.assertIn(path, manifest["files"])


if __name__ == "__main__":
    unittest.main()
