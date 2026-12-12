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
from sim.domain import DocumentError, document_seed, validate_document
from sim.semantic import engine_binding_readiness, migrate_v1_to_v2
from sim.semantic_v3 import (
    FACT_SCHEMAS_PATH, migrate_v1_to_v3, migrate_v2_to_v3,
    project_v3_physical_only, validate_v3,
)
import sim.semantic_v3 as graph

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class GraphArchitectureTests(unittest.TestCase):
    def _v2(self):
        source = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        return migrate_v1_to_v2(source, INVENTORY)

    def _graph(self):
        return migrate_v2_to_v3(self._v2(), INVENTORY)

    def _first_port(self, doc):
        return next(e for e in doc["elements"] if e["kind"] == "network.interface")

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

    def test_v1_fixtures_migrate_without_changing_engine_topology(self):
        for path in sorted([*ROOT.glob("tests/fixtures/g2/*.json"), *ROOT.glob("tests/fixtures/g3/*.json")]):
            if path.name.endswith(".expected.json") or path.name.endswith(".repaired.expected.json"):
                continue
            with self.subTest(path=path.name):
                old = json.loads(path.read_text(encoding="utf-8"))
                original = copy.deepcopy(old)
                graph_doc = migrate_v1_to_v3(old, INVENTORY)
                self.assertEqual(graph_doc["schemaVersion"], 3)
                self.assertEqual(project_v3_physical_only(graph_doc, INVENTORY), old)
                self.assertEqual(old, original)
                self.assertEqual(document_seed(graph_doc), old["seed"])
                self.assertNotIn("ipv4Addresses", graph_doc)
                self.assertNotIn("ospfInstances", graph_doc)

    def test_every_v2_fact_family_survives_generic_graph_migration(self):
        original = self._v2()
        devices = original["devices"]
        ports = original["interfaces"]
        p = ports[0]["id"]
        d = ports[0]["deviceId"]
        original["ipv4Addresses"].append({"id": "a1", "interfaceId": p, "address": "192.0.2.10", "prefixLength": 24})
        original["staticRoutes"].append({"id": "r1", "deviceId": d,
                                         "destination": "203.0.113.0/24", "nextHop": "192.0.2.1",
                                         "outgoingInterfaceId": p, "metric": 10})
        original["vlans"].append({"id": "v1", "vlanId": 201,
                                  "memberships": [{"interfaceId": p, "mode": "trunk"}]})
        original["ospfInstances"].append({"id": "ospf1", "deviceId": d, "routerId": "1.1.1.1",
                                          "areaId": "0.0.0.0", "interfaceIds": [p]})
        original["services"].append({"id": "dhcp1", "kind": "dhcp-server", "deviceId": d,
                                     "configuration": {"pool": "192.0.2.0/24"}})
        original["traffic"].append({"id": "traffic1", "kind": "icmp",
                                    "sourceDeviceId": d, "destinationDeviceId": devices[-1]["id"],
                                    "parameters": {"payload": 25}})
        original["faults"].append({"id": "fault1", "kind": "interface-down",
                                  "target": {"entity": "interface", "id": p}, "parameters": {"start": "1s"}})
        original = validate_document(original, INVENTORY)
        before = copy.deepcopy(original)
        migrated = migrate_v2_to_v3(original, INVENTORY)
        self.assertEqual(before, original)
        self.assertEqual(
            {f["kind"] for f in migrated["facts"]},
            {"network.ipv4.address", "network.ipv4.static-route", "network.layer2.vlan",
             "network.routing.ospfv2", "network.service.dhcp-server",
             "network.traffic.icmp", "network.fault.interface-down"},
        )
        self.assertEqual(len(migrated["facts"]), 7)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(migrated, INVENTORY)
        self.assertFalse(engine_binding_readiness(migrated, INVENTORY)["engineCompilable"])

    def test_typed_ipv4_compiles_identically_without_protocol_root_fields(self):
        v2 = self._v2()
        v2["inetOverrides"]["settings"] = [
            setting for setting in v2["inetOverrides"]["settings"] if setting["path"] != "config"
        ]
        # The v3 manual policy refuses any unaddressed active IP port.
        # Compare faithful, COMPLETE v2/v3 address sources rather than
        # relying on INET to silently auto-assign a missing address.
        ports = [p for p in v2["interfaces"] if p["kind"] == "ethernet"]
        for i, port in enumerate(ports):
            v2["ipv4Addresses"].append({
                "id": "typed-ip-" + str(i), "interfaceId": port["id"],
                "address": "192.0.2." + str(40 + i), "prefixLength": 24,
            })
        a = compile_document(v2, INVENTORY)
        migrated = migrate_v2_to_v3(v2, INVENTORY)
        # A true v3 adapter must not call the older v2 adapter.
        with patch("sim.inet_ipv4_binding.project_ipv4_to_inet",
                   side_effect=AssertionError("v3 routed through v2 binding")):
            b = compile_document(migrated, INVENTORY)
        self.assertEqual((a.ned_source, a.ini_source), (b.ned_source, b.ini_source))
        self.assertEqual(b.module_names, a.module_names)
        self.assertNotIn("ipv4Addresses", migrated)
        self.assertEqual(engine_binding_readiness(migrated, INVENTORY)["engineCompilable"], True)

    def test_unknown_prototype_features_preserved_but_never_executed(self):
        doc = self._graph()
        device = next(x for x in doc["elements"] if x["kind"] == "network.device")
        doc["facts"].append({"id": "bgp-1", "kindVersion": 1, "kind": "network.routing.bgp",
                             "ownerId": device["id"], "references": [],
                             "data": {"asn": 64512, "timers": {"hold": 180}}})
        doc["elements"].append({"id": "medium-1", "kind": "network.wireless-medium",
                                "properties": {"frequencyHz": 2412000000}})
        validate_document(doc, INVENTORY)
        self.assertEqual(doc["facts"][0]["data"]["asn"], 64512)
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
                doc["facts"][0]["data"]["asn"] = -1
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
        doc["facts"][1]["ownerId"] = doc["elements"][0]["id"]
        self.assertEqual(len(validate_document(doc, INVENTORY)["facts"]), 2)

    def test_global_identity_and_missing_reference_fail_closed(self):
        doc = self._graph()
        doc["facts"].append({"id": doc["elements"][0]["id"], "kindVersion": 1, "kind": "network.custom.unsupported",
                             "data": {}, "references": []})
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_ID"):
            validate_document(doc, INVENTORY)
        doc["facts"][0]["id"] = "new-fact"
        doc["facts"][0]["references"].append({"role": "peer", "targetId": "missing"})
        with self.assertRaisesRegex(DocumentError, "MISSING_REFERENCE"):
            validate_document(doc, INVENTORY)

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

    def test_link_down_fault_owns_relation_not_an_interface(self):
        old = self._v2()
        link = old["links"][0]["id"]
        old["faults"].append({"id": "f-link", "kind": "link-down",
                              "target": {"entity": "link", "id": link}, "parameters": {}})
        doc = migrate_v2_to_v3(old, INVENTORY)
        self.assertEqual(next(f for f in doc["facts"] if f["id"] == "f-link")["ownerId"], link)

    def test_cross_collection_id_collisions_preserve_source_relations(self):
        doc = self._v2()
        original_port_id = doc["interfaces"][0]["id"]
        shared_id = doc["devices"][0]["id"]
        doc["interfaces"][0]["id"] = shared_id
        for link in doc["links"]:
            for endpoint in ("sourceInterfaceId", "destinationInterfaceId"):
                if link[endpoint] == original_port_id:
                    link[endpoint] = shared_id
        doc["links"][0]["id"] = shared_id
        doc["ipv4Addresses"].append({"id": shared_id, "interfaceId": shared_id,
                                     "address": "192.0.2.10", "prefixLength": 24})
        validate_document(doc, INVENTORY)  # v2 IDs are unique only by collection.
        original = copy.deepcopy(doc)
        migrated = migrate_v2_to_v3(doc, INVENTORY)
        self.assertEqual(doc, original)
        self.assertEqual(migrated, migrate_v2_to_v3(doc, INVENTORY))
        all_ids = [item["id"] for field in ("elements", "relations", "facts") for item in migrated[field]]
        self.assertEqual(len(all_ids), len(set(all_ids)))
        remapped_port = next(e for e in migrated["elements"] if e.get("sourceIdentity", {}).get("collection") == "interfaces")
        self.assertEqual(remapped_port["sourceIdentity"]["id"], shared_id)
        route_owner = migrated["facts"][0]
        self.assertEqual(route_owner["ownerId"], remapped_port["id"])
        graph_link = migrated["relations"][0]
        self.assertIn(remapped_port["id"], (graph_link["sourceId"], graph_link["targetId"]))
        self.assertEqual(graph_link["sourceIdentity"], {"collection": "links", "id": shared_id})
        physical = project_v3_physical_only(migrated, INVENTORY)
        self.assertEqual(physical["links"][0]["id"], shared_id)
        self.assertEqual(physical["links"][0]["source"]["moduleId"], doc["interfaces"][0]["deviceId"])
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_ID"):
            tampered = copy.deepcopy(migrated)
            tampered["relations"][0]["id"] = shared_id
            validate_document(tampered, INVENTORY)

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
