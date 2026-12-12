"""Lossless v1 migration and adversarial v2 semantic-network contracts."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, document_seed, validate_document
from sim.semantic import migrate_v1_to_v2, project_v2_to_v1

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
FIXTURES = sorted([*ROOT.glob("tests/fixtures/g2/*.json"), *ROOT.glob("tests/fixtures/g3/*.json")])


class SemanticV2Tests(unittest.TestCase):
    def _v2(self):
        fixture = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        return migrate_v1_to_v2(fixture, INVENTORY)

    def test_all_scenario_fixtures_roundtrip_without_executing_unbound_network_overrides(self):
        for path in FIXTURES:
            if path.name.endswith(".expected.json") or path.name.endswith(".repaired.expected.json"):
                continue
            with self.subTest(path=path.name):
                original = json.loads(path.read_text(encoding="utf-8"))
                v2 = migrate_v1_to_v2(original, INVENTORY)
                self.assertEqual(project_v2_to_v1(v2, INVENTORY), original)
                old = compile_document(original, INVENTORY)
                has_legacy_network_override = any(
                    setting["path"] == "config" for setting in v2["inetOverrides"]["settings"]
                )
                if has_legacy_network_override:
                    with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                        compile_document(v2, INVENTORY)
                else:
                    new = compile_document(v2, INVENTORY)
                    self.assertEqual((old.ned_source, old.ini_source), (new.ned_source, new.ini_source))

    def test_migration_produces_typed_port_references_without_layout(self):
        v2 = self._v2()
        self.assertEqual(v2["schemaVersion"], 2)
        self.assertTrue(v2["interfaces"])
        self.assertEqual(len(v2["links"]), 1)
        self.assertIn(v2["links"][0]["sourceInterfaceId"], {i["id"] for i in v2["interfaces"]})
        self.assertNotIn("viewLayout", v2)

    def test_seed_provenance_uses_canonical_field_for_v1_and_v2(self):
        legacy = json.loads((ROOT / "tests/fixtures/g3/ospfv2-path.json").read_text(encoding="utf-8"))
        typed = migrate_v1_to_v2(legacy, INVENTORY)
        self.assertEqual(document_seed(legacy), legacy["seed"])
        self.assertEqual(document_seed(typed), typed["simulation"]["seed"])
        typed["simulation"]["seed"] = 43
        self.assertEqual(document_seed(typed), 43)

    def test_migration_preserves_runner_owned_output_override_but_engine_refuses_it(self):
        legacy = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        legacy["settings"] = [setting for setting in legacy["settings"] if setting["path"] != "config"]
        legacy["settings"].append({"scope": "global", "path": "vector-buffer", "value": "64KiB"})
        typed = migrate_v1_to_v2(legacy, INVENTORY)
        self.assertEqual(project_v2_to_v1(typed, INVENTORY), legacy)
        with self.assertRaisesRegex(DocumentError, "UNSAFE_INI_SETTING"):
            compile_document(typed, INVENTORY)

    def test_ipv4_address_is_projected_from_typed_fact_not_duplicate_raw_ini(self):
        doc = self._v2()
        doc["inetOverrides"]["settings"] = [s for s in doc["inetOverrides"]["settings"] if s["path"] != "config"]
        host = next(i for i in doc["interfaces"] if i["deviceId"] == "host-a" and i["binding"]["gate"] == "ethg")
        doc["ipv4Addresses"].append({"id": "address-host-a", "interfaceId": host["id"], "address": "192.0.2.1", "prefixLength": 24})
        compiled = compile_document(doc, INVENTORY)
        self.assertIn("192.0.2.1", compiled.ini_source)
        self.assertIn("255.255.255.0", compiled.ini_source)
        self.assertIn("hosts=", compiled.ini_source)

    def test_cannot_have_two_owners_of_same_ipv4_config(self):
        doc = self._v2()
        host = next(i for i in doc["interfaces"] if i["deviceId"] == "host-a" and i["binding"]["gate"] == "ethg")
        doc["ipv4Addresses"].append({"id": "address", "interfaceId": host["id"], "address": "192.0.2.1", "prefixLength": 24})
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc, INVENTORY)

    def test_unbound_vlan_is_retained_as_document_but_refused_by_engine(self):
        doc = self._v2()
        doc["vlans"].append({"id": "vlan-42", "vlanId": 42, "memberships": []})
        validate_document(doc, INVENTORY)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INVENTORY)

    def test_invalid_ipv4_and_unknown_ports_are_rejected(self):
        doc = self._v2()
        doc["ipv4Addresses"].append({"id": "bad", "interfaceId": "missing", "address": "192.0.2.8", "prefixLength": 24})
        with self.assertRaisesRegex(DocumentError, "MISSING_REFERENCE"):
            validate_document(doc, INVENTORY)
        doc["ipv4Addresses"][0]["interfaceId"] = doc["interfaces"][0]["id"]
        doc["ipv4Addresses"][0]["address"] = "999.1.1.1"
        with self.assertRaisesRegex(DocumentError, "INVALID_IPV4"):
            validate_document(doc, INVENTORY)

    def test_channel_parameters_require_a_channel_type_in_v1_and_v2(self):
        legacy = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        legacy["links"][0].pop("channelType")
        legacy["links"][0]["channelParameters"] = {"delay": "1ms"}
        with self.assertRaisesRegex(DocumentError, "MISSING_CHANNEL_TYPE"):
            validate_document(legacy, INVENTORY)

        typed = self._v2()
        typed["links"][0]["binding"].pop("channelType")
        typed["links"][0]["binding"]["channelParameters"] = {"delay": "1ms"}
        with self.assertRaisesRegex(DocumentError, "MISSING_CHANNEL_TYPE"):
            validate_document(typed, INVENTORY)

    def test_migration_does_not_mutate_input(self):
        fixture = json.loads((ROOT / "tests/fixtures/g3/rstp-ring.json").read_text(encoding="utf-8"))
        original = copy.deepcopy(fixture)
        _ = migrate_v1_to_v2(fixture, INVENTORY)
        self.assertEqual(fixture, original)

    def test_document_only_service_traffic_and_fault_have_typed_relationships(self):
        doc = self._v2()
        doc["services"] = [{"id": "dhcp", "kind": "dhcp-server", "deviceId": "missing", "configuration": {}}]
        with self.assertRaisesRegex(DocumentError, "INVALID_SERVICE"):
            validate_document(doc, INVENTORY)
        doc["services"] = []
        doc["traffic"] = [{"id": "ping-1", "kind": "icmp", "sourceDeviceId": "host-a",
                           "destinationDeviceId": "missing", "parameters": {}}]
        with self.assertRaisesRegex(DocumentError, "MISSING_REFERENCE"):
            validate_document(doc, INVENTORY)
        doc["traffic"] = []
        doc["faults"] = [{"id": "port-cut", "kind": "interface-down",
                          "target": {"entity": "interface", "id": "missing"}, "parameters": {}}]
        with self.assertRaisesRegex(DocumentError, "MISSING_REFERENCE"):
            validate_document(doc, INVENTORY)

    def test_no_overrides_flag_cannot_coexist_with_engine_override(self):
        doc = self._v2()
        doc["inetOverrides"]["status"] = "NO_OVERRIDES"
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            validate_document(doc, INVENTORY)

    def test_v2_rejects_missing_or_out_of_range_engine_gates(self):
        doc = self._v2()
        port = doc["interfaces"][0]
        port["binding"]["index"] = 99
        with self.assertRaisesRegex(DocumentError, "UNBOUND_INTERFACE"):
            validate_document(doc, INVENTORY)
        doc = self._v2()
        doc["interfaces"].pop()
        with self.assertRaisesRegex(DocumentError, "UNBOUND_INTERFACE"):
            validate_document(doc, INVENTORY)

    def test_v2_rejects_duplicate_physical_port_in_two_links(self):
        doc = self._v2()
        duplicated = copy.deepcopy(doc["links"][0])
        duplicated["id"] = "duplicate-link"
        doc["links"].append(duplicated)
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_INTERFACE_LINK"):
            validate_document(doc, INVENTORY)

    def test_numeric_vlan_id_is_unique_and_access_memberships_do_not_conflict(self):
        doc = self._v2()
        port = doc["interfaces"][0]["id"]
        doc["vlans"] = [{"id": "vlan-a", "vlanId": 20, "memberships": [{"interfaceId": port, "mode": "access"}]},
                        {"id": "vlan-b", "vlanId": 20, "memberships": []}]
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_VLAN_NUMBER"):
            validate_document(doc, INVENTORY)
        doc["vlans"][1]["vlanId"] = 30
        doc["vlans"][1]["memberships"] = [{"interfaceId": port, "mode": "access"}]
        with self.assertRaisesRegex(DocumentError, "CONFLICTING_VLAN_MODE"):
            validate_document(doc, INVENTORY)

    def test_vlan_trunk_can_belong_to_multiple_vlans(self):
        doc = self._v2()
        port = doc["interfaces"][0]["id"]
        doc["vlans"] = [{"id": "vlan-a", "vlanId": 20, "memberships": [{"interfaceId": port, "mode": "trunk"}]},
                        {"id": "vlan-b", "vlanId": 30, "memberships": [{"interfaceId": port, "mode": "trunk"}]}]
        self.assertEqual(len(validate_document(doc, INVENTORY)["vlans"]), 2)

    def test_wrong_fault_target_kind_rejected_before_engine(self):
        doc = self._v2()
        doc["faults"] = [{"id": "f1", "kind": "interface-down",
                          "target": {"entity": "device", "id": doc["devices"][0]["id"]},
                          "parameters": {}}]
        with self.assertRaisesRegex(DocumentError, "INVALID_FAULT_TARGET"):
            validate_document(doc, INVENTORY)

    def test_huge_gate_count_is_rejected_without_allocation(self):
        doc = self._v2()
        doc["devices"][0]["binding"]["gateSizes"]["ethg"] = 10 ** 12
        with self.assertRaisesRegex(DocumentError, "V2_RESOURCE_LIMIT|INVALID_GATE"):
            validate_document(doc, INVENTORY)

    def test_typed_fact_budget_refuses_large_documents_before_iterating(self):
        from unittest import mock
        doc = self._v2()
        doc["services"] = [
            {"id": "svc-" + str(i), "kind": "dhcp-client", "deviceId": "host-a", "configuration": {}}
            for i in range(3)
        ]
        with mock.patch("sim.semantic.MAX_DOCUMENT_TYPED_FACTS", 2):
            with self.assertRaisesRegex(DocumentError, "V2_RESOURCE_LIMIT"):
                validate_document(doc, INVENTORY)

    def test_typed_port_kind_cannot_claim_ethernet_for_other_gate(self):
        doc = self._v2()
        doc["interfaces"][0]["kind"] = "other" if doc["interfaces"][0]["binding"]["gate"] == "ethg" else "ethernet"
        with self.assertRaisesRegex(DocumentError, "INTERFACE_KIND_MISMATCH"):
            validate_document(doc, INVENTORY)

    def test_vlan_membership_budget_counts_all_vlan_rows(self):
        from unittest import mock
        doc = self._v2()
        port = doc["interfaces"][0]["id"]
        doc["vlans"] = [
            {"id": "vlan-42", "vlanId": 42, "memberships": [{"interfaceId": port, "mode": "trunk"}]},
            {"id": "vlan-43", "vlanId": 43, "memberships": [{"interfaceId": port, "mode": "trunk"}]},
        ]
        with mock.patch("sim.semantic.MAX_DOCUMENT_MEMBERSHIPS", 1):
            with self.assertRaisesRegex(DocumentError, "V2_RESOURCE_LIMIT"):
                validate_document(doc, INVENTORY)


if __name__ == "__main__":
    unittest.main()
