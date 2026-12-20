"""Fail-closed v3-to-INET contract for the bounded static UDP NAT profile."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest
from unittest import mock

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.binding_registry import GRAPH_BINDINGS
from tools.typed_v3_nat_fixture import ipv4_nat_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class Ipv4StaticNatBindingTests(unittest.TestCase):
    def compile(self, source: dict):
        document = validate_document(source, INVENTORY)
        return document, compile_document(document, INVENTORY)

    def test_typed_v3_emits_only_the_versioned_static_udp_nat_effect(self):
        document, generated = self.compile(ipv4_nat_document())
        contract = next(item for item in GRAPH_BINDINGS
                        if "network.nat.ipv4.static-map@1" in item.kinds)
        self.assertEqual(contract.inet_version, "4.7.0")
        self.assertEqual(contract.requires, frozenset({"inet-4.7.0-ipv4-network-configurator-v1"}))
        self.assertIn("ipv4.natTable.config", generated.ini_source)
        self.assertIn('type=\\"prerouting\\"', generated.ini_source)
        self.assertIn('type=\\"postrouting\\"', generated.ini_source)
        self.assertIn("has(udp)", generated.ini_source)
        self.assertNotIn("expr(", generated.ini_source)
        self.assertIn("203.0.113.1", generated.ini_source)
        self.assertIn("10.40.0.2", generated.ini_source)
        self.assertEqual(generated.ini_source.count("ipv4.natTable.config"), 1)

    def test_matched_no_map_control_emits_no_nat_table_override(self):
        _document, generated = self.compile(ipv4_nat_document(translation_enabled=False))
        self.assertNotIn("ipv4.natTable.config", generated.ini_source)

    def test_competing_nat_table_authority_fails_closed(self):
        document = ipv4_nat_document()
        document["inetOverrides"]["settings"].append({
            "scope": "module", "moduleId": "nat-router",
            "path": "ipv4.natTable.config",
            "value": {"type": "xml", "value": "<config/>"},
        })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            self.compile(document)

    def test_adapter_renderer_cannot_validate_itself_through_its_source_oracle(self):
        document = ipv4_nat_document()
        with mock.patch("sim.inet_ipv4_nat_binding._settings", return_value=()):
            with self.assertRaisesRegex(DocumentError, "INVALID_SETTING_SEMANTICS"):
                self.compile(document)

    def test_inside_interface_must_be_directly_linked_to_inside_host(self):
        document = ipv4_nat_document()
        document["relations"] = [row for row in document["relations"]
                                 if row["id"] != "inside-access-link"]
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_NAT_TOPOLOGY"):
            self.compile(document)

    def test_inside_endpoint_must_share_its_explicit_subnet_with_router(self):
        document = ipv4_nat_document()
        address = next(row for row in document["facts"]
                       if row["id"] == "ip-inside-client-eth0")
        address["data"]["address"] = "10.41.0.2"
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_NAT_TOPOLOGY"):
            self.compile(document)

    def test_network_and_broadcast_addresses_are_rejected_for_nat_endpoints(self):
        for value in ("10.40.0.0", "10.40.0.255"):
            with self.subTest(address=value):
                document = ipv4_nat_document()
                address = next(row for row in document["facts"]
                               if row["id"] == "ip-inside-client-eth0")
                address["data"]["address"] = value
                with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
                    self.compile(document)

    def test_partially_overlapping_inside_and_outside_subnets_are_rejected(self):
        document = ipv4_nat_document()
        for identity in ("ip-inside-client-eth0", "ip-nat-router-eth0"):
            address = next(row for row in document["facts"] if row["id"] == identity)
            address["data"]["prefixLength"] = 25
        outside = next(row for row in document["facts"]
                       if row["id"] == "ip-nat-router-eth1")
        outside["data"]["address"] = "10.40.0.200"
        outside["data"]["prefixLength"] = 24
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_NAT_TOPOLOGY"):
            self.compile(document)

    def test_one_map_per_document_is_enforced(self):
        document = ipv4_nat_document()
        duplicate = copy.deepcopy(next(row for row in document["facts"]
                                       if row["kind"] == "network.nat.ipv4.static-map"))
        duplicate["id"] = "second-static-map"
        document["facts"].append(duplicate)
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_NAT_PROFILE"):
            self.compile(document)

    def test_inside_and_outside_interfaces_must_be_distinct(self):
        document = ipv4_nat_document()
        fact = next(row for row in document["facts"]
                    if row["kind"] == "network.nat.ipv4.static-map")
        next(row for row in fact["references"]
             if row["role"] == "outside-interface")["targetId"] = "if-nat-router-eth0"
        with self.assertRaises(DocumentError):
            self.compile(document)


if __name__ == "__main__":
    unittest.main()
