"""Typed OSPFv3 projection and strict profile boundary tests."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from sim.binding_registry import GRAPH_BINDINGS
from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.inet_ipv6_binding import OSPFV3_ROUTER
from sim.inet_ospfv3_binding import BINDING_ID, KINDS
from tools.typed_v3_ospfv3_fixture import ospfv3_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class OspfV3BindingTests(unittest.TestCase):
    def compile_document(self, source: dict):
        document = validate_document(source, INVENTORY)
        return document, compile_document(document, INVENTORY)

    def compile(self, *, area_mismatch: bool = False):
        return self.compile_document(ospfv3_document(area_mismatch=area_mismatch))

    def test_typed_v3_emits_explicit_versioned_native_configuration(self):
        document, generated = self.compile()
        self.assertIn("ospf.ospfv3Splitter.ospfv3RoutingConfig", generated.ini_source)
        self.assertIn("<RouterID>10.0.0.1</RouterID>", generated.ini_source)
        self.assertIn("<InterfaceType>Broadcast</InterfaceType>", generated.ini_source)
        self.assertIn("<Area>0.0.0.0</Area>", generated.ini_source)
        self.assertIn("<HelloInterval>1</HelloInterval>", generated.ini_source)
        self.assertIn("<DeadInterval>4</DeadInterval>", generated.ini_source)
        self.assertIn('ospf.checksumMode = "computed"', generated.ini_source)
        self.assertNotIn("*.OspfRoutera.hasIpv6", generated.ini_source)
        self.assertEqual(document["id"], "typed-v3-ospfv3-route")

    def test_area_mismatch_is_explicitly_configurable_as_a_negative_case(self):
        _document, generated = self.compile(area_mismatch=True)
        self.assertIn("<Area>0.0.0.1</Area>", generated.ini_source)

    def test_duplicate_router_id_is_rejected(self):
        raw = ospfv3_document()
        next(f for f in raw["facts"] if f["id"] == "process-router-b")["data"]["routerId"] = "10.0.0.1"
        with self.assertRaisesRegex(DocumentError, "unique"):
            compile_document(validate_document(raw, INVENTORY), INVENTORY)

    def test_missing_router_interface_policy_is_rejected(self):
        raw = ospfv3_document()
        raw["facts"] = [fact for fact in raw["facts"] if fact["id"] != "ospfv3-router-a-eth1"]
        with self.assertRaisesRegex(DocumentError, "every active OSPFv3 router interface"):
            compile_document(validate_document(raw, INVENTORY), INVENTORY)

    def test_zero_router_priority_is_a_valid_broadcast_interface_value(self):
        raw = ospfv3_document()
        next(f for f in raw["facts"] if f["id"] == "ospfv3-router-a-eth0")["data"]["routerPriority"] = 0
        _document, generated = self.compile_document(raw)
        self.assertIn("<RouterPriority>0</RouterPriority>", generated.ini_source)

    def test_adjacent_routers_must_agree_on_hello_and_dead_intervals(self):
        raw = ospfv3_document()
        next(f for f in raw["facts"] if f["id"] == "ospfv3-router-b-eth0")["data"]["helloIntervalSeconds"] = 2
        with self.assertRaisesRegex(DocumentError, "matching HelloInterval and DeadInterval"):
            self.compile_document(raw)

    def test_dead_interval_must_exceed_hello_interval(self):
        raw = ospfv3_document()
        policy = next(f for f in raw["facts"] if f["id"] == "ospfv3-router-a-eth0")["data"]
        policy["deadIntervalSeconds"] = policy["helloIntervalSeconds"]
        with self.assertRaisesRegex(DocumentError, "larger DeadInterval"):
            self.compile_document(raw)

    def test_unrelated_protocol_facts_are_rejected_from_this_bounded_profile(self):
        raw = ospfv3_document()
        raw["facts"].append({
            "id": "extra-link-fault", "kind": "network.fault.link-down",
            "kindVersion": 2, "ownerId": "router-transit",
            "data": {"at": "10s"}, "references": [],
        })
        with self.assertRaisesRegex(DocumentError, "outside its declared IPv6 routing profile"):
            self.compile_document(raw)

    def test_raw_ospfv3_ini_override_cannot_compete_with_typed_facts(self):
        raw = ospfv3_document()
        raw["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path":
            "ospf.ospfv3Splitter.ospfv3RoutingConfig", "value": "<OSPFv3 />",
        })
        with self.assertRaisesRegex(DocumentError, "owns its process and interface XML"):
            compile_document(validate_document(raw, INVENTORY), INVENTORY)

    def test_protocol_neutral_core_does_not_import_concrete_ospfv3_adapter(self):
        for path in ("sim/protocol_contracts.py", "sim/protocol_projection.py", "sim/compiler.py"):
            source = (ROOT / path).read_text(encoding="utf-8")
            self.assertNotIn("inet_ospfv3", source)
            self.assertNotIn("Ospfv3Router", source)
        binding, = (item for item in GRAPH_BINDINGS if item.id == BINDING_ID)
        self.assertEqual(binding.kinds, KINDS)
        self.assertIn(OSPFV3_ROUTER, binding.activation_node_types)


if __name__ == "__main__":
    unittest.main()
