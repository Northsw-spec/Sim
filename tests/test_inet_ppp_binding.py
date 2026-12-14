"""Real pinned INET PPP gate/media support through the common v3/EngineIR path.

These are source-only contracts. tools/run_v3_ppp_integration.py proves the
actual packet behavior in the version-pinned OMNeT++ engine separately.
"""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.engine_readiness import engine_binding_readiness
from tools.typed_v3_ppp_fixture import (
    ethernet_ppp_document, ppp_direct_document, ppp_expectations,
)

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class PppPhysicalArchitectureTests(unittest.TestCase):
    def test_direct_ppp_uses_real_pinned_ned_and_typed_physical_units(self):
        doc = ppp_direct_document()
        original = copy.deepcopy(doc)
        self.assertEqual(validate_document(doc, INV), original)
        result = compile_document(doc, INV)
        self.assertIn("pppg[1];", result.ned_source)
        self.assertIn("pppg[0] <--> Cable { datarate = 100Mbps; delay = 1ms; }", result.ned_source)
        self.assertIn('names=\\\"ppp0\\\"', result.ini_source)
        self.assertIn('= "PingApp"', result.ini_source)
        self.assertEqual(doc, original)
        self.assertTrue(engine_binding_readiness(doc, INV)["engineCompilable"])

    def test_mixed_ethernet_ppp_router_uses_both_media_and_explicit_routes(self):
        doc = ethernet_ppp_document()
        a = compile_document(doc, INV)
        self.assertIn("ethg[0] <--> Eth100M", a.ned_source)
        self.assertIn("pppg[0] <--> Cable { datarate = 100Mbps; delay = 1ms; }", a.ned_source)
        self.assertIn('names=\\\"eth0\\\"', a.ini_source)
        self.assertIn('names=\\\"ppp0\\\"', a.ini_source)
        self.assertIn('interface=\\\"ppp0\\\"', a.ini_source)
        self.assertIn('addStaticRoutes = false', a.ini_source)
        self.assertIn('destination=\\\"10.77.1.0\\\"', a.ini_source)
        self.assertEqual(a.ned_source, compile_document(doc, INV).ned_source)

    def test_ppp_missing_route_control_is_not_autofilled(self):
        original = ethernet_ppp_document()
        negative = ethernet_ppp_document(missing_route=True)
        self.assertEqual(len([f for f in original["facts"]
                              if f["kind"] == "network.ipv4.static-route"]), 2)
        self.assertEqual(len([f for f in negative["facts"]
                              if f["kind"] == "network.ipv4.static-route"]), 1)
        result = compile_document(negative, INV)
        self.assertIn('addStaticRoutes = false', result.ini_source)
        self.assertNotIn('destination=\\\"10.77.2.0\\\"', result.ini_source)
        self.assertEqual(ppp_expectations(missing_route=True)["assertions"][1]["value"], 100)

    def test_mismatched_ppp_and_ethernet_endpoints_rejected(self):
        doc = ethernet_ppp_document()
        ppp_link = next(r for r in doc["relations"] if r["id"] == "ppp-cable")
        # Remove the unrelated Ethernet cable before selecting its endpoint;
        # this isolates the cross-media error from duplicate-port occupancy.
        doc["relations"] = [ppp_link]
        ppp_link["targetId"] = "host-a-eth"
        validate_document(doc, INV)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_unknown_gate_media_pair_never_becomes_a_ppp_cable(self):
        doc = ppp_direct_document()
        target = next(x for x in doc["elements"] if x["id"] == "host-b-ppp")
        target["properties"]["mediaKind"] = "network.ethernet"
        validate_document(doc, INV)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_ppp_cannot_use_unverified_ethernet_channel(self):
        doc = ppp_direct_document()
        link = doc["relations"][0]
        link["properties"]["channelType"] = "inet.node.ethernet.Eth100M"
        validate_document(doc, INV)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_ppp_requires_explicit_speed_and_delay_with_correct_units(self):
        for param in ("datarate", "delay"):
            doc = ppp_direct_document()
            doc["relations"][0]["properties"]["channelParameters"].pop(param)
            validate_document(doc, INV)
            with self.subTest(param=param), self.assertRaisesRegex(
                DocumentError, "NOT_SEMANTICALLY_BOUND"
            ):
                compile_document(doc, INV)
        doc = ppp_direct_document()
        doc["relations"][0]["properties"]["channelParameters"]["delay"] = {
            "type": "quantity", "value": "1Mbps",
        }
        validate_document(doc, INV)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_typed_channel_units_invalid_payload_rejected_by_engine_ir(self):
        doc = ppp_direct_document()
        doc["relations"][0]["properties"]["channelParameters"]["datarate"] = {
            "type": "quantity", "value": "NOT_A_RATE",
        }
        with self.assertRaisesRegex(DocumentError, "INVALID_QUANTITY"):
            validate_document(doc, INV)

    def test_ppp_contract_is_pinned_and_non_ethernet_hardware_still_blocked(self):
        from sim.physical_bindings import resolve_port
        ppp = resolve_port("inet.node.inet.StandardHost", "pppg", "network.ppp", INV)
        self.assertEqual(ppp.inet_interface_prefix, "ppp")
        self.assertEqual(ppp.channel_types, frozenset({"inet.common.Cable"}))
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            resolve_port("inet.node.ethernet.EthernetSwitch", "pppg", "network.ppp", INV)
        other = copy.deepcopy(INV)
        other["inet"]["version"] = "9.9.9"
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            resolve_port("inet.node.inet.StandardHost", "pppg", "network.ppp", other)


if __name__ == "__main__":
    unittest.main()
