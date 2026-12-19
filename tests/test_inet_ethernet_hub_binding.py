"""Pinned source-only regression for the real EthernetHub device adapter.

Native ICMP delivery and loss must be separately shown by the product runner
in tools/run_v3_ethernet_hub_integration.py, never inferred from this file.
"""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.physical_bindings import resolve_port
from sim.reviewed_ned_gate_shapes import REVIEWED, require_reviewed_ned_gate_shape
from sim.engine_readiness import engine_binding_readiness
from tools.typed_v3_ppp_fixture import ethernet_hub_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class EthernetHubAdapterTests(unittest.TestCase):
    def test_source_review_and_versioned_physical_gate_are_independent(self):
        ned_type = "inet.node.ethernet.EthernetHub"
        self.assertEqual(
            require_reviewed_ned_gate_shape(ned_type, "ethg", "inout", indexed=True),
            REVIEWED,
        )
        contract = resolve_port(ned_type, "ethg", "network.ethernet", INV)
        self.assertEqual(contract.id, "inet-4.7.0-ethernet-hub-ethg-v1")
        self.assertEqual(
            contract.channel_types,
            frozenset({"inet.node.ethernet.Eth100M", "inet.node.ethernet.Eth1G"}),
        )
        for gate, media in (("pppg", "network.ppp"), ("ethg", "network.ppp")):
            with self.subTest(gate=gate, media=media), self.assertRaisesRegex(
                DocumentError, "NOT_SEMANTICALLY_BOUND"
            ):
                resolve_port(ned_type, gate, media, INV)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            require_reviewed_ned_gate_shape(ned_type, "ethg", "inout", indexed=False)

    def test_real_hub_topology_compiles_without_core_family_branch(self):
        document = ethernet_hub_document()
        original = copy.deepcopy(document)
        self.assertEqual(validate_document(document, INV), original)
        result = compile_document(document, INV)
        self.assertEqual(result.status, "GENERATED_NOT_RUN")
        self.assertIn("EthernetHub", result.ned_source)
        self.assertIn("ethg[1]", result.ned_source)
        self.assertIn("Eth100M", result.ned_source)
        self.assertEqual(result.ned_source.count(" <--> Eth100M <--> "), 2)
        self.assertTrue(engine_binding_readiness(document, INV)["engineCompilable"])
        self.assertEqual(document, original)

    def test_negative_is_exactly_an_authored_ipv4_change_not_an_inferred_cable(self):
        positive = ethernet_hub_document()
        negative = ethernet_hub_document(wrong_subnet=True)
        self.assertEqual(positive["elements"], negative["elements"])
        self.assertEqual(positive["relations"], negative["relations"])
        self.assertEqual(positive["simulation"], negative["simulation"])
        self.assertEqual(positive["id"], negative["id"])
        self.assertEqual(
            [x["id"] for x in positive["facts"]],
            [x["id"] for x in negative["facts"]],
        )
        self.assertEqual(validate_document(negative, INV), negative)
        self.assertEqual(compile_document(negative, INV).status, "GENERATED_NOT_RUN")
        self.assertEqual(positive["facts"][0], negative["facts"][0])
        self.assertNotEqual(positive["facts"][1], negative["facts"][1])
        self.assertNotEqual(positive["facts"][2], negative["facts"][2])

    def test_hub_cannot_launder_unreviewed_media_or_channel(self):
        for mutation in ("ppp-port", "unreviewed-speed", "wrong-shape"):
            with self.subTest(mutation=mutation):
                doc = ethernet_hub_document()
                if mutation == "ppp-port":
                    next(e for e in doc["elements"] if e["id"] == "hub-eth-1")[
                        "properties"]["mediaKind"] = "network.ppp"
                elif mutation == "unreviewed-speed":
                    doc["relations"][1]["properties"]["channelType"] = (
                        "inet.node.ethernet.Eth10M")
                else:
                    next(e for e in doc["elements"] if e["id"] == "ethernet-hub")[
                        "properties"]["binding"]["gateSizes"] = {"ethg": 1}
                if mutation != "wrong-shape":
                    self.assertEqual(validate_document(doc, INV), doc)
                with self.assertRaisesRegex(
                    DocumentError, "NOT_SEMANTICALLY_BOUND|UNBOUND_INTERFACE"
                ):
                    compile_document(doc, INV)


if __name__ == "__main__":
    unittest.main()
