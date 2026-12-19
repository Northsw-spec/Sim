"""Physical and vendor behavior are independent from protocol and NED discovery."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.physical_bindings import (
    PHYSICAL_PORTS, PhysicalPortContract, resolve_port, validate_physical_execution,
)
from sim.vendor_binding import (
    VENDOR_EXECUTION_BINDINGS, VendorBehaviorContract, validate_vendor_execution,
)
from tools.typed_v3_vlan_fixture import typed_vlan_document
from tools.typed_v3_ospf_fixture import typed_ospf_document
from tools.typed_v3_ppp_fixture import ethernet_ppp_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class PhysicalAndVendorContractTests(unittest.TestCase):
    def _vlan(self):
        return typed_vlan_document()

    def test_existing_ethernet_hosts_routers_and_switches_are_explicitly_bound(self):
        for factory in (typed_vlan_document, typed_ospf_document):
            with self.subTest(factory=factory.__name__):
                doc = validate_document(factory(), INV)
                validate_physical_execution(doc, INV)
                compile_document(doc, INV)

    def test_ethernet_channel_requires_native_proven_channel_profile(self):
        # The upstream discovery inventory contains Eth10M and Cable, but
        # only Eth100M and Eth1G have actually passed the pinned Ethernet
        # packet/native topology matrix for the product's physical media
        # adapters. Existence is not sufficient to authorize execution.
        from sim.engine_readiness import engine_binding_readiness
        base = self._vlan()
        ethernet = next(
            item for item in base["relations"]
            if item["kind"] == "network.physical-link"
        )
        self.assertEqual(ethernet["properties"]["channelType"],
                         "inet.node.ethernet.Eth100M")
        for allowed in ("inet.node.ethernet.Eth100M",
                        "inet.node.ethernet.Eth1G"):
            with self.subTest(allowed=allowed):
                doc = copy.deepcopy(base)
                link = next(item for item in doc["relations"]
                            if item["id"] == ethernet["id"])
                link["properties"]["channelType"] = allowed
                validate_document(doc, INV)
                validate_physical_execution(doc, INV)
                self.assertEqual(compile_document(doc, INV).status,
                                 "GENERATED_NOT_RUN")

        for unreviewed in ("inet.common.Cable", "inet.node.ethernet.Eth10M"):
            with self.subTest(unreviewed=unreviewed):
                doc = copy.deepcopy(base)
                link = next(item for item in doc["relations"]
                            if item["id"] == ethernet["id"])
                link["properties"]["channelType"] = unreviewed
                snapshot = copy.deepcopy(doc)
                self.assertEqual(validate_document(doc, INV), snapshot)
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    validate_physical_execution(doc, INV)
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    compile_document(doc, INV)
                readiness = engine_binding_readiness(doc, INV)
                self.assertFalse(readiness["engineCompilable"])
                self.assertEqual(readiness["engineBlocker"]["code"],
                                 "NOT_SEMANTICALLY_BOUND")
                self.assertEqual(doc, snapshot)

    def test_ppp_and_ethernet_channels_are_not_interchangeable(self):
        document = ethernet_ppp_document()
        self.assertEqual(validate_document(document, INV), document)
        validate_physical_execution(document, INV)
        self.assertEqual(compile_document(document, INV).status,
                         "GENERATED_NOT_RUN")
        for link_id, other_profile in (
            ("ethernet-cable", "inet.common.Cable"),
            ("ppp-cable", "inet.node.ethernet.Eth100M"),
            ("ppp-cable", "inet.node.ethernet.Eth1G"),
        ):
            with self.subTest(link=link_id, profile=other_profile):
                document = ethernet_ppp_document()
                link = next(r for r in document["relations"]
                            if r["id"] == link_id)
                link["properties"]["channelType"] = other_profile
                validate_document(document, INV)
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    validate_physical_execution(document, INV)
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    compile_document(document, INV)

    def test_incompatible_gate_media_is_never_guessed(self):
        doc = self._vlan()
        interface = next(item for item in doc["elements"]
                         if item["kind"] == "network.interface"
                         and item["parentId"] == "host-a")
        interface["properties"]["mediaKind"] = "network.wifi"
        validate_document(doc, INV)  # Editable documentation can preserve it.
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_unregistered_physical_family_fails_closed(self):
        doc = validate_document(self._vlan(), INV)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            validate_physical_execution(doc, INV, contracts=())

    def test_duplicate_physical_family_contract_fails_closed(self):
        contract = PHYSICAL_PORTS[0]
        with self.assertRaisesRegex(DocumentError, "AMBIGUOUS_PHYSICAL_BINDING"):
            resolve_port("inet.node.inet.StandardHost", "ethg", "network.ethernet",
                         INV, contracts=(contract, contract))

    def test_generic_inet_is_not_a_vendor_claim(self):
        doc = self._vlan()
        for device in doc["elements"]:
            if device["kind"] == "network.device":
                device["properties"]["vendorProfile"] = "inet.generic@1"
        validate_document(doc, INV)
        validate_vendor_execution(doc, INV)
        self.assertIn("VlanPolicyLayer", compile_document(doc, INV).ini_source)
        self.assertTrue(all(c.behavior == "generic-inet-model-not-a-real-vendor"
                            for c in VENDOR_EXECUTION_BINDINGS))

    def test_vendor_profiles_are_preserved_but_never_silently_emulated(self):
        for profile in ("cisco.ios@1", "fortinet.fortios@1",
                        "juniper.junos@1", "unknown.future@9"):
            with self.subTest(profile=profile):
                doc = self._vlan()
                device = next(x for x in doc["elements"] if x["kind"] == "network.device"
                              and x["id"] == "switch-a")
                device["properties"]["vendorProfile"] = profile
                validate_document(doc, INV)
                with self.assertRaisesRegex(DocumentError, "VENDOR_BEHAVIOR_NOT_VERIFIED"):
                    compile_document(doc, INV)

    def test_vendor_profile_syntax_is_validated_on_save(self):
        doc = self._vlan()
        device = next(x for x in doc["elements"] if x["kind"] == "network.device")
        for bad in (42, "", "Cisco IOS", "cisco.ios", "cisco.ios@0"):
            with self.subTest(value=bad):
                device["properties"]["vendorProfile"] = bad
                with self.assertRaisesRegex(DocumentError, "INVALID_VENDOR_PROFILE"):
                    validate_document(doc, INV)

    def test_vendor_specific_implementation_cannot_be_faked_by_metadata(self):
        doc = self._vlan()
        next(x for x in doc["elements"] if x["kind"] == "network.device"
             and x["id"] == "host-a")["properties"]["vendorProfile"] = "cisco.ios@1"
        fake = VendorBehaviorContract(
            id="cisco.ios@1", engine="inet", inet_version="4.7.0",
            supported_ned_types=frozenset({"inet.node.inet.StandardHost"}),
            behavior="pretend-Cisco",
        )
        with self.assertRaisesRegex(DocumentError, "VENDOR_BEHAVIOR_NOT_VERIFIED"):
            validate_vendor_execution(doc, INV, bindings=(fake,))

    def test_declarative_status_cannot_claim_unregistered_vendor_fidelity(self):
        from sim.binding_registry import GRAPH_BINDINGS
        data = json.loads((ROOT / "capabilities/vendor-execution-matrix-v1.json")
                          .read_text(encoding="utf-8"))
        self.assertEqual(data["schemaVersion"], 1)
        executable = {item["id"] for item in data["profiles"] if item["executable"]}
        self.assertEqual(executable, {item.id for item in VENDOR_EXECUTION_BINDINGS})
        self.assertTrue(all(not item.get("equivalentToVendor", False)
                            for item in data["profiles"] if item["executable"]))
        self.assertEqual(set(data["currentlyBoundFactFamilies"]),
                         {name for item in GRAPH_BINDINGS for name in item.kinds})
        self.assertTrue(all(not item["executable"] or item["id"] == "inet.generic@1"
                            for item in data["profiles"]))

    def test_vendor_registry_duplicate_identity_is_refused(self):
        doc = validate_document(self._vlan(), INV)
        with self.assertRaisesRegex(DocumentError, "INVALID_VENDOR_BINDING_REGISTRY"):
            validate_vendor_execution(doc, INV, bindings=VENDOR_EXECUTION_BINDINGS * 2)


if __name__ == "__main__":
    unittest.main()
