import copy
import json
from pathlib import Path
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError
from tools.typed_v3_ipv6_fixture import ipv6_document, ipv6_routed_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class Ipv6BindingTests(unittest.TestCase):
    def test_explicit_config_and_echo_are_deterministic(self):
        doc = ipv6_document()
        first = compile_document(doc, INV)
        self.assertEqual(first.ini_source, compile_document(doc, INV).ini_source)
        for text in ('hasIpv6 = true', 'assignAddressesToHosts = true', 'addRemoteRoutes = false',
                     'addDefaultRoutes = false', 'addDirectRoutes = true',
                     'destAddr = "2001:db8:1::2"', 'ipv6.configurator.networkConfiguratorModule'):
            self.assertIn(text, first.ini_source)
        self.assertEqual(first.status, "GENERATED_NOT_RUN")

    def test_missing_duplicate_and_non64_addresses_are_rejected(self):
        for mutation in ("missing", "duplicate", "prefix"):
            with self.subTest(mutation=mutation):
                doc = ipv6_document()
                if mutation == "missing":
                    doc["facts"].pop(0)
                elif mutation == "duplicate":
                    doc["facts"][1]["data"]["address"] = doc["facts"][0]["data"]["address"]
                else:
                    doc["facts"][0]["data"]["prefixLength"] = 48
                with self.assertRaises(DocumentError):
                    compile_document(doc, INV)

    def test_wrong_target_and_competing_authorities_are_rejected(self):
        for mutation in ("target", "config", "override", "host"):
            with self.subTest(mutation=mutation):
                doc = ipv6_document()
                if mutation == "target":
                    doc["facts"][-1]["data"]["destinationAddress"] = "2001:db8:1::99"
                elif mutation == "config":
                    config = next(e for e in doc["elements"] if e["id"] == "ipv6-config")
                    config["properties"]["binding"]["parameters"]["addRemoteRoutes"] = True
                elif mutation == "override":
                    doc["inetOverrides"]["settings"].append(
                        {"scope": "module", "moduleId": "ipv6-config", "path": "addRemoteRoutes", "value": True})
                else:
                    host = next(e for e in doc["elements"] if e["id"] == "host-a")
                    host["properties"]["binding"]["parameters"]["hasIpv6"] = False
                with self.assertRaises(DocumentError):
                    compile_document(doc, INV)

    def test_dual_stack_configurators_have_distinct_owners(self):
        doc = ipv6_document()
        doc["elements"].append({"id": "ipv4-config", "kind": "network.device",
                                "properties": {"binding": {"engine": "inet",
                                    "nedType": "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator",
                                    "nedName": "cfg4", "gateSizes": {}, "parameters": {}}}})
        for name, address in zip("abcd", ("10.1.0.1", "10.1.0.2", "10.2.0.1", "10.2.0.2")):
            doc["facts"].append({"id": "ipv4-" + name, "kind": "network.ipv4.address",
                                 "kindVersion": 1, "ownerId": "if-host-" + name + "-eth0",
                                 "references": [], "data": {"address": address, "prefixLength": 24}})
        result = compile_document(doc, INV)
        self.assertIn("*.cfg4.config = xml(", result.ini_source)
        self.assertIn("*.cfg6.config = xml(", result.ini_source)
        self.assertIn("ipv4.configurator.networkConfiguratorModule", result.ini_source)
        self.assertIn("ipv6.configurator.networkConfiguratorModule", result.ini_source)

    def test_explicit_static_routes_are_bound_to_the_owner_and_next_hop(self):
        doc = ipv6_routed_document()
        result = compile_document(doc, INV)
        for text in ('addManualRoutes = true', 'addRemoteRoutes = false',
                     'destination=\"2001:db8:2::/64\"', 'gateway=\"2001:db8:1::fe\"'):
            self.assertIn(text, result.ini_source.replace(chr(92), ""))
        for attr in ('advOnLinkFlag="false"', 'advAutonomousFlag="false"',
                     'advDefaultLifetime="0"'):
            self.assertIn(attr, result.ini_source.replace(chr(92), ""))
        for mutation in ("gateway", "egress", "duplicate", "forwarding"):
            with self.subTest(mutation=mutation):
                doc = ipv6_routed_document()
                route = next(f for f in doc["facts"] if f["id"] == "route-out")
                if mutation == "gateway":
                    route["data"]["nextHop"] = "2001:db8:1::99"
                elif mutation == "egress":
                    route["references"][0]["targetId"] = "if-router-r-eth0"
                elif mutation == "duplicate":
                    other = copy.deepcopy(route)
                    other["id"] = "duplicate-route"
                    doc["facts"].append(other)
                else:
                    doc["inetOverrides"]["settings"].append(
                        {"scope": "module", "moduleId": "router-r", "path": "forwarding", "value": False})
                with self.assertRaises(DocumentError):
                    compile_document(doc, INV)

    def test_isolated_target_is_valid_source_not_a_claim_of_delivery(self):
        result = compile_document(ipv6_document(isolated=True), INV)
        self.assertIn('destAddr = "2001:db8:2::2"', result.ini_source)
        self.assertEqual(result.status, "GENERATED_NOT_RUN")

    def test_slaac_uses_router_advertisements_without_static_host_address(self):
        from tools.typed_v3_ipv6_fixture import ipv6_slaac_document
        for autonomous in (True, False):
            with self.subTest(autonomous=autonomous):
                doc = ipv6_slaac_document(autonomous=autonomous)
                result = compile_document(doc, INV).ini_source.replace(chr(92), "")
                self.assertIn("assignAddressesToHosts = false", result)
                self.assertIn("addStaticRoutes = false", result)
                self.assertIn('advAutonomousFlag="' + str(autonomous).lower() + '"', result)
                self.assertIn('advValidLifetime="3600"', result)
                self.assertIn('destAddr = "2001:db8:42::1"', result)
                self.assertNotIn('names="eth0" prefix="2001:db8:42::/64" address="2001:db8:42::2"', result)

    def test_slaac_rejects_competing_or_invalid_configuration(self):
        from tools.typed_v3_ipv6_fixture import ipv6_slaac_document
        for mutation in ("reference", "lifetime", "prefix", "onlink", "host-address", "override"):
            with self.subTest(mutation=mutation):
                doc = ipv6_slaac_document()
                ad = next(f for f in doc["facts"] if f["kind"] == "network.ipv6.router-advertisement")
                if mutation == "reference":
                    next(f for f in doc["facts"] if f["kind"] == "network.ipv6.slaac-client")["references"][0]["targetId"] = "if-host-a-eth0"
                elif mutation == "lifetime":
                    ad["data"]["preferredLifetime"] = 4000
                elif mutation == "prefix":
                    ad["data"]["prefix"] = "2001:db8:43::/64"
                elif mutation == "onlink":
                    ad["data"]["onLink"] = False
                elif mutation == "host-address":
                    other = copy.deepcopy(next(f for f in doc["facts"] if f["kind"] == "network.ipv6.address"))
                    other.update(id="host-static", ownerId="if-host-a-eth0")
                    other["data"]["address"] = "2001:db8:42::2"
                    doc["facts"].append(other)
                else:
                    doc["inetOverrides"]["settings"].append(
                        {"scope": "module", "moduleId": "ipv6-config", "path": "assignAddressesToHosts", "value": True})
                with self.assertRaises(DocumentError):
                    compile_document(doc, INV)
