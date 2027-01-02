"""Source and compiler checks for the bounded INET IPv4 ARP policy."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.inet_arp_binding import ARP, BINDING_ID, PATHS
from sim.binding_registry import GRAPH_BINDINGS
from tools.run_v3_arp_integration import cases
from tools.typed_v3_arp_fixture import arp_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class ArpBindingTests(unittest.TestCase):
    def test_registered_source_and_native_settings(self):
        binding, = (b for b in GRAPH_BINDINGS if b.id == BINDING_ID)
        self.assertEqual(binding.kinds, {"network.ipv4.arp@1"})
        self.assertEqual(binding.setting_claims, PATHS)
        for label, document, expectations in cases():
            with self.subTest(case=label):
                original = copy.deepcopy(document)
                result = compile_document(document, INVENTORY)
                self.assertEqual(document, original)
                self.assertIn(f'.ipv4.arp.typename = "{ARP}"', result.ini_source)
                self.assertIn(".ipv4.arp.retryCount = 2", result.ini_source)
                self.assertIn(".ipv4.arp.retryTimeout = 1s", result.ini_source)
                self.assertIn(".ipv4.arp.cacheTimeout = 30s", result.ini_source)
                router_proxy = '*' if label == "arp-proxy-enabled" else ''
                self.assertIn(f'.ipv4.arp.proxyArpInterfaces = "{router_proxy}"', result.ini_source)
                dependencies = result.compile_manifest["dependencies"]["sourceDeclaredNedDependencies"]
                arp, = (item for item in dependencies if item["nedType"] == ARP)
                self.assertEqual(arp["sourceLineage"][0]["sourceSha256"],
                                 next(d["sourceSha256"] for d in INVENTORY["declarations"]
                                      if d["type"] == ARP))
                self.assertTrue(expectations["assertions"])

    def test_rejects_conflicting_or_unsupported_policy(self):
        mutations = (
            lambda d: d["facts"].append({**copy.deepcopy(d["facts"][-2]), "id": "duplicate-policy"}),
            lambda d: next(f for f in d["facts"] if f["kind"] == "network.ipv4.arp"
                           and f["ownerId"] == "host-a")["data"].update(proxyArp=True),
            lambda d: next(f for f in d["facts"] if f["kind"] == "network.ipv4.arp")
                           ["data"].update(retryCount=True),
            lambda d: next(f for f in d["facts"] if f["kind"] == "network.ipv4.arp")
                           ["data"].update(cacheSeconds=86401),
            lambda d: d["inetOverrides"]["settings"].append(
                {"scope": "module", "moduleId": "router", "path": "ipv4.typename",
                 "value": "inet.networklayer.ipv4.Ipv4NetworkLayer"}),
            lambda d: d["inetOverrides"]["settings"].append(
                {"scope": "pattern", "pattern": "**", "path": "retryCount", "value": 7}),
            lambda d: d["inetOverrides"]["settings"].append(
                {"scope": "pattern", "pattern": "**.ipv4", "path": "typename",
                 "value": "inet.networklayer.ipv4.Ipv4NetworkLayer"}),
            lambda d: next(e for e in d["elements"] if e["id"] == "router")
                           ["properties"]["binding"].update(parameters={"hasIpv4": False}),
            lambda d: d["facts"].__setitem__(slice(None), [
                f for f in d["facts"] if f["kind"] != "network.ipv4.address"]),
        )
        for mutate in mutations:
            document = arp_document(True)
            mutate(document)
            with self.subTest(mutation=mutate), self.assertRaises(DocumentError):
                compile_document(document, INVENTORY)

    def test_rejects_changed_native_source_hash(self):
        inventory = copy.deepcopy(INVENTORY)
        declaration = next(d for d in inventory["declarations"] if d["type"] == ARP)
        declaration["sourceSha256"] = "0" * 64
        with self.assertRaises(DocumentError):
            compile_document(arp_document(True), inventory)


if __name__ == "__main__":
    unittest.main()
