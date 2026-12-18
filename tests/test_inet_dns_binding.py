"""Source contracts and negative guards for the bounded DNS adapter."""
from __future__ import annotations

import copy
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import unittest

from sim.binding_registry import GRAPH_BINDINGS
from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.duration_values import duration_seconds
from sim.inet_dns_binding import BINDING_ID, source_dns_apps
from sim.pcap_dns import verify_dns_capture
from tools.typed_v3_dns_fixture import RECORD_IP, RECORD_TTL, dns_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class DnsBindingTests(unittest.TestCase):
    def test_typed_duration_conversion_is_exact_and_protocol_neutral(self):
        self.assertEqual(duration_seconds("250ms"), Decimal("0.250"))
        with self.assertRaisesRegex(DocumentError, "INVALID_DURATION"):
            duration_seconds("-1s")

    def test_positive_and_nxdomain_sources_compile_as_v3_dns_apps(self):
        for positive in (True, False):
            document = dns_document(positive=positive)
            original = copy.deepcopy(document)
            validated = validate_document(document, INV)
            model = compile_document(validated, INV)
            apps = source_dns_apps(validated)
            self.assertEqual(document, original)
            self.assertEqual(set(apps), {"server", "client"})
            self.assertEqual(apps["server"][0]["typename"], "sim.observers.SimDns")
            self.assertTrue(apps["server"][0]["server"])
            self.assertEqual(apps["server"][0]["recordAddress"], RECORD_IP)
            self.assertEqual(apps["server"][0]["recordTtl"], RECORD_TTL)
            self.assertFalse(apps["client"][0]["server"])
            self.assertEqual(apps["client"][0]["queryName"],
                             "www.example.test" if positive else "missing.example.test")
            self.assertIn("sim.observers.SimDns", model.ini_source)
            self.assertIn("app[0].recordTtl", model.ini_source)
            self.assertEqual(model, compile_document(validated, INV))

    def test_dns_adapter_is_versioned_ipv4_dependent_and_protocol_isolated(self):
        adapter, = (item for item in GRAPH_BINDINGS if item.id == BINDING_ID)
        ipv4, = (item for item in GRAPH_BINDINGS
                 if "network.ipv4.address@1" in item.kinds)
        self.assertEqual(adapter.inet_version, "4.7.0")
        self.assertEqual(adapter.kinds, frozenset({
            "network.service.dns-server@2", "network.traffic.dns-query@1",
        }))
        self.assertIn(ipv4.id, adapter.requires)
        source = (ROOT / "sim/inet_dns_binding.py").read_text(encoding="utf-8")
        self.assertNotIn("from .inet_", source)
        self.assertIn("sim/inet_dns_binding.py", __import__(
            "sim.scenario_provenance", fromlist=["EVIDENCE_SOURCE_FILES"],
        ).EVIDENCE_SOURCE_FILES)

    def test_unsupported_dns_data_and_raw_overrides_fail_closed(self):
        for mutate in (
            lambda doc: doc["facts"][-2]["data"].update(recordName="Bad.example.test"),
            lambda doc: doc["facts"][-2]["data"].update(recordAddress="198.51.100.027"),
            lambda doc: doc["facts"][-1]["data"].update(destinationPort=54),
            lambda doc: doc["facts"][-1]["data"].update(queryName="bad_name.example.test"),
            lambda doc: doc["inetOverrides"]["settings"].append({
                "scope": "module", "moduleId": "client", "path": "numApps", "value": 0,
            }),
        ):
            document = dns_document()
            mutate(document)
            with self.subTest(document=document):
                with self.assertRaises(DocumentError):
                    compile_document(document, INV)

    def test_current_product_inventory_pins_exact_dns_cpp_and_ned_bytes(self):
        product, = (item for item in INV["productModules"]
                    if item.get("type") == "sim.observers.SimDns")
        for source_field, hash_field in (
            ("cppSource", "cppSourceSha256"), ("nedSource", "nedSourceSha256"),
        ):
            source = ROOT / product[source_field]
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(),
                             product[hash_field])

    def test_dns_capture_verifier_requires_trusted_native_capture_contract(self):
        with self.assertRaisesRegex(ValueError, "capture was not requested"):
            verify_dns_capture(Path("."), {"pcapCaptureRequested": False}, dns_document())


if __name__ == "__main__":
    unittest.main()
