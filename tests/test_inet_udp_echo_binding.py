"""True versioned UDP echo app binding, no Python networking."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.binding_registry import plan_graph_bindings
from tools.typed_v3_udp_fixture import typed_udp_echo_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class UdpEchoBindingTests(unittest.TestCase):
    def _doc(self):
        return typed_udp_echo_document()

    def test_typed_udp_server_and_source_compile_directly_into_inet(self):
        doc = validate_document(self._doc(), INV)
        plan = plan_graph_bindings(doc)
        self.assertIn("network.traffic.udp-echo@1",
                      {kind for binding in plan for kind in binding.kinds})
        self.assertEqual(len(plan), 3)  # IPv4 + OSPF + UDP.
        generated = compile_document(doc, INV)
        for text in ('= "UdpBasicApp"', '= "UdpEchoApp"',
                     '.app[0].messageLength = 32B',
                     '.app[0].sendInterval = 1s',
                     '.app[0].localPort = 1234',
                     "OSPFASConfig"):
            self.assertIn(text, generated.ini_source)
        self.assertEqual(generated.ini_source.count('= "UdpBasicApp"'), 1)
        self.assertEqual(generated.ini_source.count('= "UdpEchoApp"'), 1)

    def test_area_mismatch_can_be_represented_without_raw_udp_settings(self):
        doc = self._doc()
        negative = typed_udp_echo_document(area_mismatch=True)
        self.assertEqual(doc["elements"], negative["elements"])
        self.assertEqual(doc["relations"], negative["relations"])
        self.assertEqual(doc["simulation"], negative["simulation"])
        self.assertEqual(len([s for s in doc["inetOverrides"]["settings"]
                              if s["path"] == "numApps" or s["path"].startswith("app[")]), 0)
        self.assertIn("0.0.0.1", compile_document(negative, INV).ini_source)

    def test_missing_service_is_refused(self):
        doc = self._doc()
        doc["facts"] = [f for f in doc["facts"] if f["id"] != "udp-echo-server"]
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_port_mismatch_is_not_silently_normalized(self):
        doc = self._doc()
        source = next(f for f in doc["facts"] if f["id"] == "udp-echo-source")
        source["data"]["destinationPort"] = 1235
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_wrong_destination_address_is_refused(self):
        doc = self._doc()
        source = next(f for f in doc["facts"] if f["id"] == "udp-echo-source")
        source["data"]["destinationAddress"] = "192.168.3.2"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_invalid_time_or_interval_is_refused(self):
        for item, value in (("sendInterval", "0s"), ("startTime", "45s"),
                            ("stopTime", "51s")):
            with self.subTest(field=item):
                doc = self._doc()
                next(f for f in doc["facts"] if f["id"] == "udp-echo-source")["data"][item] = value
                with self.assertRaisesRegex(DocumentError, "INVALID_DURATION"):
                    compile_document(doc, INV)

    def test_untyped_host_apps_cannot_override_new_source(self):
        doc = self._doc()
        doc["inetOverrides"]["settings"].append({
            "scope": "module", "moduleId": "host-a",
            "path": "numApps", "value": 2,
        })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc, INV)

    def test_multiple_typed_app_families_on_same_host_use_distinct_slots(self):
        doc = self._doc()
        doc["facts"].append({
            "id": "extra-icmp-app", "kind": "network.traffic.icmp", "kindVersion": 2,
            "ownerId": "host-a",
            "data": {"destinationAddress": "192.168.2.2",
                     "startTime": "35s", "stopTime": "40s"},
            "references": [{"role": "destination", "targetId": "host-b"}],
        })
        generated = compile_document(doc, INV)
        self.assertIn("numApps = 2", generated.ini_source)
        self.assertIn('app[0].typename = "PingApp"', generated.ini_source)
        self.assertIn('app[1].typename = "UdpBasicApp"', generated.ini_source)

    def test_duplicate_server_ownership_is_rejected(self):
        doc = self._doc()
        extra = copy.deepcopy(next(f for f in doc["facts"] if f["id"] == "udp-echo-server"))
        extra["id"] = "second-echo-service"
        doc["facts"].append(extra)
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc, INV)

    def test_invalid_port_range_is_rejected_by_schema(self):
        doc = self._doc()
        next(f for f in doc["facts"] if f["id"] == "udp-echo-source")["data"]["destinationPort"] = 0
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
            validate_document(doc, INV)


if __name__ == "__main__":
    unittest.main()
