"""Versioned v3 PingApp binding: separate data, runtime and authority contracts."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from tools.typed_v3_icmp_fixture import typed_traffic_document
from tools.typed_v3_wireless_fixture import typed_adhoc_ping_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class TypedIcmpBindingTests(unittest.TestCase):
    def test_native_icmp_lowering_and_real_engine_compilability(self):
        doc, _ = typed_traffic_document()
        validated = validate_document(doc, INV)
        generated = compile_document(validated, INV)
        self.assertIn('app[0].typename = "PingApp"', generated.ini_source)
        self.assertIn('app[0].destAddr = "192.168.2.2"', generated.ini_source)
        self.assertIn("app[0].startTime = 1s", generated.ini_source)
        self.assertIn("app[0].stopTime = 7s", generated.ini_source)

    def test_wrong_destination_refuses_instead_of_inventing_address(self):
        doc, _ = typed_traffic_document()
        doc["facts"][-1]["data"]["destinationAddress"] = "198.51.100.40"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_competing_app_configuration_is_rejected(self):
        doc, _ = typed_traffic_document()
        doc["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path": "app[0].typename", "value": "OtherApp",
        })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc, INV)

    def test_explicit_ned_numapps_cannot_compete_with_typed_pingapp(self):
        # INET 4.7 StandardHost has app[numApps]. The NED compiler
        # can fix numApps at module creation, making a separately
        # generated INI numApps value ineffective. Value agreement
        # cannot establish single-owner semantic authority.
        for value in (0, 1, 2):
            with self.subTest(ned_num_apps=value):
                doc, _ = typed_traffic_document()
                host = next(item for item in doc["elements"]
                            if item["id"] == "host-a")
                host["properties"]["binding"]["parameters"]["numApps"] = value
                self.assertEqual(validate_document(doc, INV), doc)
                with self.assertRaisesRegex(DocumentError,
                                             "DUPLICATE_SEMANTIC_AUTHORITY"):
                    compile_document(doc, INV)

    def test_ad_hoc_typed_pingapp_rejects_competing_ned_numapps(self):
        # The source-owned PingApp policy also applies to the
        # explicitly supported AdhocHost family, without changing
        # independent research-only untyped WLAN experiments.
        doc = typed_adhoc_ping_document()
        generated = compile_document(doc, INV)
        self.assertIn('app[0].typename = "PingApp"', generated.ini_source)
        host = next(item for item in doc["elements"] if item["id"] == "host-a")
        host["properties"]["binding"]["parameters"]["numApps"] = 1
        self.assertEqual(validate_document(doc, INV), doc)
        with self.assertRaisesRegex(DocumentError,
                                     "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc, INV)

    def test_bad_duration_is_rejected_at_schema_not_engine(self):
        doc, _ = typed_traffic_document()
        doc["facts"][-1]["data"]["startTime"] = "tomorrow"
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
            validate_document(doc, INV)

    def test_wrong_time_order_fails_closed(self):
        doc, _ = typed_traffic_document()
        doc["facts"][-1]["data"]["stopTime"] = "0.5s"
        with self.assertRaisesRegex(DocumentError, "INVALID_DURATION"):
            compile_document(doc, INV)

    def test_legacy_icmp_v1_fact_stays_document_only(self):
        doc, _ = typed_traffic_document()
        doc["facts"][-1]["kindVersion"] = 1
        doc["facts"][-1]["data"] = {}
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)


if __name__ == "__main__":
    unittest.main()
