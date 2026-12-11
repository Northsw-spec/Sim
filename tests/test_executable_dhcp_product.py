"""Product compiler tests for real @3 DHCP NED/INI, not mock leases."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.model_binding import executable_ned_types_for_document
from sim.semantic import engine_binding_readiness
from tools.typed_v3_dhcp_product_fixture import (
    typed_v3_dhcp_document, typed_v3_dhcp_staggered_document,
    typed_v3_dhcp_expectations,
)

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class ExecutableDhcpProductTests(unittest.TestCase):
    def model(self, document=None):
        return compile_document(
            typed_v3_dhcp_document() if document is None else document,
            INV,
        )

    def test_exact_v3_source_compiles_to_real_checked_inet_apps(self):
        doc = typed_v3_dhcp_document()
        before = copy.deepcopy(doc)
        result = validate_document(doc, INV)
        self.assertEqual(before, result)
        model = self.model(doc)
        self.assertEqual(model.status, "GENERATED_NOT_RUN")
        for value in ("sim.observers.CheckedDhcpServer",
                      "sim.observers.Rfc2131DhcpClient", "PingApp"):
            self.assertIn(value, model.ini_source)
        for value in ("app[0].numReservedAddresses = 100",
                      "app[0].maxNumClients = 100",
                      'app[0].gateway = "192.0.2.1"',
                      'app[0].interface = "eth0"'):
            self.assertIn(value, model.ini_source)
        self.assertIn("192.0.2.100", doc["facts"][1]["data"]["poolStart"])
        self.assertNotIn("192.0.2.100", model.ini_source)
        self.assertIn("192.0.2.1", model.ini_source)
        self.assertTrue(engine_binding_readiness(doc, INV)["engineCompilable"])
        self.assertEqual(doc, before)

    def test_product_extension_types_selected_from_fact_ownership(self):
        actual = executable_ned_types_for_document(typed_v3_dhcp_document())
        self.assertEqual(
            actual & {"sim.observers.CheckedDhcpServer",
                      "sim.observers.Rfc2131DhcpClient"},
            {"sim.observers.CheckedDhcpServer",
             "sim.observers.Rfc2131DhcpClient"},
        )
        self.assertIn("inet.node.inet.StandardHost", actual)

    def test_single_dhcp_client_without_ping_is_compilable(self):
        doc = typed_v3_dhcp_document(with_ping=False, second_client=False)
        model = self.model(doc)
        self.assertIn("CheckedDhcpServer", model.ini_source)
        self.assertIn("Rfc2131DhcpClient", model.ini_source)
        self.assertNotIn("PingApp", model.ini_source)

    def test_legacy_source_only_v2_dhcp_stays_nonexecutable(self):
        doc = typed_v3_dhcp_document(with_ping=False)
        for fact in doc["facts"]:
            if fact["kind"].startswith("network.service.dhcp"):
                fact["kindVersion"] = 2
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            self.model(doc)
        self.assertNotIn("sim.observers.CheckedDhcpServer",
                         executable_ned_types_for_document(doc))

    def test_invalid_subnet_source_and_leases_rejected_before_runtime(self):
        for mutate in (
            lambda d: d["facts"][1]["data"].update(subnet="192.0.2.0/25"),
            lambda d: d["facts"][1]["data"].update(poolStart="192.0.2.1"),
            lambda d: d["facts"][1]["data"].update(dnsServers=["192.0.2.53"]),
            lambda d: d["facts"][1]["data"].update(router="192.0.2.254"),
            lambda d: d["facts"][1]["data"].update(leaseTime="15s"),
            lambda d: d["elements"][0]["properties"]["binding"]["parameters"].update(numApps=1),
            lambda d: d["inetOverrides"]["settings"].append({
                "scope": "module", "moduleId": "server",
                "path": "app[0].typename", "value": "DhcpServer",
            }),
        ):
            doc = typed_v3_dhcp_document()
            mutate(doc)
            with self.subTest(mut=mutate), self.assertRaises(DocumentError):
                self.model(doc)

    def test_no_fake_client_static_address_and_no_unwired_client(self):
        doc = typed_v3_dhcp_document()
        doc["facts"].append({
            "id": "fake-assigned-client", "kind": "network.ipv4.address",
            "kindVersion": 1, "ownerId": "client-a-eth0",
            "data": {"address": "192.0.2.100", "prefixLength": 24},
            "references": [],
        })
        with self.assertRaises(DocumentError):
            self.model(doc)
        doc = typed_v3_dhcp_document()
        doc["relations"].pop()
        with self.assertRaises(DocumentError):
            self.model(doc)

    def test_staggered_dhcp_source_schedules_real_native_app_startup(self):
        doc = typed_v3_dhcp_staggered_document()
        before = copy.deepcopy(doc)
        model = self.model(doc)
        self.assertEqual(model.status, "GENERATED_NOT_RUN")
        for value in ("app[0].startTime = 1s", "app[0].startTime = 2s",
                      "app[0].startTime = 3s"):
            self.assertIn(value, model.ini_source)
        self.assertIn('app[1].typename = "PingApp"', model.ini_source)
        self.assertEqual(before, doc)

    def test_dhcp_startup_rejects_an_app_that_would_never_start(self):
        for identity in ("dhcp-server", "dhcp-client-a", "dhcp-client-b"):
            for value in ("12s", "13s", "100s"):
                with self.subTest(identity=identity, value=value):
                    doc = typed_v3_dhcp_document()
                    next(f for f in doc["facts"] if f["id"] == identity)[
                        "data"]["startTime"] = value
                    with self.assertRaisesRegex(DocumentError, "startTime"):
                        self.model(doc)

    def test_real_ping_assertions_use_actual_client_app_slot(self):
        expectations = typed_v3_dhcp_expectations()
        self.assertEqual(expectations["assertions"][1]["moduleSuffix"], "app[1]")
        self.assertEqual(expectations["assertions"][1]["scalar"], "pingRxSeq:count")


if __name__ == "__main__":
    unittest.main()
