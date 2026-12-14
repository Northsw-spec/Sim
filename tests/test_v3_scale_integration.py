"""V3-native scale topology and engine-proof harness contracts (source only)."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from sim.compiler import compile_document
from sim.domain import validate_document
from tools.run_v3_scale_integration import (
    build_typed_scale_document, build_multi_protocol_scale_document,
)

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class V3NativeScaleTests(unittest.TestCase):
    def _build(self, count=10, topology="one-switch", traffic=True, sources=None):
        return build_typed_scale_document(
            count, topology=topology, traffic=traffic, inventory=INV,
            traffic_sources=sources,
        )

    def test_native_scale_source_is_direct_v3_without_historical_builder(self):
        source = (ROOT / "tools/run_v3_scale_integration.py").read_text(
            encoding="utf-8"
        )
        for forbidden in (
            "migrate_v1_to_v3", "migrate_v2_to_v3",
            "run_engine_scale_matrix", "build_topology(",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)
        for count, topology, traffic in (
            (10, "one-switch", True),
            (25, "one-switch", False),
            (50, "two-switch", True),
            (1000, "two-switch", True),
        ):
            with self.subTest(count=count, topology=topology, traffic=traffic):
                doc, expected = self._build(count, topology, traffic)
                self.assertEqual(doc["schemaVersion"], 3)
                self.assertNotIn("migrationMetadata", doc)
                self.assertFalse(any(key in doc for key in ("modules", "links", "settings")))
                self.assertEqual(len([
                    row for row in doc["elements"]
                    if row["kind"] == "network.device"
                ]), count + (2 if topology == "one-switch" else 3))
                self.assertEqual(len(doc["relations"]),
                                 count + int(topology == "two-switch"))
                self.assertEqual(len(expected["assertions"]), 3 if traffic else 0)

    def test_source_names_and_exact_core_link_ownership(self):
        doc, _ = self._build(50, "two-switch")
        nodes = {
            row["id"]: row["properties"]["binding"]
            for row in doc["elements"] if row["kind"] == "network.device"
        }
        self.assertEqual(nodes["switch-a"]["nedName"], "switcha")
        self.assertEqual(nodes["switch-b"]["nedName"], "switchb")
        self.assertEqual(nodes["host-000"]["nedName"], "host000")
        self.assertEqual(nodes["ip-config"]["nedName"], "configurator")
        self.assertEqual(nodes["switch-a"]["gateSizes"]["ethg"], 26)
        self.assertEqual(nodes["switch-b"]["gateSizes"]["ethg"], 26)
        core = next(row for row in doc["relations"] if row["id"] == "switch-core")
        self.assertEqual(core["sourceId"], "if-switch-a-eth25")
        self.assertEqual(core["targetId"], "if-switch-b-eth25")
        self.assertEqual(len({row["id"] for row in doc["elements"]}),
                         len(doc["elements"]))

    def test_typed_star_uses_facts_not_raw_address_or_ping_config(self):
        doc, expected = self._build()
        self.assertEqual(doc["schemaVersion"], 3)
        self.assertEqual(len([f for f in doc["facts"] if f["kind"] == "network.ipv4.address"]), 10)
        probes = [f for f in doc["facts"] if f["kind"] == "network.traffic.icmp"]
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0]["kindVersion"], 2)
        self.assertEqual(probes[0]["references"], [
            {"role": "destination", "targetId": "host-009"},
        ])
        self.assertTrue(all(
            setting["path"] != "config" and setting["path"] != "numApps"
            and not setting["path"].startswith("app[")
            for setting in doc["inetOverrides"]["settings"]
        ))
        self.assertEqual(len(expected["assertions"]), 3)
        original = copy.deepcopy(doc)
        with patch("sim.semantic_v3._legacy_topology",
                   side_effect=AssertionError("v1 must not compile v3")):
            model = compile_document(doc, INV)
        self.assertEqual(doc, original)
        self.assertIn("Ipv4NetworkConfigurator", model.ned_source)
        self.assertIn(".config = xml(", model.ini_source)
        self.assertIn("PingApp", model.ini_source)
        self.assertEqual(model.ned_source, compile_document(doc, INV).ned_source)

    def test_two_switch_topology_compiles_exact_ports(self):
        doc, expected = self._build(50, "two-switch")
        self.assertEqual(len(doc["relations"]), 51)
        self.assertEqual(len(doc["facts"]), 51)
        self.assertEqual(len([e for e in doc["elements"] if e["kind"] == "network.interface"]),
                         50 + 52)
        self.assertEqual(len(expected["assertions"]), 3)
        validate_document(doc, INV)
        model = compile_document(doc, INV)
        self.assertIn("PingApp", model.ini_source)
        self.assertEqual(len(model.module_names), 53)

    def test_idle_control_has_typed_addresses_but_no_packet_claim(self):
        doc, expected = self._build(25, traffic=False)
        self.assertEqual(expected["assertions"], [])
        self.assertEqual(len(doc["facts"]), 25)
        self.assertNotIn("PingApp", compile_document(doc, INV).ini_source)

    def test_bounded_100_host_source_graph_is_deterministic(self):
        doc, expected = self._build(100, topology="two-switch", traffic=False)
        self.assertEqual(len(doc["facts"]), 100)
        self.assertEqual(doc, validate_document(doc, INV))
        a, b = compile_document(doc, INV), compile_document(doc, INV)
        self.assertEqual((a.ned_source, a.ini_source), (b.ned_source, b.ini_source))
        self.assertEqual(expected["assertions"], [])

    def test_parallel_sources_are_independently_configured_and_asserted(self):
        doc, expected = self._build(50, "two-switch", sources=10)
        probes = [f for f in doc["facts"] if f["kind"] == "network.traffic.icmp"]
        self.assertEqual(len(probes), 10)
        self.assertEqual({f["ownerId"] for f in probes},
                         {f"host-{i:03d}" for i in range(10)})
        self.assertEqual({f["references"][0]["targetId"] for f in probes}, {"host-049"})
        self.assertEqual(len(expected["assertions"]), 30)
        model = compile_document(doc, INV)
        self.assertEqual(model.ini_source.count('= "PingApp"'), 10)
        self.assertEqual(model.ini_source.count('.app[0].destAddr = "10.77.0.50"'), 10)
        self.assertEqual(len(model.module_names), 53)

    def test_50_host_two_switch_concurrent_icmp_udp_tcp_source_facts(self):
        document, expected = build_multi_protocol_scale_document(INV)
        self.assertEqual(document, validate_document(document, INV))
        self.assertEqual(document["simulation"]["simTimeLimit"], "6s")
        self.assertEqual(len(document["relations"]), 51)
        kinds = [fact["kind"] for fact in document["facts"]]
        self.assertEqual(kinds.count("network.traffic.icmp"), 10)
        self.assertEqual(kinds.count("network.traffic.udp-echo"), 1)
        self.assertEqual(kinds.count("network.traffic.tcp-session"), 1)
        self.assertEqual(kinds.count("network.service.tcp-echo"), 1)
        self.assertEqual(kinds.count("network.service.udp-echo"), 1)
        self.assertEqual(len(expected["assertions"]), 35)
        original = copy.deepcopy(document)
        first = compile_document(document, INV)
        second = compile_document(document, INV)
        self.assertEqual(document, original)
        self.assertEqual((first.ned_source, first.ini_source),
                         (second.ned_source, second.ini_source))
        self.assertEqual(first.ini_source.count('= "PingApp"'), 10)
        self.assertIn('app[1].typename = "TcpSessionApp"', first.ini_source)
        self.assertIn('app[2].typename = "UdpBasicApp"', first.ini_source)
        self.assertIn('app[0].typename = "TcpEchoApp"', first.ini_source)
        self.assertIn('app[1].typename = "UdpEchoApp"', first.ini_source)
        self.assertEqual(len(first.module_names), 53)

    def test_250_host_v3_topology_has_unique_native_ipv4_and_assertions(self):
        doc, expected = self._build(250, "two-switch", sources=1)
        addresses = [f["data"]["address"] for f in doc["facts"]
                     if f["kind"] == "network.ipv4.address"]
        self.assertEqual(len(addresses), 250)
        self.assertEqual(len(set(addresses)), 250)
        self.assertEqual(addresses[0], "10.77.0.1")
        self.assertEqual(addresses[-1], "10.77.0.250")
        self.assertTrue(all(f["data"]["prefixLength"] == 16 for f in doc["facts"]
                            if f["kind"] == "network.ipv4.address"))
        self.assertEqual(len(expected["assertions"]), 3)
        self.assertEqual(doc["facts"][-1]["data"]["destinationAddress"],
                         "10.77.0.250")
        compiled = compile_document(doc, INV)
        self.assertEqual(len(compiled.module_names), 253)
        self.assertIn('app[0].destAddr = "10.77.0.250"', compiled.ini_source)

    def test_extended_500_and_1000_host_source_documents_cross_octet(self):
        for count, destination in ((500, "10.77.1.246"), (1000, "10.77.3.238")):
            with self.subTest(count=count):
                doc, expected = self._build(count, "two-switch", sources=1)
                addresses = [f["data"]["address"] for f in doc["facts"]
                             if f["kind"] == "network.ipv4.address"]
                self.assertEqual(len(addresses), count)
                self.assertEqual(len(set(addresses)), count)
                self.assertEqual(addresses[-1], destination)
                self.assertEqual(doc["facts"][-1]["data"]["destinationAddress"],
                                 destination)
                self.assertEqual(len(expected["assertions"]), 3)

    def test_500_host_native_proof_case_compiles_and_has_real_assertions(self):
        doc, expected = self._build(500, "two-switch", sources=1)
        self.assertEqual(len(expected["assertions"]), 3)
        self.assertEqual({a["scalar"] for a in expected["assertions"]},
                         {"Pings sent", "pingRxSeq:count", "ping loss rate (%)"})
        compiled = compile_document(doc, INV)
        self.assertEqual(len(compiled.module_names), 503)
        self.assertIn('app[0].destAddr = "10.77.1.246"', compiled.ini_source)

    def test_invalid_traffic_source_cardinality_is_rejected(self):
        with self.assertRaises(ValueError):
            self._build(25, sources=17)
        with self.assertRaises(ValueError):
            self._build(25, traffic=False, sources=1)
        with self.assertRaises(ValueError):
            self._build(25, sources=0)

    def test_invalid_scale_request_fails_before_engine(self):
        for count in (0, 1, 1001):
            with self.subTest(count=count), self.assertRaises(ValueError):
                self._build(count)


if __name__ == "__main__":
    unittest.main()
