"""Historical eleven-case native scale runner now uses direct-v3 sources.

The independent historical count/repeat/idle matrix and real-engine oracle
remain distinct from the main typed-v3 scale acceptance suite.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from sim.compiler import compile_document
from tools import run_engine_scale_matrix as scale_matrix

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(
    encoding="utf-8"
))


class EngineScaleGeneratorContractTests(unittest.TestCase):
    def _build(self, count: int, topology: str, traffic: bool, label="unit"):
        return scale_matrix.build_topology(
            count, topology=topology, traffic=traffic, label=label,
            inventory=INV,
        )

    def test_scale_matrix_builds_direct_v3_graph_and_can_disable_traffic(self):
        star, active = self._build(25, "one-switch", True)
        two, idle = self._build(25, "two-switch", False)
        for document, switches, ports, links, facts in (
            (star, 1, 25 + 25, 25, 26),
            (two, 2, 25 + 27, 26, 25),
        ):
            self.assertEqual(document["schemaVersion"], 3)
            self.assertEqual(document["simulation"], {
                "simTimeLimit": "2s", "seed": 13,
            })
            self.assertEqual(len([
                x for x in document["elements"] if x["kind"] == "network.device"
                and x["properties"]["binding"]["nedType"]
                == "inet.node.inet.StandardHost"
            ]), 25)
            self.assertEqual(len([
                x for x in document["elements"] if x["kind"] == "network.device"
                and x["properties"]["binding"]["nedType"]
                == "inet.node.ethernet.EthernetSwitch"
            ]), switches)
            self.assertEqual(len([
                x for x in document["elements"] if x["kind"] == "network.interface"
            ]), ports)
            self.assertEqual(len(document["relations"]), links)
            self.assertEqual(len(document["facts"]), facts)
            self.assertNotIn("migrationMetadata", document)
            self.assertFalse({"modules", "links", "settings"} & set(document))
            self.assertTrue(all(
                row["path"] not in {"config", "numApps"}
                and not row["path"].startswith("app[")
                for row in document["inetOverrides"]["settings"]
            ))
        self.assertEqual(star["id"], "scale-unit-one-switch-25")
        self.assertEqual(two["id"], "scale-unit-two-switch-25")
        self.assertEqual(len(active["assertions"]), 3)
        self.assertEqual(idle["assertions"], [])
        self.assertEqual(len([f for f in star["facts"]
                              if f["kind"] == "network.traffic.icmp"]), 1)
        self.assertFalse(any(f["kind"].startswith("network.traffic.")
                             for f in two["facts"]))

    def test_all_eleven_historical_cases_keep_individual_source_oracles(self):
        cases = [
            (count, "one-switch", True, f"one-switch-{count}")
            for count in (10, 25, 50, 75, 100, 150, 200)
        ]
        cases.extend([
            (100, "one-switch", True, "one-switch-100-repeat"),
            (100, "one-switch", False, "one-switch-100-no-traffic"),
            (100, "two-switch", True, "two-switch-100"),
            (200, "two-switch", True, "two-switch-200"),
        ])
        self.assertEqual(len(cases), 11)
        unique_ids = set()
        for count, topology, traffic, label in cases:
            with self.subTest(case=label):
                document, expected = self._build(count, topology, traffic, label)
                self.assertNotIn(document["id"], unique_ids)
                unique_ids.add(document["id"])
                self.assertEqual(document["schemaVersion"], 3)
                self.assertEqual(len(document["relations"]),
                                 count + (topology == "two-switch"))
                self.assertEqual(len([
                    fact for fact in document["facts"]
                    if fact["kind"] == "network.ipv4.address"
                ]), count)
                self.assertEqual(len(expected["assertions"]),
                                 3 if traffic else 0)
                with patch("sim.semantic_v3._legacy_topology",
                           side_effect=AssertionError("v1 projection forbidden")):
                    result = compile_document(document, INV)
                self.assertIn("Ipv4NetworkConfigurator", result.ned_source)
                if traffic:
                    self.assertIn('app[0].typename = "PingApp"', result.ini_source)
                else:
                    self.assertNotIn('= "PingApp"', result.ini_source)

    def test_bad_cardinality_rejected_without_v1_fallback(self):
        for count, topology in ((0, "one-switch"), (1001, "two-switch"),
                                (25, "unsupported")):
            with self.subTest(count=count, topology=topology):
                with self.assertRaises(ValueError):
                    self._build(count, topology, True)

    def test_legacy_fixture_cannot_reenter_historical_scale_source(self):
        source = (ROOT / "tools/run_engine_scale_matrix.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn('"modules": modules', source)
        self.assertNotIn('"schemaVersion": 1, "id": doc_id', source)
        self.assertNotIn("migrate_v1_to_v3", source)
        self.assertNotIn("migrate_v2_to_v3", source)
        self.assertIn("build_typed_scale_document(", source)


if __name__ == "__main__":
    unittest.main()
