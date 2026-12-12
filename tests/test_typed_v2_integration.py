"""Source contracts for the real-engine typed-v2 integration suite."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from sim.semantic import engine_binding_readiness

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import run_typed_v2_integration as integration  # noqa: E402
import run_engine_scale_matrix as scale_matrix  # noqa: E402


INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class TypedV2IntegrationSuiteTests(unittest.TestCase):
    def test_two_router_topology_uses_only_typed_addresses_and_routes(self):
        document = integration._base_two_router()
        integration.validate_document(document, INVENTORY)
        self.assertEqual(len(document["ipv4Addresses"]), 6)
        self.assertEqual(len(document["staticRoutes"]), 4)
        self.assertTrue(all(not setting["path"] == "config" for setting in document["inetOverrides"]["settings"]))
        self.assertFalse(document["devices"][-1]["binding"]["parameters"]["addStaticRoutes"])
        self.assertEqual(document["devices"][-1]["binding"]["nedName"], "cfgConfigurator")

    def test_three_router_topology_exercises_router_ethg_index_two(self):
        document = integration._base_three_router(destination="10.2.0.2")
        integration.validate_document(document, INVENTORY)
        middle = next(item for item in document["devices"] if item["id"] == "router-b")
        self.assertEqual(middle["binding"]["gateSizes"]["ethg"], 3)
        self.assertIn(integration._port("router-b", 2), {item["id"] for item in document["interfaces"]})
        self.assertIn("10.2.0.2", [
            setting["value"] for setting in document["inetOverrides"]["settings"]
            if setting["path"] == "app[0].destAddr"
        ])

    def test_three_router_chain_uses_two_manual_forwarding_hops(self):
        document = integration._base_three_router(identity="three-chain", destination="10.3.0.2")
        integration.validate_document(document, INVENTORY)
        by_id = {route["id"]: route for route in document["staticRoutes"]}
        self.assertEqual(by_id["a-to-d-subnet"]["nextHop"], "10.12.0.2")
        self.assertEqual(by_id["b-to-d-subnet"]["nextHop"], "10.23.0.3")
        self.assertEqual(by_id["b-to-d-subnet"]["outgoingInterfaceId"], integration._port("router-b", 1))

    def test_negative_controls_are_refused_at_semantic_boundary(self):
        results = integration._source_negative_checks(INVENTORY)
        self.assertEqual(
            {item["id"]: item["code"] for item in results},
            {
                "bad-address-mask": "INVALID_IPV4",
                "wrong-owner-egress": "MISSING_REFERENCE",
                "competing-configurator-override": "DUPLICATE_SEMANTIC_AUTHORITY",
                "competing-node-configurator-binding": "DUPLICATE_SEMANTIC_AUTHORITY",
            },
        )
        typed = integration._base_two_router("typed-v2-resource-override")
        typed["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path": "vector-buffer", "value": "1GiB",
        })
        readiness = engine_binding_readiness(typed, INVENTORY)
        self.assertFalse(readiness["engineCompilable"])
        self.assertEqual(readiness["engineBlocker"]["code"], "UNSAFE_INI_SETTING")
        with self.assertRaisesRegex(integration.DocumentError, "UNSAFE_INI_SETTING"):
            integration.compile_document(typed, INVENTORY)

    def test_scale_matrix_builds_switch_topologies_and_can_disable_traffic(self):
        star, active_assertions = scale_matrix.build_topology(
            25, topology="one-switch", traffic=True, label="unit"
        )
        two_switch, inactive_assertions = scale_matrix.build_topology(
            25, topology="two-switch", traffic=False, label="unit"
        )
        self.assertEqual(len([m for m in star["modules"] if m["nedType"] == "inet.node.inet.StandardHost"]), 25)
        self.assertEqual(len([m for m in star["modules"] if m["nedType"] == "inet.node.ethernet.EthernetSwitch"]), 1)
        self.assertEqual(len([m for m in two_switch["modules"] if m["nedType"] == "inet.node.ethernet.EthernetSwitch"]), 2)
        self.assertEqual(len(two_switch["links"]), 26)
        self.assertEqual(len(active_assertions["assertions"]), 3)
        self.assertEqual(inactive_assertions["assertions"], [])
        self.assertEqual(sum(setting["path"] == "app[0].typename"
                             for setting in star["settings"]), 1)
        self.assertEqual(sum(setting["path"] == "app[0].typename"
                             for setting in two_switch["settings"]), 0)
        self.assertEqual(star["simTimeLimit"], "2s")


if __name__ == "__main__":
    unittest.main()
