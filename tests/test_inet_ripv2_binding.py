"""Source-contract and independent-replay regressions for bounded RIPv2 @1."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from sim.binding_registry import describe_graph_capabilities
from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.verified_ripv2_routes import verify_ripv2_route_state
from tools.typed_v3_ripv2_fixture import (
    ripv2_direct_pair_document, ripv2_expectations,
)

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class RipV2BindingTests(unittest.TestCase):
    def compile(self, source=None):
        document = (ripv2_direct_pair_document() if source is None else source)
        return compile_document(document, INVENTORY)

    def test_explicit_pair_projects_router_parameters_and_owned_settings(self):
        generated = self.compile()
        self.assertEqual(generated.ned_source.count("hasRip = true"), 2)
        self.assertIn('rip.mode = "RIPv2"', generated.ini_source)
        self.assertEqual(generated.ini_source.count("rip.udpPort = 520"), 2)
        self.assertEqual(generated.ini_source.count("rip.updateInterval = 2s"), 2)
        self.assertIn(
            'mode=\\"SplitHorizonPoisonedReverse\\"', generated.ini_source,
        )
        self.assertIn('names=\\"eth[1]\\" metric=\\"1\\" mode=\\"SplitHorizonPoisonedReverse\\"',
                      generated.ini_source)
        rip_configs = "\\n".join(
            line for line in generated.ini_source.splitlines()
            if ".rip.ripConfig =" in line
        )
        self.assertEqual(rip_configs.count(".rip.ripConfig ="), 2)
        self.assertNotIn('names=\\"eth1\\"', rip_configs)
        self.assertNotIn("inet.node.rip.RipRouter", generated.ned_source)
        binding = next(item for item in describe_graph_capabilities()
                       if item["id"] == "inet-4.7.0-rip-ripv2-ripng-direct-router-pair-v1")
        self.assertEqual(binding["factKinds"], [
            "network.routing.ripng.instance@1",
            "network.routing.ripng.interface@1",
            "network.routing.ripv2.instance@1",
            "network.routing.ripv2.interface@1",
        ])
        self.assertEqual(binding["requires"], [])
        self.assertEqual(binding["requiresByKind"]["network.routing.ripv2.instance@1"],
                         ["inet-4.7.0-ipv4-network-configurator-v1"])
        self.assertEqual(binding["requiresByKind"]["network.routing.ripng.instance@1"],
                         ["inet-4.7.0-ipv6-onlink-v1"])

    def test_negative_is_a_single_peer_interface_policy_change(self):
        positive = ripv2_direct_pair_document()
        negative = ripv2_direct_pair_document(disable_router_a_peer=True)
        self.assertEqual(positive["simulation"], negative["simulation"])
        self.assertEqual(positive["relations"], negative["relations"])
        self.assertEqual(positive["elements"], negative["elements"])
        self.assertEqual(positive["inetOverrides"], negative["inetOverrides"])
        positive_facts = {row["id"]: copy.deepcopy(row) for row in positive["facts"]}
        negative_facts = {row["id"]: copy.deepcopy(row) for row in negative["facts"]}
        self.assertEqual(set(positive_facts), set(negative_facts))
        pos = positive_facts["ripv2-interface-if-router-a-ethg-1"]
        neg = negative_facts["ripv2-interface-if-router-a-ethg-1"]
        pos["data"]["mode"] = neg["data"]["mode"]
        self.assertEqual(positive_facts, negative_facts)
        self.assertEqual(neg["data"]["mode"], "NoRIP")
        self.assertIn('mode=\\"NoRIP\\"', self.compile(negative).ini_source)
        self.assertEqual(ripv2_expectations(expect_delivery=False)["assertions"][1]["value"], 0)

    def test_native_rubric_uses_observed_ping_counters_only(self):
        positive = ripv2_expectations(expect_delivery=True)
        negative = ripv2_expectations(expect_delivery=False)
        self.assertEqual(
            [item["scalar"] for item in positive["assertions"]],
            ["Pings sent", "pingRxSeq:count"],
        )
        self.assertEqual(
            [item["scalar"] for item in negative["assertions"]],
            ["Pings sent", "pingRxSeq:count"],
        )
        self.assertEqual(positive["assertions"][1]["operator"], ">")
        self.assertEqual(negative["assertions"][1]["operator"], "=")
        self.assertTrue(all(item["moduleId"] == "host-a"
                            for item in positive["assertions"]))

    def test_rejects_missing_interface_ownership_duplicate_effects_and_bad_timer(self):
        source = ripv2_direct_pair_document()
        source["facts"] = [fact for fact in source["facts"]
                           if fact["id"] != "ripv2-interface-if-router-a-ethg-1"]
        with self.assertRaisesRegex(DocumentError, "one explicit metric and mode"):
            self.compile(source)

        source = ripv2_direct_pair_document()
        router = next(item for item in source["elements"] if item["id"] == "router-a")
        router["properties"]["binding"]["parameters"]["hasRip"] = True
        with self.assertRaisesRegex(DocumentError, "owns Router.hasRip"):
            self.compile(source)

        source = ripv2_direct_pair_document()
        source["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path": "rip.updateInterval",
            "value": "30s",
        })
        with self.assertRaisesRegex(DocumentError, "owns all rip module settings"):
            self.compile(source)

        source = ripv2_direct_pair_document()
        instance = next(item for item in source["facts"]
                        if item["id"] == "ripv2-instance-router-a")
        instance["data"]["routeExpiryTime"] = "1s"
        with self.assertRaisesRegex(DocumentError, "expiry beyond update interval"):
            self.compile(source)

    def test_rejects_router_static_route_and_dynamic_protocol_overlap(self):
        source = ripv2_direct_pair_document()
        source["facts"].append({
            "id": "router-a-static-route", "kind": "network.ipv4.static-route",
            "kindVersion": 1, "ownerId": "router-a",
            "data": {"destination": "192.168.2.0/24", "nextHop": "192.168.60.2"},
            "references": [{"role": "outgoing-interface", "targetId": "if-router-a-ethg-1"}],
        })
        with self.assertRaisesRegex(DocumentError, "router-owned static routes"):
            self.compile(source)

        source = ripv2_direct_pair_document()
        source["facts"].append({
            "id": "router-a-ospf", "kind": "network.routing.ospfv2.instance",
            "kindVersion": 1, "ownerId": "router-a",
            "data": {"areaId": "0.0.0.0", "rfc1583Compatible": True},
            "references": [],
        })
        with self.assertRaises(DocumentError):
            self.compile(source)

    def test_independent_route_replay_requires_raw_hash_and_causal_route_state(self):
        for positive in (True, False):
            document = ripv2_direct_pair_document(disable_router_a_peer=not positive)
            content = (b"+R #1 0.3s Net.R1 192.168.60.1 "
                       b"192.168.2.0/24 192.168.60.2 eth1\n" if positive else b"")
            with tempfile.TemporaryDirectory() as temporary:
                scenario = Path(temporary)
                results = scenario / "results"
                results.mkdir()
                route_log = results / "native.rt"
                route_log.write_bytes(content)
                manifest = {"rawFilesSha256": {
                    "results/native.rt": hashlib.sha256(content).hexdigest(),
                }}
                result = verify_ripv2_route_state(scenario, manifest, document)
                self.assertEqual(result["expectedPresent"], positive)
                self.assertEqual(result["routePresentAtPingStart"], positive)
                self.assertEqual(bool(result["transitions"]), positive)
                with self.assertRaisesRegex(ValueError, "raw manifest"):
                    verify_ripv2_route_state(scenario, {"rawFilesSha256": {}}, document)

        document = ripv2_direct_pair_document(disable_router_a_peer=True)
        content = (b"+R #1 0.3s Net.R1 192.168.60.1 "
                   b"192.168.2.0/24 192.168.60.2 eth1\n")
        with tempfile.TemporaryDirectory() as temporary:
            scenario = Path(temporary)
            results = scenario / "results"
            results.mkdir()
            route_log = results / "native.rt"
            route_log.write_bytes(content)
            manifest = {"rawFilesSha256": {
                "results/native.rt": hashlib.sha256(content).hexdigest(),
            }}
            with self.assertRaisesRegex(ValueError, "still installed"):
                verify_ripv2_route_state(scenario, manifest, document)


if __name__ == "__main__":
    unittest.main()
