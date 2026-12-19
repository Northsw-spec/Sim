"""Source-contract regressions for the bounded native eBGPv4 adapter."""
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
from sim.verified_bgp_routes import (
    verify_bgp_open_identifiers, verify_bgp_route_transitions,
)
from tools.typed_v3_bgp_fixture import bgp_direct_pair_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class BgpV4BindingTests(unittest.TestCase):
    def compile(self, source=None):
        return compile_document(bgp_direct_pair_document() if source is None else source,
                                INVENTORY)

    def test_direct_ebgp_pair_projects_only_typed_native_settings(self):
        generated = self.compile()
        self.assertIn("hasBgp = true", generated.ned_source)
        self.assertEqual(generated.ned_source.count("hasBgp = true"), 2)
        self.assertIn("bgp.bgpConfig =", generated.ini_source)
        self.assertIn('bgp.bgpConfig = xml("<BGPConfig>', generated.ini_source)
        self.assertIn('AS id=\\"64512\\"', generated.ini_source)
        self.assertIn('Network address=\\"192.168.1.0\\"', generated.ini_source)
        self.assertIn('Network address=\\"192.168.2.0\\"', generated.ini_source)
        self.assertIn('Session id=\\"1\\"', generated.ini_source)
        self.assertIn('bgp.routerId = "192.168.60.1"', generated.ini_source)
        self.assertIn("bgp.connectRetryTime = 3s", generated.ini_source)
        self.assertIn("bgp.connectRetryTime = 15s", generated.ini_source)
        self.assertNotIn("inet.node.bgp.BgpRouter", generated.ned_source)
        capabilities = describe_graph_capabilities()
        binding = next(item for item in capabilities
                       if item["id"] == "inet-4.7.0-bgpv4-direct-ebgp-pair-v1")
        self.assertEqual(binding["factKinds"], ["network.routing.bgpv4.instance@1"])
        from sim.scenario_provenance import EVIDENCE_SOURCE_FILES
        self.assertTrue({
            "sim/inet_bgpv4_binding.py", "sim/verified_bgp_routes.py",
            "tools/typed_v3_bgp_fixture.py", "tools/run_v3_bgp_integration.py",
        }.issubset(set(EVIDENCE_SOURCE_FILES)))

    def test_rejects_nonreciprocal_or_unconnected_peer_source(self):
        source = bgp_direct_pair_document()
        fact = next(item for item in source["facts"] if item["id"] == "bgp-router-b")
        fact["references"] = [ref for ref in fact["references"]
                              if ref["role"] != "peer-interface"]
        with self.assertRaises(DocumentError):
            self.compile(source)

        source = bgp_direct_pair_document()
        fact = next(item for item in source["facts"] if item["id"] == "bgp-router-a")
        fact["data"]["advertisedNetwork"] = "203.0.113.0/24"
        with self.assertRaisesRegex(DocumentError, "connected LAN prefix"):
            self.compile(source)

        source = bgp_direct_pair_document()
        fact = next(item for item in source["facts"] if item["id"] == "bgp-router-b")
        fact["data"]["asNumber"] = 64512
        with self.assertRaisesRegex(DocumentError, "reciprocal eBGP session"):
            self.compile(source)

        source = bgp_direct_pair_document()
        fact = next(item for item in source["facts"] if item["id"] == "bgp-router-b")
        fact["data"]["advertisedNetwork"] = "192.168.1.0/24"
        address = next(item for item in source["facts"] if item["id"] == "ip-router-b-eth1")
        address["data"]["address"] = "192.168.1.3"
        with self.assertRaisesRegex(DocumentError, "distinct, non-overlapping"):
            self.compile(source)

        source = bgp_direct_pair_document()
        source["facts"].append({
            "id": "router-a-static-route-to-bgp-prefix",
            "kind": "network.ipv4.static-route", "kindVersion": 1,
            "ownerId": "router-a",
            "data": {"destination": "192.168.2.0/24", "nextHop": "192.168.60.2"},
            "references": [{"role": "outgoing-interface", "targetId": "if-router-a-ethg-1"}],
        })
        with self.assertRaisesRegex(DocumentError, "router-owned static routes"):
            self.compile(source)

    def test_rejects_duplicate_and_unowned_bgp_configuration(self):
        source = bgp_direct_pair_document()
        source["elements"] = copy.deepcopy(source["elements"])
        router = next(item for item in source["elements"] if item["id"] == "router-a")
        router["properties"]["binding"]["parameters"]["hasBgp"] = True
        with self.assertRaisesRegex(DocumentError, "owns Router.hasBgp"):
            self.compile(source)

        source = bgp_direct_pair_document()
        source["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path": "bgp.routerId",
            "value": "4.4.4.4",
        })
        with self.assertRaisesRegex(DocumentError, "owns all BGP module settings"):
            self.compile(source)

    def test_rejects_timer_and_peer_prefix_outside_bounded_profile(self):
        source = bgp_direct_pair_document()
        fact = next(item for item in source["facts"] if item["id"] == "bgp-router-a")
        fact["data"]["keepAliveTime"] = "4s"
        with self.assertRaisesRegex(DocumentError, "keepalive <= hold/3"):
            self.compile(source)

        source = bgp_direct_pair_document()
        facts_by_id = {item["id"]: item for item in source["facts"]}
        facts_by_id["bgp-router-a"]["data"]["connectRetryTime"] = "3s"
        facts_by_id["bgp-router-b"]["data"]["connectRetryTime"] = "3000ms"
        with self.assertRaisesRegex(DocumentError, "distinct connectRetryTime values"):
            self.compile(source)

        source = bgp_direct_pair_document()
        fact = next(item for item in source["facts"] if item["id"] == "bgp-router-a")
        fact["data"]["routerId"] = "1.1.1.1"
        with self.assertRaisesRegex(DocumentError, "BGP Identifier from the peer-interface"):
            self.compile(source)

        source = bgp_direct_pair_document()
        address = next(item for item in source["facts"] if item["id"] == "ip-router-a-eth1")
        address["data"]["prefixLength"] = 24
        with self.assertRaisesRegex(DocumentError, "directly connected Ethernet /30"):
            self.compile(source)

    def test_unknown_bgp_fact_version_is_not_accidentally_executable(self):
        source = bgp_direct_pair_document()
        for fact in source["facts"]:
            if fact["kind"] == "network.routing.bgpv4.instance":
                fact["kindVersion"] = 2
        with self.assertRaisesRegex(DocumentError, "no verified INET adapter"):
            self.compile(source)

    def test_route_replay_requires_hash_bound_install_withdrawal_and_reinstall(self):
        document = bgp_direct_pair_document()
        rows = (
            "+R #1 2.5s Net.R1 192.168.60.1 192.168.2.0/24 192.168.60.2 eth1\n"
            "-R #2 23.50003193s Net.R1 192.168.60.1 192.168.2.0/24 192.168.60.2 eth1\n"
            "+R #3 38.50009477s Net.R1 192.168.60.1 192.168.2.0/24 192.168.60.2 eth1\n"
        ).encode("utf-8")
        with tempfile.TemporaryDirectory() as temporary:
            scenario = Path(temporary)
            results = scenario / "results"
            results.mkdir()
            route_log = results / "native.rt"
            route_log.write_bytes(rows)
            manifest = {"rawFilesSha256": {
                "results/native.rt": hashlib.sha256(rows).hexdigest(),
            }}
            observations = verify_bgp_route_transitions(scenario, manifest, document)
            self.assertEqual(observations["routePresentAtPhaseSamples"], {
                "before": True, "during": False, "after": True,
            })
            self.assertEqual(observations["routeSampleAtSeconds"], {
                "before": "12", "during": "26.5", "after": "41",
            })
            self.assertEqual(
                [item["operation"] for item in observations["transitions"]],
                ["+R", "-R", "+R"],
            )
            with self.assertRaisesRegex(ValueError, "raw manifest"):
                verify_bgp_route_transitions(scenario, {"rawFilesSha256": {}}, document)

    def test_route_replay_requires_reinstallation_before_post_restore_probe(self):
        document = bgp_direct_pair_document()
        rows = (
            "+R #1 2.5s Net.R1 192.168.60.1 192.168.2.0/24 192.168.60.2 eth1\n"
            "-R #2 23.50003193s Net.R1 192.168.60.1 192.168.2.0/24 192.168.60.2 eth1\n"
            "+R #3 41.5s Net.R1 192.168.60.1 192.168.2.0/24 192.168.60.2 eth1\n"
        ).encode("utf-8")
        with tempfile.TemporaryDirectory() as temporary:
            scenario = Path(temporary)
            results = scenario / "results"
            results.mkdir()
            route_log = results / "native.rt"
            route_log.write_bytes(rows)
            manifest = {"rawFilesSha256": {
                "results/native.rt": hashlib.sha256(rows).hexdigest(),
            }}
            with self.assertRaisesRegex(ValueError, "phase samples"):
                verify_bgp_route_transitions(scenario, manifest, document)

    def test_native_bgp_open_identifiers_match_typed_source_and_raw_hash(self):
        document = bgp_direct_pair_document()
        raw_log = (
            "BgpOpenMessage myAS = 64512 bgpIdentifier = 192.168.60.1\n"
            "BgpOpenMessage myAS = 64513 bgpIdentifier = 192.168.60.2\n"
        ).encode("utf-8")
        with tempfile.TemporaryDirectory() as temporary:
            scenario = Path(temporary)
            log_path = scenario / "run.log"
            log_path.write_bytes(raw_log)
            manifest = {"rawFilesSha256": {
                "run.log": hashlib.sha256(raw_log).hexdigest(),
            }}
            result = verify_bgp_open_identifiers(scenario, manifest, document)
            self.assertEqual(result["observedIdentityPairs"], [
                {"asNumber": 64512, "routerId": "192.168.60.1"},
                {"asNumber": 64513, "routerId": "192.168.60.2"},
            ])

            log_path.write_bytes(raw_log.replace(b"192.168.60.2", b"192.168.60.99"))
            manifest["rawFilesSha256"]["run.log"] = hashlib.sha256(
                log_path.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "do not match the typed source"):
                verify_bgp_open_identifiers(scenario, manifest, document)


if __name__ == "__main__":
    unittest.main()
