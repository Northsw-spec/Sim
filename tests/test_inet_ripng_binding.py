"""Typed RIPng compiler and wire-format regressions for the INET 4.7.0 profile."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from sim.binding_registry import GRAPH_BINDINGS, describe_graph_capabilities
from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.host_app_composition import host_app_expectations
from sim.pcap_ripng import inspect_ripng_capture
from tools.typed_v3_ripng_fixture import (
    ripng_direct_pair_document, ripng_expectations,
)
from tests.test_pcap_ripng import capture, ripng_frame

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class RipNgBindingTests(unittest.TestCase):
    def compile(self, source: dict | None = None):
        document = validate_document(
            ripng_direct_pair_document() if source is None else source, INVENTORY,
        )
        return document, compile_document(document, INVENTORY)

    def test_typed_ipv6_profile_owns_ripng_process_and_routing_table(self):
        document, generated = self.compile()
        for router in ("RouterA", "RouterB"):
            self.assertIn(f"*.{router}.numApps = 1", generated.ini_source)
        self.assertEqual(generated.ned_source.count("hasUdp = true"), 2)
        self.assertEqual(generated.ini_source.count('app[0].mode = "RIPng"'), 2)
        self.assertEqual(generated.ini_source.count("app[0].udpPort = 521"), 2)
        self.assertEqual(generated.ini_source.count('app[0].typename = "sim.observers.SimRipng"'), 2)
        self.assertEqual(generated.ini_source.count('udp.checksumMode = "computed"'), 2)
        self.assertEqual(
            generated.ini_source.count('app[0].routingTableModule = "^.ipv6.routingTable"'), 2,
        )
        self.assertIn('names=\\"eth[1]\\" metric=\\"1\\"', generated.ini_source)
        self.assertNotIn("eth1\\\" metric", generated.ini_source)
        self.assertFalse(any(fact["kind"].startswith("network.ipv4.")
                             for fact in document["facts"]))
        binding, = (item for item in describe_graph_capabilities()
                    if item["id"] == "inet-4.7.0-ripng-direct-router-pair-v1")
        self.assertEqual(binding["requires"], ["inet-4.7.0-ipv6-onlink-v1"])
        apps = host_app_expectations(document, GRAPH_BINDINGS)
        self.assertEqual(apps["router-a"][binding["id"]], 1)
        self.assertEqual(apps["router-b"][binding["id"]], 1)
        self.assertFalse(any(owner.startswith("if-") for owner in apps))

    def test_negative_control_changes_one_peer_interface_to_no_rip(self):
        positive = ripng_direct_pair_document()
        negative = ripng_direct_pair_document(disable_peer_interfaces=True)
        self.assertEqual(positive["simulation"], negative["simulation"])
        self.assertEqual(positive["elements"], negative["elements"])
        self.assertEqual(positive["relations"], negative["relations"])
        left = {fact["id"]: copy.deepcopy(fact) for fact in positive["facts"]}
        right = {fact["id"]: copy.deepcopy(fact) for fact in negative["facts"]}
        self.assertEqual(set(left), set(right))
        changed = [key for key in left if left[key] != right[key]]
        self.assertEqual(changed, ["ripng-interface-if-router-a-eth1"])
        self.assertEqual(right[changed[0]]["data"]["mode"], "NoRIP")
        _doc, generated = self.compile(negative)
        self.assertIn('mode=\\"NoRIP\\"', generated.ini_source)
        self.assertEqual(ripng_expectations(expect_delivery=False)["assertions"][1]["operator"], "=")

    def test_rejects_missing_policy_duplicate_process_override_and_ula(self):
        source = ripng_direct_pair_document()
        source["facts"] = [fact for fact in source["facts"]
                           if fact["id"] != "ripng-interface-if-router-a-eth1"]
        with self.assertRaisesRegex(DocumentError, "every RIPng router interface"):
            self.compile(source)

        source = ripng_direct_pair_document()
        duplicate = copy.deepcopy(next(fact for fact in source["facts"]
                                       if fact["kind"] == "network.routing.ripng.instance"))
        duplicate["id"] = "ripng-instance-duplicate"
        source["facts"].append(duplicate)
        with self.assertRaisesRegex(DocumentError, "two INET Router|unique per router"):
            self.compile(source)

        source = ripng_direct_pair_document()
        source["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path": "rip.mode", "value": "RIPng",
        })
        with self.assertRaisesRegex(DocumentError, "owns the router application and UDP"):
            self.compile(source)

        source = ripng_direct_pair_document()
        source["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path": "checksumMode", "value": "declared",
        })
        with self.assertRaisesRegex(DocumentError, "owns the router application and UDP"):
            self.compile(source)

        source = ripng_direct_pair_document()
        address = next(fact for fact in source["facts"]
                       if fact["kind"] == "network.ipv6.address"
                       and fact["ownerId"] == "if-host-a-eth0")
        address["data"]["address"] = "fd00:1::2"
        router_address = next(fact for fact in source["facts"]
                              if fact["kind"] == "network.ipv6.address"
                              and fact["ownerId"] == "if-router-a-eth0")
        router_address["data"]["address"] = "fd00:1::1"
        next(fact for fact in source["facts"] if fact["id"] == "default-host-a")[
            "data"]["nextHop"] = "fd00:1::1"
        with self.assertRaisesRegex(DocumentError, "global-unicast"):
            self.compile(source)


class RipNgWireTests(unittest.TestCase):
    def test_replays_ripng_route_and_next_hop_entries(self):
        raw = capture(ripng_frame(entries=(
            ("2001:db8:20::", 0, 64, 2),
            ("fe80::2", 0, 0, 255),
        )))
        message, = inspect_ripng_capture(raw)
        self.assertEqual(message["command"], "response")
        self.assertEqual(message["destination"], "ff02::9")
        self.assertEqual([entry["type"] for entry in message["entries"]],
                         ["prefix", "next-hop"])
        self.assertEqual(message["captureIndex"], 1)

    def test_unicast_response_need_not_use_multicast_hop_limit_255(self):
        raw = capture(ripng_frame(destination="fe80::2", destination_port=40400,
                                  hop_limit=64, entries=(("2001:db8:20::", 0, 64, 2),)))
        self.assertEqual(inspect_ripng_capture(raw)[0]["hopLimit"], 64)

    def test_multicast_hop_limit_and_ipv6_udp_checksum_are_checked(self):
        with self.assertRaisesRegex(ValueError, "hop limit 255"):
            inspect_ripng_capture(capture(ripng_frame(hop_limit=254)))
        with self.assertRaisesRegex(ValueError, "UDP checksum"):
            inspect_ripng_capture(capture(ripng_frame(bad_checksum=True)))


if __name__ == "__main__":
    unittest.main()
