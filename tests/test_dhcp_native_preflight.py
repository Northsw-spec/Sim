"""Adversarial pinned-INET DHCP mapping preflight; source-only, no native run."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from sim.dhcp_native_preflight import (
    PINNED_INET_COMMIT, PINNED_INET_VERSION, REVIEWED_NED_SOURCES,
    inspect_dhcp_native_compatibility, _source_interface_candidate,
)
from sim.domain import validate_document
from sim.semantic import engine_binding_readiness
from tools.typed_v3_infrastructure_fixture import infrastructure_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


def fixture() -> dict:
    doc = infrastructure_document()
    doc["facts"].extend([
        {"id": "server", "kind": "network.service.dhcp-server",
         "kindVersion": 2, "ownerId": "access-point",
         "references": [{"role": "interface", "targetId": "ap-eth0"}],
         "data": {"subnet": "192.0.2.0/24", "poolStart": "192.0.2.100",
                  "poolEnd": "192.0.2.199", "leaseTime": "3600s",
                  "router": "192.0.2.1",
                  "dnsServers": ["192.0.2.53"]}},
        {"id": "client", "kind": "network.service.dhcp-client",
         "kindVersion": 2, "ownerId": "host-b",
         "references": [{"role": "interface", "targetId": "host-b-eth0"}],
         "data": {}},
        {"id": "static", "kind": "network.ipv4.address", "kindVersion": 1,
         "ownerId": "ap-eth0", "references": [],
         "data": {"address": "192.0.2.1", "prefixLength": 24}},
    ])
    return doc


def server_case(*, lease="3600s", dns=True, static=True) -> dict:
    """Same model but put the server on a StandardHost with IPv4 address."""
    doc = fixture()
    doc["facts"][0]["ownerId"] = "host-b"
    doc["facts"][0]["references"][0]["targetId"] = "host-b-eth0"
    doc["facts"][0]["data"]["leaseTime"] = lease
    doc["facts"][1]["ownerId"] = "access-point"
    doc["facts"][1]["references"][0]["targetId"] = "ap-eth0"
    doc["facts"][2]["ownerId"] = "host-b-eth0"
    if not dns:
        doc["facts"][0]["data"].pop("dnsServers")
    if not static:
        doc["facts"].pop()
    return doc


class PinnedDhcpPreflightTests(unittest.TestCase):
    def test_exact_pinned_source_identity_and_candidate_interval(self):
        doc = server_case(dns=False)
        snapshot = copy.deepcopy(doc)
        result = inspect_dhcp_native_compatibility(doc, INV)
        self.assertEqual(doc, snapshot)
        self.assertEqual(result.source_commit, PINNED_INET_COMMIT)
        self.assertEqual(PINNED_INET_VERSION, "4.7.0")
        self.assertEqual(result.runtime_status, "NOT_SEMANTICALLY_BOUND")
        self.assertFalse(result.engine_execution_enabled)
        candidate = result.server_candidates[0]
        self.assertEqual(candidate.interface_id, "host-b-eth0")
        params = dict(candidate.native_parameter_candidate)
        self.assertEqual(params["numReservedAddresses"], 100)
        self.assertEqual(params["maxNumClients"], 100)
        self.assertEqual(params["leaseTime"], 3600)
        self.assertEqual(params["gateway"], "192.0.2.1")
        self.assertEqual(params["interface"], "eth0")
        self.assertEqual(candidate.inet_interface_candidate, "eth0")
        self.assertNotIn("DHCP_INTERFACE_ID_TO_INET_NAME_NOT_PROVEN",
                         candidate.blockers)
        self.assertNotIn("NODE_DHCP_UDP_APPLICATION_INTERFACE_NOT_REVIEWED",
                         candidate.blockers)
        self.assertIn("PINNED_INET_DHCP_SERVER_OUT_OF_POOL_OFFER_NATIVE_PROVEN",
                      candidate.blockers)
        self.assertIn("PINNED_INET_DHCP_SERVER_OCCUPIED_ADDRESS_OFFER_NATIVE_PROVEN",
                      candidate.blockers)
        self.assertIn("PINNED_INET_DHCP_SERVER_CROSS_MAC_INIT_REBOOT_ACK_NATIVE_PROVEN",
                      candidate.blockers)
        self.assertIn("PINNED_INET_DHCP_SERVER_CROSS_MAC_CIADDR_ACK_NATIVE_PROVEN",
                      candidate.blockers)
        self.assertIn(
            "PINNED_INET_DHCP_SERVER_TWO_PHYSICAL_HOST_DUPLICATE_IPV4_NATIVE_PROVEN",
            candidate.blockers,
        )
        self.assertIn(
            "PINNED_INET_DHCP_SERVER_EXPIRED_LEASE_NOT_REALLOCATED_NATIVE_PROVEN",
            candidate.blockers,
        )
        self.assertIn(
            "PINNED_INET_DHCP_CLIENT_T1_UNICAST_ACK_AND_T2_BROADCAST_NATIVE_VERIFIED",
            candidate.blockers,
        )
        self.assertNotIn(
            "PINNED_INET_DHCP_CLIENT_T1_T2_PACKET_PATH_NEEDS_NATIVE_PROOF",
            candidate.blockers,
        )
        self.assertNotIn(
            "PINNED_INET_DHCP_SERVER_EXPIRED_LEASE_REUSE_NEEDS_NATIVE_NEGATIVE",
            candidate.blockers,
        )
        self.assertFalse(engine_binding_readiness(doc, INV)["engineCompilable"])
        self.assertNotIn("PINNED_INET_DHCP_SERVER_CROSS_MAC_CIADDR_ACK_NEEDS_NATIVE_NEGATIVE",
                         candidate.blockers)
        self.assertNotIn("PINNED_INET_DHCP_SERVER_OCCUPIED_LEASE_NEEDS_NATIVE_NEGATIVE",
                         candidate.blockers)
        self.assertNotIn("PINNED_INET_DHCP_SERVER_CROSS_MAC_REBOOT_NEEDS_NATIVE_NEGATIVE",
                         candidate.blockers)
        self.assertIn("DHCP_GRAPH_ENGINE_ADAPTER_NOT_REGISTERED",
                      result.global_blockers)
        self.assertIn("PINNED_INET_DHCP_CLIENT_XID_NOT_RFC2131_CONTINUOUS",
                      result.global_blockers)
        self.assertFalse(engine_binding_readiness(doc, INV)["engineCompilable"])

    def test_valid_source_does_not_conflate_bridge_and_ip_application_host(self):
        result = inspect_dhcp_native_compatibility(fixture(), INV)
        self.assertIn("NODE_DHCP_UDP_APPLICATION_INTERFACE_NOT_REVIEWED",
                      result.server_candidates[0].blockers)
        self.assertIn("DHCP_DNS_OPTIONS_NOT_MAPPED_TO_PINNED_NED",
                      result.server_candidates[0].blockers)
        self.assertEqual(result.client_candidates[0].device_id, "host-b")
        self.assertEqual(result.client_candidates[0].inet_interface_candidate, "eth0")
        self.assertIsNone(result.server_candidates[0].inet_interface_candidate)

    def test_exact_native_interface_requires_reviewed_gate_and_media(self):
        node = {"properties": {"binding": {
            "nedType": "inet.node.inet.StandardHost",
            "gateSizes": {"ethg": 2},
        }}}
        port = {"properties": {
            "mediaKind": "network.ethernet",
            "binding": {"gate": "ethg", "index": 1},
        }}
        name, blockers = _source_interface_candidate(node, port, INV)
        self.assertEqual((name, blockers), ("eth1", ()))
        for mutation in (
            lambda n, p: p["properties"]["binding"].update(index=2),
            lambda n, p: p["properties"]["binding"].update(index=-1),
            lambda n, p: p["properties"]["binding"].update(index=True),
            lambda n, p: p["properties"]["binding"].update(gate="pppg"),
            lambda n, p: n["properties"]["binding"].update(gateSizes={}),
            lambda n, p: p["properties"].update(mediaKind="network.ppp"),
            lambda n, p: n["properties"]["binding"].update(
                nedType="inet.node.wireless.AccessPoint"),
        ):
            n, p = copy.deepcopy(node), copy.deepcopy(port)
            mutation(n, p)
            with self.subTest(n=n, p=p):
                resolved, warnings = _source_interface_candidate(n, p, INV)
                self.assertIsNone(resolved)
                self.assertIn("DHCP_INTERFACE_ID_TO_INET_NAME_NOT_PROVEN", warnings)

    def test_unreviewed_dhcp_ned_sha_blocks_physical_name_candidate(self):
        doc = server_case(dns=False)
        forged = copy.deepcopy(INV)
        for decl in forged["declarations"]:
            if decl["type"] == "inet.applications.dhcp.DhcpClient":
                decl["sourceSha256"] = "0" * 64
                break
        result = inspect_dhcp_native_compatibility(doc, forged)
        self.assertIsNone(result.server_candidates[0].inet_interface_candidate)
        self.assertIn("DHCP_INTERFACE_ID_TO_INET_NAME_NOT_PROVEN",
                      result.server_candidates[0].blockers)
        self.assertIn("MISSING_OR_UNREVIEWED_DHCP_NED",
                      result.global_blockers)
        self.assertFalse(result.engine_execution_enabled)

    def test_pinned_inventory_cannot_be_replaced_for_interface_candidate(self):
        original = server_case(dns=False)
        valid = inspect_dhcp_native_compatibility(original, INV)
        self.assertEqual(valid.server_candidates[0].inet_interface_candidate, "eth0")
        poisoned = copy.deepcopy(INV)
        poisoned["inet"]["version"] = "4.8.0"
        result = inspect_dhcp_native_compatibility(original, poisoned)
        self.assertIsNone(result.server_candidates[0].inet_interface_candidate)
        self.assertIn(
            "DHCP_INTERFACE_ID_TO_INET_NAME_NOT_PROVEN",
            result.server_candidates[0].blockers,
        )
        self.assertFalse(result.engine_execution_enabled)

    def test_zero_and_fractional_second_leases_cannot_be_native_int(self):
        for lease, expected in (
            ("1.5h", 5400), ("2500ms", None), ("0.5s", None),
            ("2147483648s", None), ("2147483647s", 2147483647),
        ):
            doc = server_case(lease=lease, dns=False)
            result = inspect_dhcp_native_compatibility(doc, INV)
            candidate = result.server_candidates[0]
            actual = dict(candidate.native_parameter_candidate)["leaseTime"]
            with self.subTest(lease=lease):
                self.assertEqual(actual, expected)
                self.assertEqual(
                    "LEASE_TIME_NOT_EXACT_NATIVE_INTEGER_SECONDS" in candidate.blockers,
                    expected is None,
                )

    def test_missing_server_static_address_is_not_fabricated(self):
        candidate = inspect_dhcp_native_compatibility(
            server_case(dns=False, static=False), INV,
        ).server_candidates[0]
        self.assertIn("DHCP_SERVER_INTERFACE_HAS_NO_STATIC_ADDRESS",
                      candidate.blockers)

    def test_static_server_must_match_source_subnet_and_stay_out_of_pool(self):
        for addr, blocker in (
            ("198.51.100.1", "DHCP_SERVER_INTERFACE_OUTSIDE_POOL_SUBNET"),
            ("192.0.2.105", "DHCP_SERVER_INTERFACE_ADDRESS_IN_LEASE_POOL"),
        ):
            doc = server_case(dns=False)
            doc["facts"][-1]["data"]["address"] = addr
            candidate = inspect_dhcp_native_compatibility(doc, INV).server_candidates[0]
            with self.subTest(addr=addr):
                self.assertIn(blocker, candidate.blockers)

    def test_static_server_prefix_must_equal_dhcp_pool_subnet_prefix(self):
        for prefix, should_block in ((24, False), (16, True), (25, True)):
            doc = server_case(dns=False)
            doc["facts"][-1]["data"]["prefixLength"] = prefix
            candidate = inspect_dhcp_native_compatibility(doc, INV).server_candidates[0]
            with self.subTest(prefix=prefix):
                self.assertEqual(
                    "DHCP_SERVER_INTERFACE_NETMASK_DIFFERS_FROM_POOL"
                    in candidate.blockers, should_block,
                )
                self.assertFalse(
                    inspect_dhcp_native_compatibility(doc, INV).engine_execution_enabled
                )

    def test_foreign_pinned_source_and_forgeries_do_not_admit_runtime(self):
        for change in (
            lambda v: v["inet"].update(version="4.8.0"),
            lambda v: v["inet"].update(sourceCommit="f" * 40),
            lambda v: v["declarations"].__setitem__(
                next(i for i, d in enumerate(v["declarations"])
                     if d["type"] == "inet.applications.dhcp.DhcpClient"),
                {"kind": "simple", "type": "inet.applications.dhcp.DhcpClient",
                 "source": "made-up.ned", "sourceSha256": "0" * 64}),
        ):
            mutated = copy.deepcopy(INV)
            change(mutated)
            report = inspect_dhcp_native_compatibility(server_case(dns=False), mutated)
            with self.subTest(revision=mutated["inet"]["version"]):
                self.assertFalse(report.engine_execution_enabled)
                self.assertTrue(any("SOURCE" in reason or "NED" in reason
                                    for reason in report.global_blockers))

    def test_exact_dhcp_module_source_hashes_are_not_executable_permissions(self):
        declarations = {d["type"]: d for d in INV["declarations"]}
        for kind, (source, sha) in REVIEWED_NED_SOURCES.items():
            entry = declarations[kind]
            self.assertEqual(entry["source"], source)
            self.assertEqual(entry["sourceSha256"], sha)
            self.assertIsNone(entry["productBinding"])

    def test_no_dhcp_facts_returns_no_candidates_and_explicit_blocker(self):
        report = inspect_dhcp_native_compatibility(infrastructure_document(), INV)
        self.assertEqual(report.server_candidates, ())
        self.assertEqual(report.client_candidates, ())
        self.assertIn("NO_TYPED_DHCP_V2_SOURCE_FACTS", report.global_blockers)
        self.assertFalse(report.engine_execution_enabled)

    def test_same_valid_source_remains_unbound_regardless_of_preflight(self):
        doc = server_case(dns=False)
        self.assertEqual(validate_document(doc, INV), doc)
        report = inspect_dhcp_native_compatibility(doc, INV)
        self.assertFalse(report.engine_execution_enabled)
        self.assertFalse(engine_binding_readiness(doc, INV)["engineCompilable"])


if __name__ == "__main__":
    unittest.main()
