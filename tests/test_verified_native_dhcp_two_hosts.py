"""Source-only adversarial tests. Never a replacement for pinned native INET."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import struct
import unittest

from sim.compiler import compile_document
from sim.domain import validate_document
from sim.pcap_dhcp import inspect_ethernet_dhcp_pcap
from sim.verified_native_dhcp_two_hosts import (
    ADDRESS, KEYS, parse_two_host_native_scalars,
    verify_native_dhcp_two_physical_hosts,
    verify_native_dhcp_second_free_lease,
)
from tools.run_native_dhcp_two_host_probe import (
    augment_two_host_native_ned, native_two_host_capture_ini,
)
from tools.typed_v3_dhcp_two_host_fixture import native_two_host_dhcp_document
from test_pcap_dhcp import packet, pcap

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
NETWORK = "SimNetwork_nativeproof"
OWNER = bytes.fromhex("02aabbccddee")
CLAIMANT = bytes.fromhex("021122334455")
OPTION50 = b"\x32\x04" + ipaddress.IPv4Address(ADDRESS).packed


def fixtures():
    first = (
        packet(1, mac=OWNER),
        packet(2, mac=OWNER, offered=ADDRESS),
        packet(3, mac=OWNER, requested=ADDRESS, xid=0xA1B2C3D5),
        packet(5, mac=OWNER, offered=ADDRESS, xid=0xA1B2C3D5),
    )
    second = (
        packet(1, mac=CLAIMANT, xid=0x31323334, extra=OPTION50),
        packet(2, mac=CLAIMANT, offered=ADDRESS, xid=0x31323334),
        packet(3, mac=CLAIMANT, requested=ADDRESS, xid=0x31323335),
        packet(5, mac=CLAIMANT, offered=ADDRESS, xid=0x31323335),
    )
    return first, second


def free_lease_frames():
    """Normal INET DhcpClient on a second real host, no Option 50 DISCOVER."""
    owner, _ = fixtures()
    successor = (
        packet(1, mac=CLAIMANT, xid=0x31323334),
        packet(2, mac=CLAIMANT, offered="192.0.2.101", xid=0x31323334),
        packet(3, mac=CLAIMANT, requested="192.0.2.101", xid=0x31323335),
        packet(5, mac=CLAIMANT, offered="192.0.2.101", xid=0x31323335),
    )
    return owner, successor


def capture(frames, *, split_after_four: bool = False):
    raw = bytearray(pcap(*frames))
    offset = 24
    for i, frame in enumerate(frames):
        if split_after_four and i >= 4:
            struct.pack_into("<I", raw, offset, 2)
        offset += 16 + len(frame)
    return inspect_ethernet_dhcp_pcap(bytes(raw))


def scalars(*, guarded=False, legitimate=False):
    numeric = int(ipaddress.IPv4Address(ADDRESS))
    mask = int(ipaddress.IPv4Address("255.255.255.0"))
    values = {}
    for phase in ("before", "ownerBound", "after"):
        for host in ("client", "challenger"):
            assigned = (
                phase != "before" and host == "client" or
                phase == "after" and host == "challenger"
                and (legitimate or not guarded)
            )
            root = "dhcpTwoHost." + phase + "." + host + "."
            values[root + "unassigned"] = 0 if assigned else 1
            values[root + "address"] = (
                int(ipaddress.IPv4Address("192.0.2.101"))
                if assigned and legitimate and host == "challenger"
                else numeric if assigned else 0
            )
            values[root + "netmask"] = mask if assigned else 0xFFFFFFFF
    assert set(values) == KEYS
    return values


def evidence():
    first, second = fixtures()
    return (
        capture(first + second, split_after_four=True),
        capture(first + second[:1], split_after_four=True),
        capture(first),
        capture(first),
        capture(second),
        capture(second[:1]),
        scalars(),
        scalars(guarded=True),
    )


def free_lease_evidence():
    owner, successor = free_lease_frames()
    return (
        capture(owner + successor, split_after_four=True),
        capture(owner + successor, split_after_four=True),
        capture(owner),
        capture(owner),
        capture(successor),
        capture(successor),
        scalars(legitimate=True),
        scalars(guarded=True, legitimate=True),
    )


class TwoPhysicalHostOracleTests(unittest.TestCase):
    def verify(self, *args):
        return verify_native_dhcp_two_physical_hosts(*(args or evidence()))

    def test_normal_second_host_receives_distinct_free_lease(self):
        positive = verify_native_dhcp_second_free_lease(*free_lease_evidence())
        self.assertEqual(positive["upstreamSecondIpv4"], "192.0.2.101")
        self.assertEqual(positive["guardedSecondIpv4"], "192.0.2.101")
        self.assertTrue(positive["bothRealHostInterfaceTablesVerified"])
        self.assertFalse(positive["nonConflictingSecondClientBlocked"])
        self.assertFalse(positive["productBindingAuthorized"])

    def test_normal_control_cannot_drop_second_host_offer(self):
        cases = list(free_lease_evidence())
        cases[1] = capture(free_lease_frames()[0] + free_lease_frames()[1][:1],
                           split_after_four=True)
        with self.assertRaisesRegex(ValueError, "sequence"):
            verify_native_dhcp_second_free_lease(*cases)

    def test_normal_control_rejects_duplicate_second_ipv4(self):
        cases = list(free_lease_evidence())
        cases[7]["dhcpTwoHost.after.challenger.address"] = int(
            ipaddress.IPv4Address(ADDRESS))
        with self.assertRaisesRegex(ValueError, "interface address"):
            verify_native_dhcp_second_free_lease(*cases)

    def test_normal_control_rejects_unknown_second_lease(self):
        cases = list(free_lease_evidence())
        cases[1]["observations"][5]["yiaddr"] = "192.0.2.102"
        with self.assertRaisesRegex(ValueError, "bytes/fields differ"):
            verify_native_dhcp_second_free_lease(*cases)

    def test_normal_control_rejects_claimant_option50(self):
        cases = list(free_lease_evidence())
        cases[0]["observations"][4]["requestedIPv4"] = ADDRESS
        with self.assertRaisesRegex(ValueError, "bytes/fields differ"):
            verify_native_dhcp_second_free_lease(*cases)

    def test_normal_control_rejects_early_claimant(self):
        cases = list(free_lease_evidence())
        owner, successor = free_lease_frames()
        cases[0] = capture(owner + successor)
        cases[1] = capture(owner + successor)
        with self.assertRaisesRegex(ValueError, "timing"):
            verify_native_dhcp_second_free_lease(*cases)

    def test_normal_control_rejects_bad_second_eth_source(self):
        cases = list(free_lease_evidence())
        for case in (cases[0], cases[1]):
            case["observations"][4]["ethernetSourceMac"] = (
                case["observations"][0]["clientMac"])
        with self.assertRaisesRegex(ValueError, "lease/state contradiction"):
            verify_native_dhcp_second_free_lease(*cases)

    def test_normal_control_rejects_unchanged_sha_decoded_tamper(self):
        cases = list(free_lease_evidence())
        cases[1]["observations"][6]["requestedIPv4"] = ADDRESS
        with self.assertRaisesRegex(ValueError, "bytes/fields differ"):
            verify_native_dhcp_second_free_lease(*cases)

    def test_normal_control_rejects_corrupted_second_challenger_pcap(self):
        cases = list(free_lease_evidence())
        cases[5] = cases[3]
        with self.assertRaisesRegex(ValueError, "physical PCAP mismatch"):
            verify_native_dhcp_second_free_lease(*cases)

    def test_exact_native_predicate_and_limits(self):
        outcome = self.verify()
        self.assertEqual(outcome["status"],
                         "TWO_REAL_INET_HOSTS_SAME_IPV4_NATIVE_COLLISION_AND_RESEARCH_GUARD_VERIFIED")
        self.assertEqual(outcome["upstreamSecondHostIpv4"], ADDRESS)
        self.assertTrue(outcome["guardedSecondHostUnassigned"])
        self.assertTrue(outcome["independentHostInterfaceTablesObserved"])
        self.assertFalse(outcome["productDhcpBindingAuthorized"])
        self.assertFalse(outcome["upstreamServerLeaseMapAfterCollisionProven"])

    def test_missing_second_ack_does_not_prove_two_bound_hosts(self):
        items = list(evidence())
        items[0] = items[1]
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(*items)

    def test_guard_answering_second_client_is_rejected(self):
        items = list(evidence())
        items[1] = items[0]
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(*items)

    def test_only_one_bound_host_is_insufficient_original(self):
        items = list(evidence())
        items[6] = scalars(guarded=True)
        with self.assertRaisesRegex(ValueError, "interface address"):
            self.verify(*items)

    def test_guard_second_host_cannot_bind(self):
        items = list(evidence())
        items[7] = scalars()
        with self.assertRaisesRegex(ValueError, "interface address"):
            self.verify(*items)

    def test_second_discover_must_be_delayed_until_after_2s(self):
        items = list(evidence())
        first, second = fixtures()
        items[0] = capture(first + second)
        with self.assertRaisesRegex(ValueError, "order/checksums"):
            self.verify(*items)

    def test_second_owner_mac_must_be_distinct(self):
        items = list(evidence())
        items[0]["observations"][4]["clientMac"] = items[0]["observations"][0]["clientMac"]
        with self.assertRaises(ValueError):
            self.verify(*items)

    def test_unchanged_raw_digest_cannot_conceal_rewritten_option50(self):
        items = list(evidence())
        items[1]["observations"][4]["requestedIPv4"] = "192.0.2.101"
        with self.assertRaisesRegex(ValueError, "source packets changed"):
            self.verify(*items)

    def test_missing_claimant_original_physical_pcap_fails(self):
        items = list(evidence())
        items[4] = items[5]
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(*items)

    def test_unmatched_physical_owner_port_pcap_fails(self):
        items = list(evidence())
        items[2] = items[4]
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(*items)

    def test_checksum_status_must_be_verified(self):
        items = list(evidence())
        items[0]["observations"][7]["udpChecksumStatus"] = "NOT_PRESENT_IPV4_OPTIONAL"
        with self.assertRaisesRegex(ValueError, "order/checksums"):
            self.verify(*items)

    def test_both_hosts_must_be_unconfigured_before_dhcp(self):
        items = list(evidence())
        items[7]["dhcpTwoHost.before.challenger.address"] = 0xC0000264
        with self.assertRaisesRegex(ValueError, "interface address"):
            self.verify(*items)

    def test_native_scalar_reader_requires_exact_dual_host_records(self):
        source = "".join(
            f"scalar {NETWORK}.dhcpTwoHostAddressProbe {key} {value}\n"
            for key, value in scalars().items()).encode()
        self.assertEqual(parse_two_host_native_scalars(source, network=NETWORK),
                         dict(sorted(scalars().items())))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            parse_two_host_native_scalars(source.splitlines(keepends=True)[0], network=NETWORK)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            parse_two_host_native_scalars(source + source, network=NETWORK)
        with self.assertRaisesRegex(ValueError, "wrong module owner"):
            parse_two_host_native_scalars(
                source.replace(b".dhcpTwoHostAddressProbe",
                               b".untrustedSibling"), network=NETWORK)

    def test_native_scalar_reader_refuses_fraction_and_wrong_network(self):
        source = "".join(
            f"scalar {NETWORK}.dhcpTwoHostAddressProbe {key} {value}\n"
            for key, value in scalars().items()).encode()
        with self.assertRaisesRegex(ValueError, "uint32"):
            parse_two_host_native_scalars(
                source.replace(b" 1\n", b" 1.5\n", 1), network=NETWORK)
        with self.assertRaisesRegex(ValueError, "unapproved"):
            parse_two_host_native_scalars(source, network="../not-a-network")

    def test_two_host_fixture_compiles_without_product_dhcp_binding(self):
        doc = native_two_host_dhcp_document()
        self.assertEqual(doc["schemaVersion"], 1)
        self.assertNotIn("facts", doc)
        self.assertEqual(len(doc["links"]), 3)
        hosts = [m for m in doc["modules"]
                 if m["nedType"] == "inet.node.inet.StandardHost"]
        self.assertEqual(len(hosts), 3)
        self.assertEqual(doc["simTimeLimit"], "3s")
        self.assertIn('hosts="challenger" names="eth0" />',
                      str(doc))
        generated = compile_document(validate_document(doc, INV), INV)
        self.assertEqual(generated.status, "GENERATED_NOT_RUN")
        rendered = augment_two_host_native_ned(generated.ned_source)
        self.assertIn("dhcpTwoHostAddressProbe: DhcpTwoHostAddressProbe",
                      rendered)
        with self.assertRaisesRegex(ValueError, "unapproved"):
            augment_two_host_native_ned(rendered)
        for guarded in (False, True):
            with self.subTest(guarded=guarded):
                normal = native_two_host_capture_ini(
                    generated.ini_source, guarded=guarded, requested_collision=False)
                self.assertIn('*.challenger.app[0].typename = "DhcpClient"', normal)
                self.assertNotIn("InPoolClaimDhcpClient", normal)
                self.assertEqual(normal.count("recordPcap = true"), 3)
                with self.assertRaisesRegex(ValueError, "unapproved repeated"):
                    native_two_host_capture_ini(normal, guarded=guarded)
                ini = native_two_host_capture_ini(generated.ini_source, guarded=guarded)
                self.assertEqual(ini.count("*.challenger.app[0].typename"), 1)
                self.assertIn("sim.observers.InPoolClaimDhcpClient", ini)
                self.assertEqual(ini.count("*.server.app[0].typename"), 1)
                self.assertEqual(ini.count("recordPcap = true"), 3)
                # A second substitution must be refused before the
                # generated INI could run twice with competing typename.
                # The shared native DHCP PCAP injector is allowed to
                # reject an already augmented malicious INI even before
                # this research selector's own provenance assertion.
                with self.assertRaisesRegex(ValueError, "unapproved repeated"):
                    native_two_host_capture_ini(ini, guarded=guarded)

    def test_cannot_inject_nonboolean_guard(self):
        source = compile_document(validate_document(
            native_two_host_dhcp_document(), INV), INV).ini_source
        with self.assertRaisesRegex(ValueError, "explicit bool"):
            native_two_host_capture_ini(source, guarded=1)


if __name__ == "__main__":
    unittest.main()
