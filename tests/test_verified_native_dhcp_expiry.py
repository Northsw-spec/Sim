"""Adversarial SOURCE-ONLY expired DHCP lease oracle. Native proof is CI."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import struct
import unittest

from sim.compiler import compile_document
from sim.domain import validate_document
from sim.pcap_dhcp import inspect_ethernet_dhcp_pcap
from sim.verified_native_dhcp_expiry import (
    ADDRESS, KEYS, parse_expiry_native_scalars,
    verify_native_dhcp_expired_lease_reclamation,
)
from tools.run_native_dhcp_expiry_probe import (
    _check_fixture, expiry_capture_ini, expiry_source_ned,
)
from tools.typed_v3_dhcp_expiry_fixture import native_dhcp_expiry_document
from test_pcap_dhcp import packet, pcap

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
NETWORK = "SimNetwork_expiryproof"
OWNER = bytes.fromhex("02aabbccddee")
CLAIMANT = bytes.fromhex("021122334455")
EXTRA = b"\x3a\x04" + (15).to_bytes(4, "big") + b"\x3b\x04" + (26).to_bytes(4, "big")


def native_like_frames():
    first = (
        packet(1, mac=OWNER, requested=None),
        packet(2, mac=OWNER, offered=ADDRESS, extra=EXTRA),
        packet(3, mac=OWNER, requested=ADDRESS, xid=0xA1B2C3D5),
        packet(5, mac=OWNER, offered=ADDRESS, extra=EXTRA, xid=0xA1B2C3D5),
    )
    second = (
        packet(1, mac=CLAIMANT, xid=0x31323334, requested=None),
        packet(2, mac=CLAIMANT, offered=ADDRESS, xid=0x31323334, extra=EXTRA),
        packet(3, mac=CLAIMANT, requested=ADDRESS, xid=0x31323335),
        packet(5, mac=CLAIMANT, offered=ADDRESS, xid=0x31323335, extra=EXTRA),
    )
    return first, second


def expiry_capture(frames, *, split_after_four=False):
    data = bytearray(pcap(*frames))
    offset = 24
    for i, frame in enumerate(frames):
        if split_after_four and i >= 4:
            struct.pack_into("<I", data, offset, 31)
        offset += 16 + len(frame)
    return inspect_ethernet_dhcp_pcap(bytes(data))


def expiry_scalars(*, reclaimed=False):
    wanted = int(ipaddress.IPv4Address(ADDRESS))
    mask = int(ipaddress.IPv4Address("255.255.255.0"))
    values = {}
    for phase in ("before", "ownerBound", "expired", "after"):
        for host in ("client", "challenger"):
            assigned = ((phase == "ownerBound" and host == "client") or
                        (phase == "after" and host == "challenger" and reclaimed))
            key = "dhcpExpiry." + phase + "." + host + "."
            values[key + "unassigned"] = 0 if assigned else 1
            values[key + "address"] = wanted if assigned else 0
            values[key + "netmask"] = mask if assigned else 0xFFFFFFFF
    assert set(values) == KEYS
    return values


def evidence():
    first, second = native_like_frames()
    return (
        expiry_capture(first + second[:1], split_after_four=True),
        expiry_capture(first + second, split_after_four=True),
        # Native EthernetSwitch floods DHCP broadcast frames: BOTH host
        # NIC PCAPs contain the entire server-side DHCP transaction.
        expiry_capture(first + second[:1], split_after_four=True),
        expiry_capture(first + second, split_after_four=True),
        expiry_capture(first + second[:1], split_after_four=True),
        expiry_capture(first + second, split_after_four=True),
        expiry_scalars(),
        expiry_scalars(reclaimed=True),
    )


class ExpiredLeaseSourceOnlyTests(unittest.TestCase):
    def verify(self, *args):
        return verify_native_dhcp_expired_lease_reclamation(*(args or evidence()))

    def test_strict_one_slot_native_predicate_and_limits(self):
        value = self.verify()
        self.assertEqual(value["poolCapacity"], 1)
        self.assertEqual(value["ownerNativeIpv4AfterExpiry"], "UNASSIGNED")
        self.assertEqual(value["upstreamNextHostIpv4"], "UNASSIGNED")
        self.assertEqual(value["researchNextHostIpv4"], ADDRESS)
        self.assertFalse(value["normalClientT1T2AndRebindingProven"])
        self.assertFalse(value["serverReleaseOrActualProductionExpirySafetyProven"])
        self.assertFalse(value["productBindingAuthorized"])

    def test_upstream_response_is_not_expiry_starvation(self):
        x = list(evidence())
        x[0] = x[1]
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(*x)

    def test_guard_does_not_count_if_no_expired_reallocation(self):
        x = list(evidence())
        x[1] = x[0]
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(*x)

    def test_client_did_not_unbind_after_native_expiry(self):
        x = list(evidence())
        x[7]["dhcpExpiry.expired.client.address"] = int(ipaddress.IPv4Address(ADDRESS))
        with self.assertRaisesRegex(ValueError, "IPv4 interface"):
            self.verify(*x)

    def test_original_challenger_cannot_be_bound(self):
        x = list(evidence())
        x[6] = expiry_scalars(reclaimed=True)
        with self.assertRaisesRegex(ValueError, "IPv4 interface"):
            self.verify(*x)

    def test_guard_challenger_must_be_really_bound(self):
        x = list(evidence())
        x[7] = expiry_scalars()
        with self.assertRaisesRegex(ValueError, "IPv4 interface"):
            self.verify(*x)

    def test_second_discover_must_be_after_31s(self):
        x = list(evidence())
        first, second = native_like_frames()
        x[0] = expiry_capture(first + second[:1])
        with self.assertRaisesRegex(ValueError, "baseline changed|timing"):
            self.verify(*x)

    def test_second_discover_must_not_include_requested_ip(self):
        x = list(evidence())
        x[1]["observations"][4]["requestedIPv4"] = ADDRESS
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            self.verify(*x)

    def test_corrected_ack_must_confirm_exact_pool_ip(self):
        x = list(evidence())
        x[1]["observations"][7]["yiaddr"] = "192.0.2.101"
        with self.assertRaisesRegex(ValueError, "allocate expired"):
            self.verify(*x)

    def test_owner_native_lease_must_be_30s(self):
        x = list(evidence())
        for s in (x[0], x[1]):
            s["observations"][3]["leaseSeconds"] = 29
        with self.assertRaisesRegex(ValueError, "initial DORA"):
            self.verify(*x)

    def test_owner_lease_t1_t2_fields_required(self):
        x = list(evidence())
        for s in (x[0], x[1]):
            s["observations"][3]["rebindSeconds"] = 27
        with self.assertRaisesRegex(ValueError, "initial DORA"):
            self.verify(*x)

    def test_only_one_physical_client_mac_not_enough(self):
        x = list(evidence())
        x[0]["observations"][4]["clientMac"] = x[0]["observations"][0]["clientMac"]
        with self.assertRaises(ValueError):
            self.verify(*x)

    def test_challenger_raw_recorder_must_match_server(self):
        x = list(evidence())
        x[5] = x[4]
        with self.assertRaisesRegex(ValueError, "recorders disagree"):
            self.verify(*x)

    def test_native_wire_checksum_is_required(self):
        x = list(evidence())
        x[1]["observations"][5]["udpChecksumStatus"] = "NOT_PRESENT_IPV4_OPTIONAL"
        with self.assertRaisesRegex(ValueError, "checksums"):
            self.verify(*x)

    def test_parser_refuses_missing_duplicate_or_wrong_module_scalars(self):
        scalars = expiry_scalars()
        source = "".join(
            f"scalar {NETWORK}.dhcpExpiryAddressProbe {k} {v}\n"
            for k, v in scalars.items()).encode()
        self.assertEqual(parse_expiry_native_scalars(source, network=NETWORK),
                         dict(sorted(scalars.items())))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            parse_expiry_native_scalars(source.splitlines(keepends=True)[0], network=NETWORK)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            parse_expiry_native_scalars(source + source, network=NETWORK)
        with self.assertRaisesRegex(ValueError, "wrong native module"):
            parse_expiry_native_scalars(
                source.replace(b".dhcpExpiryAddressProbe", b".pretend"),
                network=NETWORK)

    def test_native_fixed_fixture_compiles_with_both_research_server_modes(self):
        doc = native_dhcp_expiry_document()
        validated = validate_document(doc, INV)
        model = compile_document(validated, INV)
        _check_fixture(validated, model)
        self.assertEqual(doc["simTimeLimit"], "33s")
        self.assertIn("dhcpExpiryAddressProbe: DhcpExpiryAddressProbe",
                      expiry_source_ned(model.ned_source))
        for corrected in (False, True):
            with self.subTest(corrected=corrected):
                ini = expiry_capture_ini(model.ini_source, reclaim=corrected)
                self.assertEqual(ini.count("recordPcap = true"), 3)
                self.assertIn("sim.observers.LeaseHoldOwnerDhcpClient", ini)
                self.assertIn(
                    "sim.observers.LeaseReclaimDhcpServer" if corrected
                    else '*.server.app[0].typename = "DhcpServer"', ini)
                self.assertIn('*.challenger.app[0].typename = "DhcpClient"', ini)
                with self.assertRaises(ValueError):
                    expiry_capture_ini(ini, reclaim=corrected)

    def test_invalid_nonboolean_variant_is_not_a_valid_control(self):
        doc = compile_document(validate_document(
            native_dhcp_expiry_document(), INV), INV)
        with self.assertRaisesRegex(ValueError, "exact bool"):
            expiry_capture_ini(doc.ini_source, reclaim=1)


if __name__ == "__main__":
    unittest.main()
