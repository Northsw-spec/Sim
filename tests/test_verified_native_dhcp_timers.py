"""Adversarial SOURCE-ONLY oracle tests. Not native T1/T2 evidence."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import struct
import unittest

from sim.compiler import compile_document
from sim.domain import validate_document
from sim.pcap_dhcp import inspect_ethernet_dhcp_pcap
from sim.verified_native_dhcp_timers import (
    ADDRESS, KEYS, parse_native_dhcp_timer_scalars, verify_native_dhcp_t1_t2,
)
from tools.run_native_dhcp_timers_probe import (
    _check_fixture, timers_capture_ini, timers_source_ned,
)
from tools.typed_v3_dhcp_timers_fixture import native_dhcp_timers_document
from test_pcap_dhcp import packet, pcap

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
NETWORK = "SimNetwork_nativeproof"
OWNER = bytes.fromhex("02aabbccddee")
OPT_TIMERS = (b"\x3a\x04" + (15).to_bytes(4, "big")
              + b"\x3b\x04" + (26).to_bytes(4, "big"))


def initial_and_timers():
    first = (
        packet(1, mac=OWNER),
        packet(2, mac=OWNER, offered=ADDRESS, extra=OPT_TIMERS),
        packet(3, mac=OWNER, xid=0xA1B2C3D5),
        packet(5, mac=OWNER, xid=0xA1B2C3D5,
               offered=ADDRESS, extra=OPT_TIMERS),
    )
    renew = packet(
        3, mac=OWNER, xid=0x31323334,
        ciaddr=ADDRESS, requested=None, with_server_id=False,
        src_ip=ADDRESS, dst_ip="192.0.2.1")
    renewed_ack = packet(
        5, mac=OWNER, xid=0x31323334,
        ciaddr=ADDRESS, offered=ADDRESS, extra=OPT_TIMERS,
        dst_ip=ADDRESS)
    rebind = packet(
        3, mac=OWNER, xid=0x31323335,
        ciaddr=ADDRESS, requested=None, with_server_id=False,
        src_ip=ADDRESS, dst_ip="255.255.255.255")
    return first, renew, renewed_ack, rebind


def sample_capture(frames, *, after_four=None, six_seconds=15):
    data = bytearray(pcap(*frames))
    offset = 24
    for i, frame in enumerate(frames):
        if i >= 4:
            struct.pack_into("<I", data, offset, 15 if i == 4 else six_seconds)
        offset += 16 + len(frame)
    return inspect_ethernet_dhcp_pcap(bytes(data))


def timer_scalars():
    numeric = int(ipaddress.IPv4Address(ADDRESS))
    mask = int(ipaddress.IPv4Address("255.255.255.0"))
    values = {}
    for phase in ("before", "ownerBound", "t1", "t2"):
        for host in ("client", "challenger"):
            assigned = phase != "before" and host == "client"
            root = "dhcpTimers." + phase + "." + host + "."
            values[root + "unassigned"] = 0 if assigned else 1
            values[root + "address"] = numeric if assigned else 0
            values[root + "netmask"] = mask if assigned else 0xFFFFFFFF
    assert set(values) == KEYS
    return values


def evidence():
    first, renew, ack, rebind = initial_and_timers()
    pos = first + (renew, ack)
    neg = first + (renew, rebind)
    return (
        sample_capture(pos), sample_capture(neg, six_seconds=26),
        sample_capture(pos), sample_capture(neg, six_seconds=26),
        sample_capture(first),
        sample_capture(first + (rebind,), six_seconds=26),
        timer_scalars(), timer_scalars(),
    )


class NativeDhcpTimerOracleTests(unittest.TestCase):
    def verify(self, *args):
        return verify_native_dhcp_t1_t2(*(args or evidence()))

    def test_strict_original_client_positive_and_negative(self):
        outcome = self.verify()
        self.assertEqual(outcome["status"],
                         "UNMODIFIED_NATIVE_INET_CLIENT_T1_RENEW_ACK_AND_T2_UNANSWERED_REQUEST_VERIFIED")
        self.assertEqual(outcome["t1Seconds"], 15)
        self.assertEqual(outcome["t2Seconds"], 26)
        self.assertTrue(outcome["t2AfterLostAckBroadcast"])
        self.assertFalse(outcome["normalT2AcknowledgementProven"])
        self.assertFalse(outcome["fullRfc2131ComplianceProven"])
        self.assertFalse(outcome["productBindingAuthorized"])

    def test_t1_requires_unicast_to_server(self):
        x = list(evidence())
        x[0]["observations"][4]["destinationIPv4"] = "255.255.255.255"
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            self.verify(*x)

    def test_t1_request_has_real_ciaddr(self):
        x = list(evidence())
        for data in x[:2]:
            data["observations"][4]["ciaddr"] = "0.0.0.0"
        with self.assertRaisesRegex(ValueError, "T1 unicast"):
            self.verify(*x)

    def test_negative_requires_t2_broadcast(self):
        x = list(evidence())
        x[1]["observations"][5]["destinationIPv4"] = "192.0.2.1"
        with self.assertRaisesRegex(ValueError, "T2 broadcast"):
            self.verify(*x)

    def test_negative_cannot_contain_t2_ack(self):
        x = list(evidence())
        x[1]["observations"][5]["messageType"] = "ack"
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(*x)

    def test_positive_requires_real_t1_ack(self):
        x = list(evidence())
        x[0]["observations"][5]["messageType"] = "request"
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(*x)

    def test_initial_timer_options_must_be_exact(self):
        x = list(evidence())
        for case in x[:2]:
            case["observations"][3]["renewSeconds"] = 14
        with self.assertRaisesRegex(ValueError, "initial native DHCP DORA"):
            self.verify(*x)

    def test_initial_offer_ack_must_lease_correct_ip(self):
        x = list(evidence())
        for case in x[:2]:
            case["observations"][1]["yiaddr"] = "192.0.2.102"
        with self.assertRaisesRegex(ValueError, "initial native DHCP DORA"):
            self.verify(*x)

    def test_wrong_t1_time_rejected(self):
        x = list(evidence())
        first, renew, ack, _ = initial_and_timers()
        x[0] = sample_capture(first + (renew, ack), six_seconds=15)
        x[0]["observations"][4]["timeSeconds"] = "3.000000000"
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            self.verify(*x)

    def test_wrong_t2_time_rejected(self):
        x = list(evidence())
        x[1]["observations"][5]["timeSeconds"] = "18.000000000"
        with self.assertRaisesRegex(ValueError, "T2 broadcast"):
            self.verify(*x)

    def test_dormant_challenger_must_not_generate_dhcp(self):
        x = list(evidence())
        x[5] = x[3]
        with self.assertRaisesRegex(ValueError, "visibility mismatch"):
            self.verify(*x)

    def test_unicast_not_seen_on_dormant_nic(self):
        x = list(evidence())
        x[4] = x[2]
        with self.assertRaisesRegex(ValueError, "visibility mismatch"):
            self.verify(*x)

    def test_owner_native_ipv4_must_be_bound_at_t1(self):
        x = list(evidence())
        x[6]["dhcpTimers.t1.client.address"] = 0
        with self.assertRaisesRegex(ValueError, "IPv4 interface"):
            self.verify(*x)

    def test_owner_native_ipv4_must_be_bound_at_t2(self):
        x = list(evidence())
        x[7]["dhcpTimers.t2.client.address"] = 0
        with self.assertRaisesRegex(ValueError, "IPv4 interface"):
            self.verify(*x)

    def test_bad_native_wire_checksum_rejected(self):
        x = list(evidence())
        x[0]["observations"][5]["ipv4ChecksumValid"] = False
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.verify(*x)

    def test_parser_missing_duplicate_or_wrong_module_scalars(self):
        values = timer_scalars()
        raw = "".join(
            f"scalar {NETWORK}.dhcpTimerAddressProbe {k} {v}\n"
            for k, v in values.items()).encode()
        self.assertEqual(parse_native_dhcp_timer_scalars(raw, network=NETWORK),
                         dict(sorted(values.items())))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            parse_native_dhcp_timer_scalars(raw.splitlines(keepends=True)[0], network=NETWORK)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            parse_native_dhcp_timer_scalars(raw + raw, network=NETWORK)
        with self.assertRaisesRegex(ValueError, "wrong probe"):
            parse_native_dhcp_timer_scalars(
                raw.replace(b".dhcpTimerAddressProbe", b".pretend"),
                network=NETWORK)

    def test_source_has_only_original_client_and_fixed_native_graph(self):
        doc = validate_document(native_dhcp_timers_document(), INV)
        model = compile_document(doc, INV)
        _check_fixture(doc, model)
        self.assertEqual(doc["simTimeLimit"], "28s")
        self.assertIn("dhcpTimerAddressProbe: DhcpTimerAddressProbe",
                      timers_source_ned(model.ned_source))
        for dropped in (False, True):
            with self.subTest(dropped=dropped):
                ini = timers_capture_ini(model.ini_source, blackhole=dropped)
                self.assertEqual(ini.count("recordPcap = true"), 3)
                self.assertIn('*.client.app[0].typename = "DhcpClient"', ini)
                self.assertIn('*.challenger.app[0].typename = "DhcpClient"', ini)
                self.assertIn(
                    "sim.observers.DhcpRenewalBlackholeServer" if dropped
                    else '*.server.app[0].typename = "DhcpServer"', ini)
                self.assertNotIn("LeaseHoldOwnerDhcpClient", ini)
                with self.assertRaises(ValueError):
                    timers_capture_ini(ini, blackhole=dropped)

    def test_invalid_nonboolean_variant_rejected(self):
        doc = compile_document(validate_document(
            native_dhcp_timers_document(), INV), INV)
        with self.assertRaisesRegex(ValueError, "exact bool"):
            timers_capture_ini(doc.ini_source, blackhole="yes")


if __name__ == "__main__":
    unittest.main()
