"""Adversarial SOURCE-ONLY checks; native evidence needs actual pinned PCAP/.sca."""
from __future__ import annotations

import ipaddress
import unittest

from sim.pcap_dhcp import inspect_ethernet_dhcp_pcap
from sim.verified_native_dhcp_pool import (
    POOL_START, POOL_CAPACITY, OUTSIDE_REQUEST,
    verify_native_dhcp_requested_ip_pool_guard,
)
from test_pcap_dhcp import packet, pcap

BAD_IP = ipaddress.IPv4Address(OUTSIDE_REQUEST).packed
OPT_50 = b"\x32\x04" + BAD_IP


def original() -> dict:
    return inspect_ethernet_dhcp_pcap(pcap(
        packet(1, extra=OPT_50),
        packet(2, offered=OUTSIDE_REQUEST),
        packet(3, requested=OUTSIDE_REQUEST, xid=0xA1B2C3D5),
        packet(5, offered=OUTSIDE_REQUEST, xid=0xA1B2C3D5),
    ))


def guarded() -> dict:
    return inspect_ethernet_dhcp_pcap(pcap(packet(1, extra=OPT_50)))


def scalar(address: str | None) -> dict[str, int]:
    return {
        "dhcpProbe.before.unassigned": 1,
        "dhcpProbe.before.address": 0,
        "dhcpProbe.before.netmask": 0xFFFFFFFF,
        "dhcpProbe.after.unassigned": int(address is None),
        "dhcpProbe.after.address": (
            0 if address is None else int(ipaddress.IPv4Address(address))),
        "dhcpProbe.after.netmask": (
            0xFFFFFFFF if address is None else
            int(ipaddress.IPv4Address("255.255.255.0"))),
    }


class NativeDhcpPoolAdversarialTests(unittest.TestCase):
    def verify(self, pos=None, neg=None, ip_pos=None, ip_neg=None):
        return verify_native_dhcp_requested_ip_pool_guard(
            original() if pos is None else pos,
            guarded() if neg is None else neg,
            scalar(OUTSIDE_REQUEST) if ip_pos is None else ip_pos,
            scalar(None) if ip_neg is None else ip_neg,
        )

    def test_exact_native_requested_address_outside_pool_and_guard(self):
        report = self.verify()
        self.assertEqual(report["status"],
                         "NATIVE_DHCP_OUT_OF_POOL_OFFER_AND_GUARD_REJECTION_VERIFIED")
        self.assertEqual(report["outOfPoolRequestedIPv4"], OUTSIDE_REQUEST)
        self.assertEqual(report["upstreamIncorrectlyAssigned"], OUTSIDE_REQUEST)
        self.assertEqual(report["nativeFramesOriginal"], 4)
        self.assertEqual(report["nativeFramesGuarded"], 1)
        self.assertEqual(POOL_START, "192.0.2.100")
        self.assertEqual(POOL_CAPACITY, 100)
        self.assertTrue(report["guardedClientUnassigned"])
        self.assertFalse(report["productServerBindingAuthorized"])

    def test_guard_does_not_accept_offer_in_negative_control(self):
        for bad in (
            original(),
            inspect_ethernet_dhcp_pcap(pcap(
                packet(1, extra=OPT_50),
                packet(2, offered=OUTSIDE_REQUEST))),
        ):
            with self.subTest(count=bad["dhcpFrames"]), self.assertRaisesRegex(
                    ValueError, "guarded server responded"):
                self.verify(neg=bad)

    def test_not_true_without_original_incorrect_lease(self):
        for bad in (
            inspect_ethernet_dhcp_pcap(pcap(packet(1, extra=OPT_50))),
            inspect_ethernet_dhcp_pcap(pcap(
                packet(1, extra=OPT_50),
                packet(2, offered="192.0.2.100"),
                packet(3, requested=OUTSIDE_REQUEST, xid=0xA1B2C3D5),
                packet(5, offered=OUTSIDE_REQUEST, xid=0xA1B2C3D5))),
        ):
            with self.assertRaises(ValueError):
                self.verify(pos=bad)

    def test_guard_client_must_remain_without_ip(self):
        with self.assertRaisesRegex(ValueError, "client IPv4 result"):
            self.verify(ip_neg=scalar(OUTSIDE_REQUEST))

    def test_original_client_must_really_have_wrong_ip(self):
        with self.assertRaisesRegex(ValueError, "client IPv4 result"):
            self.verify(ip_pos=scalar("192.0.2.100"))

    def test_before_dhcp_does_not_allow_preaddress(self):
        corrupt = scalar(OUTSIDE_REQUEST)
        corrupt["dhcpProbe.before.unassigned"] = 0
        with self.assertRaisesRegex(ValueError, "preaddressed"):
            self.verify(ip_pos=corrupt)

    def test_mutated_or_different_native_request_not_accepted(self):
        wrong = inspect_ethernet_dhcp_pcap(pcap(
            packet(1, extra=b"\x32\x04" + ipaddress.IPv4Address("192.0.2.201").packed)))
        with self.assertRaisesRegex(ValueError, "attack/client DHCPDISCOVER changed"):
            self.verify(neg=wrong)

    def test_wrong_transaction_pairing_must_fail(self):
        wrong = inspect_ethernet_dhcp_pcap(pcap(
            packet(1, extra=OPT_50),
            packet(2, offered=OUTSIDE_REQUEST, xid=12345678),
            packet(3, requested=OUTSIDE_REQUEST, xid=0xA1B2C3D5),
            packet(5, offered=OUTSIDE_REQUEST, xid=0xA1B2C3D5)))
        with self.assertRaisesRegex(ValueError, "pairing"):
            self.verify(pos=wrong)

    def test_truncated_original_record_disqualifies(self):
        wrong = inspect_ethernet_dhcp_pcap(pcap(
            packet(1, extra=OPT_50), truncated=True))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.verify(pos=wrong)

    def test_checksum_is_checked_before_native_claim(self):
        with self.assertRaisesRegex(ValueError, "checksum"):
            inspect_ethernet_dhcp_pcap(
                pcap(packet(1, extra=OPT_50, bad_udp=True)))

    def test_incomplete_or_bool_scalar_disqualifies(self):
        for bad in (
            {"dhcpProbe.before.address": 0},
            {**scalar(OUTSIDE_REQUEST), "dhcpProbe.after.address": True},
        ):
            with self.assertRaisesRegex(ValueError, "incomplete native IPv4 scalars"):
                self.verify(ip_pos=bad)


if __name__ == "__main__":
    unittest.main()
