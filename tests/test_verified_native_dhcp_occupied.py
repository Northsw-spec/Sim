"""Adversarial SOURCE-ONLY collision cases; engine proof requires raw native PCAP."""
from __future__ import annotations

import ipaddress
import unittest

from sim.pcap_dhcp import inspect_ethernet_dhcp_pcap
from sim.verified_native_dhcp_occupied import (
    ADDRESS, FORGED_MAC, FORGED_XID,
    verify_native_dhcp_occupied_address_guard,
)
from test_pcap_dhcp import packet, pcap
from test_verified_native_dhcp_pool import scalar

FORGED_BYTES = bytes.fromhex(FORGED_MAC.replace(":", ""))
OPTION_50 = b"\x32\x04" + ipaddress.IPv4Address(ADDRESS).packed


def frames():
    first = (
        packet(1),
        packet(2, offered=ADDRESS),
        packet(3, requested=ADDRESS, xid=0xA1B2C3D5),
        packet(5, offered=ADDRESS, xid=0xA1B2C3D5),
    )
    second = packet(1, xid=FORGED_XID, mac=FORGED_BYTES, extra=OPTION_50)
    duplicate = packet(2, xid=FORGED_XID, mac=FORGED_BYTES, offered=ADDRESS)
    return first, second, duplicate


def originals():
    first, second, duplicate = frames()
    return inspect_ethernet_dhcp_pcap(pcap(*first, second, duplicate))


def protected():
    first, second, _ = frames()
    return inspect_ethernet_dhcp_pcap(pcap(*first, second))


class OccupiedLeaseNativeOracleTests(unittest.TestCase):
    def verify(self, original=None, guarded=None, first_ip=None, protected_ip=None):
        return verify_native_dhcp_occupied_address_guard(
            originals() if original is None else original,
            protected() if guarded is None else guarded,
            scalar(ADDRESS) if first_ip is None else first_ip,
            scalar(ADDRESS) if protected_ip is None else protected_ip,
        )

    def test_exact_collision_offer_and_no_offer_against_distinct_identity(self):
        outcome = self.verify()
        self.assertTrue(outcome["originalOfferedSameIpToSecondIdentity"])
        self.assertFalse(outcome["protectedOfferedSameIpToSecondIdentity"])
        self.assertEqual(outcome["firstClientAddress"], ADDRESS)
        self.assertEqual(outcome["secondDhcpIdentityMac"], FORGED_MAC)
        self.assertFalse(outcome["secondPhysicalClientAddressBoundProven"])
        self.assertFalse(outcome["sourceProductDhcpAdapterAuthorized"])

    def test_original_does_not_count_if_it_never_offers_collision(self):
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(original=protected())

    def test_guard_does_not_count_if_it_still_offers_collision(self):
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(guarded=originals())

    def test_attack_must_follow_original_ack(self):
        bad = originals()
        bad["observations"][4]["timeSeconds"] = "0.000000100"
        with self.assertRaisesRegex(ValueError, "after original ACK"):
            self.verify(original=bad)

    def test_original_ip_must_be_owned_by_client_one(self):
        with self.assertRaisesRegex(ValueError, "client IPv4 result"):
            self.verify(first_ip=scalar(None))

    def test_protected_ip_must_remain_with_client_one(self):
        with self.assertRaisesRegex(ValueError, "client IPv4 result"):
            self.verify(protected_ip=scalar(None))

    def test_second_discover_identity_must_be_different(self):
        bad = originals()
        bad["observations"][4]["clientMac"] = bad["observations"][0]["clientMac"]
        with self.assertRaises(ValueError):
            self.verify(original=bad)

    def test_second_requested_ipv4_must_be_occupied_one(self):
        bad = originals()
        bad["observations"][4]["requestedIPv4"] = "192.0.2.101"
        # The cross-run decoded-field equality check runs before the
        # scenario-specific assertion, and must fail closed.
        with self.assertRaisesRegex(ValueError, "changed baseline"):
            self.verify(original=bad)

    def test_initial_ack_must_really_confirm_first_lease(self):
        bad = originals()
        bad["observations"][3]["yiaddr"] = "192.0.2.101"
        # Mutated original ACK with its old SHA must first fail the cross-run
        # identity check, before checking lease-specific semantics.
        with self.assertRaisesRegex(ValueError, "changed baseline"):
            self.verify(original=bad)

    def test_native_attack_must_be_identical_across_original_and_guard(self):
        bad = protected()
        bad["observations"][4]["xid"] = 0xDEADBEEF
        with self.assertRaises(ValueError):
            self.verify(guarded=bad)

    def test_mutated_guarded_decoded_ip_with_old_sha_is_rejected(self):
        bad = protected()
        bad["observations"][4]["requestedIPv4"] = "192.0.2.101"
        # Keeping an old packet digest does not authorize mismatched
        # decoded DHCP fields in a replayed native observation.
        with self.assertRaisesRegex(ValueError, "changed baseline"):
            self.verify(guarded=bad)

    def test_bad_original_checksum_is_rejected_by_real_decoder(self):
        first, second, duplicate = frames()
        with self.assertRaisesRegex(ValueError, "checksum"):
            inspect_ethernet_dhcp_pcap(pcap(*first, second, duplicate[:-1] + b"\x00"))

    def test_truncated_pcap_is_not_complete_native_evidence(self):
        first, second, duplicate = frames()
        bad = inspect_ethernet_dhcp_pcap(
            pcap(*first, second, duplicate, truncated=True))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.verify(original=bad)


if __name__ == "__main__":
    unittest.main()
