"""Adversarial SOURCE-ONLY checks, not a native lease ownership proof."""
from __future__ import annotations

import ipaddress
import unittest

from sim.pcap_dhcp import inspect_ethernet_dhcp_pcap
from sim.verified_native_dhcp_ownership import (
    FORGED_REBOOT_XID, verify_native_dhcp_cross_mac_reboot_guard,
)
from sim.verified_native_dhcp_occupied import ADDRESS, FORGED_MAC
from test_pcap_dhcp import packet, pcap
from test_verified_native_dhcp_pool import scalar

FORGED_BYTES = bytes.fromhex(FORGED_MAC.replace(":", ""))


def original() -> dict:
    return inspect_ethernet_dhcp_pcap(pcap(
        packet(1),
        packet(2, offered=ADDRESS),
        packet(3, requested=ADDRESS, xid=0xA1B2C3D5),
        packet(5, offered=ADDRESS, xid=0xA1B2C3D5),
        packet(3, requested=ADDRESS, xid=FORGED_REBOOT_XID,
               mac=FORGED_BYTES, with_server_id=False),
        packet(5, offered=ADDRESS, xid=FORGED_REBOOT_XID),
    ))


def guarded() -> dict:
    return inspect_ethernet_dhcp_pcap(pcap(
        packet(1),
        packet(2, offered=ADDRESS),
        packet(3, requested=ADDRESS, xid=0xA1B2C3D5),
        packet(5, offered=ADDRESS, xid=0xA1B2C3D5),
        packet(3, requested=ADDRESS, xid=FORGED_REBOOT_XID,
               mac=FORGED_BYTES, with_server_id=False),
    ))


class CrossMacRebootNegativeTests(unittest.TestCase):
    def verify(self, pos=None, neg=None, ip_pos=None, ip_neg=None):
        return verify_native_dhcp_cross_mac_reboot_guard(
            original() if pos is None else pos,
            guarded() if neg is None else neg,
            scalar(ADDRESS) if ip_pos is None else ip_pos,
            scalar(ADDRESS) if ip_neg is None else ip_neg,
        )

    def test_exact_native_predicate_and_explicit_limitations(self):
        actual = self.verify()
        self.assertTrue(actual["upstreamIncorrectlyAcknowledgedForgedRequest"])
        self.assertFalse(actual["guardedAcknowledgedForgedRequest"])
        self.assertFalse(actual["secondPhysicalClientBoundProven"])
        self.assertFalse(actual["macSpoofingDefendedProven"])
        self.assertFalse(actual["leaseOwnershipAuthenticationProven"])
        self.assertFalse(actual["productBindingAuthorized"])

    def test_missing_unauthorized_ack_cannot_prove_upstream_bug(self):
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(pos=guarded())

    def test_guard_answering_forbidden_request_fails(self):
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(neg=original())

    def test_request_requires_other_mac(self):
        wrong = original()
        wrong["observations"][4]["clientMac"] = wrong["observations"][0]["clientMac"]
        with self.assertRaises(ValueError):
            self.verify(pos=wrong)

    def test_init_reboot_request_must_have_no_server_identifier(self):
        wrong = original()
        wrong["observations"][4]["serverIdentifier"] = "192.0.2.1"
        # Cross-run identity comparison rejects changed decoded fields
        # before the scenario-level unauthorized-ACK assertion.
        with self.assertRaisesRegex(ValueError, "changed across controls"):
            self.verify(pos=wrong)

    def test_initial_owner_must_have_genuine_ack(self):
        wrong = original()
        wrong["observations"][3]["yiaddr"] = "192.0.2.101"
        # The original ACK must first agree byte-for-byte with the guard
        # control; the mutated decoded field breaks that invariant.
        with self.assertRaisesRegex(ValueError, "changed across controls"):
            self.verify(pos=wrong)

    def test_upstream_ack_must_correspond_to_forged_xid(self):
        wrong = original()
        wrong["observations"][5]["xid"] = 123
        with self.assertRaisesRegex(ValueError, "unauthorized"):
            self.verify(pos=wrong)

    def test_original_client_state_must_retain_lease(self):
        with self.assertRaisesRegex(ValueError, "client IPv4 result"):
            self.verify(ip_neg=scalar(None))

    def test_attack_must_follow_original_ack(self):
        wrong = original()
        wrong["observations"][4]["timeSeconds"] = "0.000000100"
        with self.assertRaisesRegex(ValueError, "after legitimate ACK"):
            self.verify(pos=wrong)

    def test_original_request_unchanged_under_research_guard(self):
        wrong = guarded()
        wrong["observations"][4]["requestedIPv4"] = "192.0.2.101"
        with self.assertRaisesRegex(ValueError, "changed across controls"):
            self.verify(neg=wrong)

    def test_truncated_pcap_is_rejected(self):
        partial = original()
        partial["captureComplete"] = False
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.verify(pos=partial)

    def test_checksums_are_mandatory(self):
        wrong = original()
        wrong["observations"][5]["udpChecksumStatus"] = "NOT_PRESENT_IPV4_OPTIONAL"
        with self.assertRaisesRegex(ValueError, "checksums"):
            self.verify(pos=wrong)


if __name__ == "__main__":
    unittest.main()
