"""Adversarial SOURCE-ONLY ciaddr lease-negative tests, never native proof."""
from __future__ import annotations

import unittest

from sim.pcap_dhcp import inspect_ethernet_dhcp_pcap
from sim.verified_native_dhcp_ciaddr import (
    FORGED_CIADDR_XID, verify_native_dhcp_cross_mac_ciaddr_guard,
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
        packet(5, offered=ADDRESS, ciaddr=ADDRESS, xid=0xA1B2C3D5),
        packet(3, requested=None, ciaddr=ADDRESS,
               xid=FORGED_CIADDR_XID, mac=FORGED_BYTES,
               with_server_id=False),
        packet(5, offered=ADDRESS, ciaddr=ADDRESS, dst_ip=ADDRESS,
               xid=FORGED_CIADDR_XID),
    ))


def guarded() -> dict:
    return inspect_ethernet_dhcp_pcap(pcap(
        packet(1),
        packet(2, offered=ADDRESS),
        packet(3, requested=ADDRESS, xid=0xA1B2C3D5),
        packet(5, offered=ADDRESS, ciaddr=ADDRESS, xid=0xA1B2C3D5),
        packet(3, requested=None, ciaddr=ADDRESS,
               xid=FORGED_CIADDR_XID, mac=FORGED_BYTES,
               with_server_id=False),
    ))


class CiaddrOwnerNativeOracleTests(unittest.TestCase):
    def verify(self, pos=None, neg=None, ip_pos=None, ip_neg=None):
        return verify_native_dhcp_cross_mac_ciaddr_guard(
            original() if pos is None else pos,
            guarded() if neg is None else neg,
            scalar(ADDRESS) if ip_pos is None else ip_pos,
            scalar(ADDRESS) if ip_neg is None else ip_neg,
        )

    def test_exact_contradiction_and_proof_limitations(self):
        outcome = self.verify()
        self.assertTrue(outcome["upstreamIncorrectlyAcknowledgedForgedCiaddr"])
        self.assertFalse(outcome["guardedAcknowledgedForgedCiaddr"])
        self.assertTrue(outcome["nativeFirstClientIpv4AddressPreserved"])
        self.assertFalse(outcome["secondPhysicalClientBoundProven"])
        self.assertFalse(outcome["realT1T2RenewalTimingProven"])
        self.assertFalse(outcome["macSpoofingDefendedProven"])
        self.assertFalse(outcome["leaseOwnershipAuthenticationProven"])
        self.assertFalse(outcome["productBindingAuthorized"])

    def test_original_must_send_forbidden_ciaddr_ack(self):
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(pos=guarded())

    def test_guard_cannot_ack_forbidden_ciaddr(self):
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.verify(neg=original())

    def test_ciaddr_must_be_original_lease(self):
        bad = original()
        bad["observations"][4]["ciaddr"] = "192.0.2.101"
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            self.verify(pos=bad)

    def test_option_50_cannot_substitute_ciaddr(self):
        bad = original()
        bad["observations"][4]["requestedIPv4"] = ADDRESS
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            self.verify(pos=bad)

    def test_server_identifier_must_be_absent(self):
        bad = guarded()
        bad["observations"][4]["serverIdentifier"] = "192.0.2.1"
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            self.verify(neg=bad)

    def test_other_client_identity_required(self):
        bad = original()
        bad["observations"][4]["clientMac"] = bad["observations"][0]["clientMac"]
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            self.verify(pos=bad)

    def test_wrong_ack_must_unicast_to_bound_ipv4(self):
        bad = original()
        bad["observations"][5]["destinationIPv4"] = "255.255.255.255"
        with self.assertRaisesRegex(ValueError, "unauthorized"):
            self.verify(pos=bad)

    def test_wrong_ack_must_match_attack_xid(self):
        bad = original()
        bad["observations"][5]["xid"] = 777
        with self.assertRaisesRegex(ValueError, "unauthorized"):
            self.verify(pos=bad)

    def test_first_lease_must_be_real(self):
        bad = original()
        bad["observations"][1]["yiaddr"] = "192.0.2.101"
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            self.verify(pos=bad)

    def test_forgery_cannot_precede_first_native_ack(self):
        bad = original()
        bad["observations"][4]["timeSeconds"] = "0.000000100"
        with self.assertRaisesRegex(ValueError, "after original ACK"):
            self.verify(pos=bad)

    def test_checksum_missing_invalidates_native_proof(self):
        bad = original()
        bad["observations"][5]["udpChecksumStatus"] = "NOT_PRESENT_IPV4_OPTIONAL"
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.verify(pos=bad)

    def test_decode_tamper_with_original_sha_is_rejected(self):
        bad = guarded()
        bad["observations"][4]["sourceUdpPort"] = 67
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            self.verify(neg=bad)

    def test_first_client_must_stay_bound(self):
        with self.assertRaisesRegex(ValueError, "client IPv4 result"):
            self.verify(ip_neg=scalar(None))

    def test_incomplete_capture_is_rejected(self):
        bad = original()
        bad["captureComplete"] = False
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.verify(pos=bad)


if __name__ == "__main__":
    unittest.main()
