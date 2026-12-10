"""Native, fail-closed ciaddr (renew/rebind-shaped) cross-MAC negative.

The pinned source branch accepts DHCPREQUEST with nonzero ciaddr and
omitted server identifier without verifying the lease owner. The native
control captures a forged BOOTP identity from the same *physical* host,
not actual T1/T2 progression, two hosts or DHCP authentication.
"""
from __future__ import annotations

from decimal import Decimal
from typing import Any, Mapping

from sim.verified_native_dhcp_pool import _observations, _check_native_ip_state
from sim.verified_native_dhcp_occupied import ADDRESS, FORGED_MAC

FORGED_CIADDR_XID = 0x61C0111F
ORIGINAL_SEQUENCE = ("discover", "offer", "request", "ack", "request", "ack")
GUARDED_SEQUENCE = ORIGINAL_SEQUENCE[:-1]
SERVER_IP = "192.0.2.1"
MASK = "255.255.255.0"
BROADCAST = "255.255.255.255"
FIELDS_TO_COMPARE = (
    "messageType", "xid", "clientMac", "requestedIPv4", "ciaddr",
    "yiaddr", "giaddr", "serverIdentifier", "leaseSeconds",
    "subnetMask", "sourceIPv4", "destinationIPv4",
    "sourceUdpPort", "destinationUdpPort", "ethernetSourceMac",
    "ethernetDestinationMac", "dhcpPayloadSha256",
    "ipv4ChecksumValid", "udpChecksumStatus", "vlanIds",
)


def verify_native_dhcp_cross_mac_ciaddr_guard(
    original_capture: Mapping[str, Any],
    guarded_capture: Mapping[str, Any],
    original_scalars: Mapping[str, int],
    guarded_scalars: Mapping[str, int],
) -> dict[str, Any]:
    original = _observations(original_capture, label="upstream ciaddr")
    guarded = _observations(guarded_capture, label="guarded ciaddr")
    if (tuple(item.get("messageType") for item in original) != ORIGINAL_SEQUENCE
            or tuple(item.get("messageType") for item in guarded) != GUARDED_SEQUENCE):
        raise ValueError("cross-MAC ciaddr native sequence mismatch")
    for idx in range(len(guarded)):
        upstream, protected = original[idx], guarded[idx]
        # SHA alone is insufficient if decoded fields are tampered with.
        if any(upstream.get(field) != protected.get(field)
               for field in FIELDS_TO_COMPARE):
            raise ValueError("cross-MAC ciaddr upstream/guarded native baseline changed")
    first = original[:4]
    owner = first[0].get("clientMac")
    if (not isinstance(owner, str) or owner == FORGED_MAC
            or any(packet.get("clientMac") != owner for packet in first)
            or first[0].get("requestedIPv4") is not None
            or first[1].get("yiaddr") != ADDRESS
            or first[2].get("requestedIPv4") != ADDRESS
            or first[3].get("yiaddr") != ADDRESS
            or first[0].get("xid") != first[1].get("xid")
            or first[2].get("xid") != first[3].get("xid")
            or first[3].get("leaseSeconds") != 30
            or first[3].get("subnetMask") != MASK
            or any(packet.get("serverIdentifier") != SERVER_IP
                   for packet in first[1:])):
        raise ValueError("cross-MAC ciaddr first native DHCP lease unproven")
    malicious_request, unauthorized_ack = original[4:]
    if (malicious_request.get("xid") != FORGED_CIADDR_XID
            or malicious_request.get("clientMac") != FORGED_MAC
            or malicious_request.get("ciaddr") != ADDRESS
            or malicious_request.get("requestedIPv4") is not None
            or malicious_request.get("serverIdentifier") is not None
            or malicious_request.get("yiaddr") != "0.0.0.0"
            or malicious_request.get("destinationIPv4") != BROADCAST
            or malicious_request.get("sourceUdpPort") != 68
            or malicious_request.get("destinationUdpPort") != 67
            or unauthorized_ack.get("xid") != FORGED_CIADDR_XID
            or unauthorized_ack.get("clientMac") != owner
            or unauthorized_ack.get("yiaddr") != ADDRESS
            or unauthorized_ack.get("ciaddr") != ADDRESS
            or unauthorized_ack.get("serverIdentifier") != SERVER_IP
            or unauthorized_ack.get("destinationIPv4") != ADDRESS
            or unauthorized_ack.get("sourceUdpPort") != 67
            or unauthorized_ack.get("destinationUdpPort") != 68):
        raise ValueError("upstream unauthorized cross-MAC ciaddr DHCPACK unproven")
    for label, obs in (("upstream", original), ("guarded", guarded)):
        timestamps = [Decimal(str(packet["timeSeconds"])) for packet in obs]
        if (timestamps != sorted(timestamps)
                or timestamps[4] <= timestamps[3]):
            raise ValueError(label + ": ciaddr attack not after original ACK")
        if any(packet.get("ipv4ChecksumValid") is not True
               or packet.get("udpChecksumStatus") != "VALID" for packet in obs):
            raise ValueError(label + ": ciaddr native packet checksum unverified")
    _check_native_ip_state(original_scalars, expected=ADDRESS,
                           label="upstream ciaddr")
    _check_native_ip_state(guarded_scalars, expected=ADDRESS,
                           label="guarded ciaddr")
    return {
        "status": "NATIVE_DHCP_CROSS_MAC_CIADDR_ACK_AND_GUARD_REJECTION_VERIFIED",
        "originalClientMac": owner,
        "forgedBootpMac": FORGED_MAC,
        "ciaddrAlreadyLeasedIpv4": ADDRESS,
        "upstreamIncorrectlyAcknowledgedForgedCiaddr": True,
        "guardedAcknowledgedForgedCiaddr": False,
        "nativeFirstClientIpv4AddressPreserved": True,
        "secondPhysicalClientBoundProven": False,
        "realT1T2RenewalTimingProven": False,
        "macSpoofingDefendedProven": False,
        "leaseOwnershipAuthenticationProven": False,
        "fullRfc2131ComplianceProven": False,
        "productBindingAuthorized": False,
    }
