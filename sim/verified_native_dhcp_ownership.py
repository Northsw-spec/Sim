"""Fail-closed, research-only native INIT-REBOOT lease owner check.

This evidence is packet-observation of a forged BOOTP chaddr, not proof
of a second host, L2 source identity or cryptographic DHCP authentication.
"""
from __future__ import annotations

from decimal import Decimal
from typing import Any, Mapping

from sim.verified_native_dhcp_pool import _observations, _check_native_ip_state
from sim.verified_native_dhcp_occupied import ADDRESS, FORGED_MAC

FORGED_REBOOT_XID = 0x61C0111E
UNPATCHED_STAGES = ("discover", "offer", "request", "ack", "request", "ack")
PATCHED_STAGES = UNPATCHED_STAGES[:-1]


def verify_native_dhcp_cross_mac_reboot_guard(
    original_capture: Mapping[str, Any],
    guarded_capture: Mapping[str, Any],
    original_scalars: Mapping[str, int],
    guarded_scalars: Mapping[str, int],
) -> dict[str, Any]:
    original = _observations(original_capture, label="upstream reboot")
    guarded = _observations(guarded_capture, label="guarded reboot")
    if (tuple(p.get("messageType") for p in original) != UNPATCHED_STAGES
            or tuple(p.get("messageType") for p in guarded) != PATCHED_STAGES):
        raise ValueError("cross-MAC INIT-REBOOT native packet sequence mismatch")
    for idx in range(5):
        a, b = original[idx], guarded[idx]
        # Compare *decoded* fields in addition to raw packet digest.
        # A caller must not mutate structured data while reusing its old SHA.
        fields = (
            "dhcpPayloadSha256", "clientMac", "xid", "messageType",
            "requestedIPv4", "ciaddr", "yiaddr", "serverIdentifier",
            "ipv4ChecksumValid", "udpChecksumStatus",
        )
        if any(a.get(field) != b.get(field) for field in fields):
            raise ValueError("cross-MAC INIT-REBOOT source request changed across controls")
    legit = original[:4]
    owner = legit[0].get("clientMac")
    if (not isinstance(owner, str) or owner == FORGED_MAC
            or any(packet.get("clientMac") != owner for packet in legit)
            or legit[0].get("requestedIPv4") is not None
            or legit[1].get("yiaddr") != ADDRESS
            or legit[2].get("requestedIPv4") != ADDRESS
            or legit[3].get("yiaddr") != ADDRESS
            or legit[0].get("xid") != legit[1].get("xid")
            or legit[2].get("xid") != legit[3].get("xid")
            or legit[3].get("leaseSeconds") != 30
            or legit[3].get("subnetMask") != "255.255.255.0"):
        raise ValueError("cross-MAC INIT-REBOOT initial lease owner not established")
    spoof = original[4]
    wrong_ack = original[5]
    if (spoof.get("clientMac") != FORGED_MAC
            or spoof.get("xid") != FORGED_REBOOT_XID
            or spoof.get("requestedIPv4") != ADDRESS
            or spoof.get("ciaddr") != "0.0.0.0"
            or spoof.get("serverIdentifier") is not None
            or wrong_ack.get("xid") != FORGED_REBOOT_XID
            or wrong_ack.get("clientMac") != owner
            or wrong_ack.get("yiaddr") != ADDRESS
            or wrong_ack.get("serverIdentifier") != "192.0.2.1"):
        raise ValueError("upstream server unauthorized INIT-REBOOT ACK unproven")
    for name, packets in (("upstream", original), ("guarded", guarded)):
        timestamps = [Decimal(str(packet["timeSeconds"])) for packet in packets]
        if timestamps != sorted(timestamps) or timestamps[4] <= timestamps[3]:
            raise ValueError(name + ": native INIT-REBOOT not after legitimate ACK")
        if any(packet.get("ipv4ChecksumValid") is not True
               or packet.get("udpChecksumStatus") != "VALID" for packet in packets):
            raise ValueError(name + ": INIT-REBOOT packet checksums missing")
    _check_native_ip_state(original_scalars, expected=ADDRESS, label="upstream reboot")
    _check_native_ip_state(guarded_scalars, expected=ADDRESS, label="guarded reboot")
    return {
        "status": "NATIVE_DHCP_CROSS_MAC_INIT_REBOOT_ACK_AND_GUARD_REJECTION_VERIFIED",
        "originalClientMac": owner,
        "forgedBootpMac": FORGED_MAC,
        "requestedAlreadyLeasedIpv4": ADDRESS,
        "upstreamIncorrectlyAcknowledgedForgedRequest": True,
        "guardedAcknowledgedForgedRequest": False,
        "originalClientIpv4StateStillLeased": True,
        "secondPhysicalClientBoundProven": False,
        "macSpoofingDefendedProven": False,
        "leaseOwnershipAuthenticationProven": False,
        "productBindingAuthorized": False,
        "fullRfc2131ComplianceProven": False,
    }
