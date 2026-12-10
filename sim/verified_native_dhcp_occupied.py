"""Fail-closed native PCAP proof of one occupied IPv4 offered to another MAC.

The attacker is a *second BOOTP identity* on the first physical client,
not proof of a second independently addressed physical host. Source-only
synthetic tests can falsify this predicate but do not establish native proof.
"""
from __future__ import annotations

from decimal import Decimal
from typing import Any, Mapping

from sim.verified_native_dhcp_pool import _observations, _check_native_ip_state

ADDRESS = "192.0.2.100"
FORGED_MAC = "02:11:22:33:44:55"
FORGED_XID = 0x61C0111D
ORIGINAL_SEQUENCE = ["discover", "offer", "request", "ack", "discover", "offer"]
GUARDED_SEQUENCE = ORIGINAL_SEQUENCE[:-1]


def verify_native_dhcp_occupied_address_guard(
    original_capture: Mapping[str, Any],
    guarded_capture: Mapping[str, Any],
    original_scalars: Mapping[str, int],
    guarded_scalars: Mapping[str, int],
) -> dict[str, Any]:
    original = _observations(original_capture, label="collision upstream")
    guarded = _observations(guarded_capture, label="collision protected")
    if ([p.get("messageType") for p in original] != ORIGINAL_SEQUENCE
            or [p.get("messageType") for p in guarded] != GUARDED_SEQUENCE):
        raise ValueError("occupied-address native packet sequence mismatch")
    # The first four frames are from exactly the same original client
    # exchange. No collision probe may fire before a genuine DHCP ACK.
    for index in range(5):
        old, new = original[index], guarded[index]
        # Compare decoded semantics as well as payload SHA. Source-only
        # adversarial tests may mutate a decoded field while keeping an old SHA.
        fields = (
            "dhcpPayloadSha256", "clientMac", "xid", "messageType",
            "requestedIPv4", "ciaddr", "yiaddr", "serverIdentifier",
            "ipv4ChecksumValid", "udpChecksumStatus",
        )
        if any(old.get(field) != new.get(field) for field in fields):
            raise ValueError("native occupied-address experiment changed baseline")
    first = original[:4]
    first_mac = first[0].get("clientMac")
    if (not isinstance(first_mac, str)
            or first_mac == FORGED_MAC
            or any(packet.get("clientMac") != first_mac for packet in first)
            or first[0].get("requestedIPv4") is not None
            or first[1].get("yiaddr") != ADDRESS
            or first[2].get("requestedIPv4") != ADDRESS
            or first[3].get("yiaddr") != ADDRESS
            or first[3].get("subnetMask") != "255.255.255.0"
            or first[3].get("leaseSeconds") != 30
            or first[0].get("xid") != first[1].get("xid")
            or first[2].get("xid") != first[3].get("xid")
            or any(p.get("serverIdentifier") != "192.0.2.1" for p in first[1:])):
        raise ValueError("native initial client lease was not proven")
    attack = original[4]
    forbidden_offer = original[5]
    if (attack.get("clientMac") != FORGED_MAC
            or attack.get("requestedIPv4") != ADDRESS
            or attack.get("xid") != FORGED_XID
            or attack.get("dhcpPayloadSha256") != guarded[4].get("dhcpPayloadSha256")
            or forbidden_offer.get("clientMac") != FORGED_MAC
            or forbidden_offer.get("yiaddr") != ADDRESS
            or forbidden_offer.get("xid") != FORGED_XID
            or forbidden_offer.get("serverIdentifier") != "192.0.2.1"):
        raise ValueError("native original DHCP server did not duplicate offer")
    for label, obs in (("original", original), ("guarded", guarded)):
        timestamps = [Decimal(str(p["timeSeconds"])) for p in obs]
        if timestamps != sorted(timestamps) or timestamps[4] <= timestamps[3]:
            raise ValueError(label + ": collision was not after original ACK")
        if any(p.get("ipv4ChecksumValid") is not True
               or p.get("udpChecksumStatus") != "VALID" for p in obs):
            raise ValueError(label + ": DHCP checksum integrity unproven")
    _check_native_ip_state(original_scalars, expected=ADDRESS, label="collision upstream")
    _check_native_ip_state(guarded_scalars, expected=ADDRESS, label="collision protected")
    return {
        "status": "NATIVE_DHCP_OCCUPIED_ADDRESS_OFFER_AND_GUARD_REJECTION_VERIFIED",
        "firstClientAddress": ADDRESS,
        "firstClientMac": first_mac,
        "secondDhcpIdentityMac": FORGED_MAC,
        "originalOfferedSameIpToSecondIdentity": True,
        "protectedOfferedSameIpToSecondIdentity": False,
        "clientOneNativeAddressRetained": True,
        "secondPhysicalClientAddressBoundProven": False,
        "serverLeaseOwnershipAfterOfferProven": False,
        "sourceProductDhcpAdapterAuthorized": False,
        "fullRfc2131ComplianceProven": False,
    }
