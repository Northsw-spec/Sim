"""Fail-closed replay checks for native DHCP option-50 pool-range research.

The caller supplies original PCAP decodes and native .sca scalar records.
Synthetic tests never constitute engine proof. Only this narrow test pool
192.0.2.100-192.0.2.199 is claimed; lease collision/renewal remains unproven.
"""
from __future__ import annotations

from decimal import Decimal
import ipaddress
from typing import Any, Mapping

from sim.pcap_dhcp import verify_dhcp_pcap_control
from sim.verified_native_dhcp_interface_scalars import KEYS

POOL_START = "192.0.2.100"
POOL_CAPACITY = 100
OUTSIDE_REQUEST = "192.0.2.220"
SERVER_IP = "192.0.2.1"
MASK = "255.255.255.0"


def _observations(capture: Mapping[str, Any], *, label: str) -> list[dict[str, Any]]:
    if (capture.get("claim") != "CAPTURED_ETHERNET_IPV4_UDP_DHCP_BYTES_ONLY"
            or capture.get("captureComplete") is not True
            or capture.get("truncatedRecords") != 0
            or type(capture.get("dhcpFrames")) is not int
            or capture["dhcpFrames"] != len(capture.get("observations", []))):
        raise ValueError(label + ": incomplete original native PCAP")
    observations = capture["observations"]
    if not isinstance(observations, list):
        raise ValueError(label + ": original native DHCP observations invalid")
    return observations


def _check_native_ip_state(scalars: Mapping[str, int], *, expected: str | None,
                           label: str) -> None:
    if (set(scalars) != KEYS
            or any(type(value) is not int or value < 0 or value > 0xFFFFFFFF
                   for value in scalars.values())):
        raise ValueError(label + ": incomplete native IPv4 scalars")
    prefix = "dhcpProbe."
    if (scalars[prefix + "before.unassigned"] != 1
            or scalars[prefix + "before.address"] != 0):
        raise ValueError(label + ": source client unexpectedly preaddressed")
    address = 0 if expected is None else int(ipaddress.IPv4Address(expected))
    if (scalars[prefix + "after.unassigned"] != (1 if expected is None else 0)
            or scalars[prefix + "after.address"] != address):
        raise ValueError(label + ": client IPv4 result inconsistent with native PCAP")
    if expected is not None and scalars[prefix + "after.netmask"] != int(
            ipaddress.IPv4Address(MASK)):
        raise ValueError(label + ": leased native IPv4 netmask inconsistent")


def verify_native_dhcp_requested_ip_pool_guard(
    original_pcap: Mapping[str, Any],
    guarded_pcap: Mapping[str, Any],
    original_scalars: Mapping[str, int],
    guarded_scalars: Mapping[str, int],
) -> dict[str, Any]:
    """Prove original out-of-pool offer/ACK versus no-offer guarded control."""
    originals = _observations(original_pcap, label="upstream server")
    guarded = _observations(guarded_pcap, label="guarded server")
    if (POOL_CAPACITY <= 0 or
            not (int(ipaddress.IPv4Address(POOL_START))
                 + POOL_CAPACITY <= int(ipaddress.IPv4Address(OUTSIDE_REQUEST)))):
        raise ValueError("unapproved native DHCP proof pool/attack address")
    if [p.get("messageType") for p in originals] != [
            "discover", "offer", "request", "ack"]:
        raise ValueError("native unguarded server did not emit full out-of-pool DORA")
    if [p.get("messageType") for p in guarded] != ["discover"]:
        raise ValueError("native guarded server responded to an out-of-pool request")
    discover = originals[0]
    guard_discover = guarded[0]
    if (discover.get("requestedIPv4") != OUTSIDE_REQUEST
            or guard_discover.get("requestedIPv4") != OUTSIDE_REQUEST
            or discover.get("dhcpPayloadSha256") != guard_discover.get("dhcpPayloadSha256")
            or discover.get("xid") != guard_discover.get("xid")
            or discover.get("clientMac") != guard_discover.get("clientMac")):
        raise ValueError("native attack/client DHCPDISCOVER changed across controls")
    if (len({item.get("clientMac") for item in originals}) != 1
            or len({item.get("xid") for item in originals[:2]}) != 1
            or len({item.get("xid") for item in originals[2:]}) != 1
            or originals[0]["xid"] == originals[2]["xid"]):
        raise ValueError("upstream pinned DHCP DORA transaction pairing mismatch")
    if (originals[1].get("yiaddr") != OUTSIDE_REQUEST
            or originals[2].get("requestedIPv4") != OUTSIDE_REQUEST
            or originals[3].get("yiaddr") != OUTSIDE_REQUEST
            or any(item.get("serverIdentifier") != SERVER_IP
                   for item in originals[1:])
            or originals[3].get("subnetMask") != MASK
            or originals[3].get("leaseSeconds") != 30):
        raise ValueError("native upstream DHCP did not lease exact forbidden address")
    for label, obs in (("upstream", originals), ("guarded", guarded)):
        times = [Decimal(str(x["timeSeconds"])) for x in obs]
        if times != sorted(times):
            raise ValueError(label + ": nonmonotone native DHCP order")
        if any(x.get("ipv4ChecksumValid") is not True
               or x.get("udpChecksumStatus") != "VALID" for x in obs):
            raise ValueError(label + ": IP/UDP checksum was not verified")
    _check_native_ip_state(original_scalars, expected=OUTSIDE_REQUEST,
                           label="upstream server")
    _check_native_ip_state(guarded_scalars, expected=None, label="guarded server")
    return {
        "status": "NATIVE_DHCP_OUT_OF_POOL_OFFER_AND_GUARD_REJECTION_VERIFIED",
        "poolStart": POOL_START,
        "poolCapacity": POOL_CAPACITY,
        "poolLast": "192.0.2.199",
        "outOfPoolRequestedIPv4": OUTSIDE_REQUEST,
        "upstreamIncorrectlyAssigned": OUTSIDE_REQUEST,
        "guardedDhcpReplies": 0,
        "guardedClientUnassigned": True,
        "nativeFramesOriginal": len(originals),
        "nativeFramesGuarded": len(guarded),
        "productServerBindingAuthorized": False,
        "fullRfc2131ComplianceProven": False,
    }
