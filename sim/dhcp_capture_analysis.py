"""Actual local DHCP PCAP inspection for the Sim desktop application.

This is USER-INVOKABLE runtime functionality, not a synthetic DHCP engine.
The bounded Ethernet/IPv4/UDP/DHCP parser owns the wire truth; this module
reconstructs an observed per-MAC timeline, ACKed lease intervals and
possible collisions from complete decoded original bytes. An ACK in a
capture does not, by itself, prove that a client installed the address.
No INET v3 DHCP GraphBindingContract or engine verification is implied.
"""
from __future__ import annotations

import base64
import binascii
from decimal import Decimal
import hashlib
import ipaddress
from typing import Any, Mapping

from .pcap_dhcp import MAX_BYTES, inspect_ethernet_dhcp_pcap

ZERO = "0.0.0.0"
MAX_BASE64_CHARS = ((MAX_BYTES + 2) // 3) * 4
_WIRE_FIELDS = (
    "captureIndex", "timeSeconds", "messageType", "xid", "clientMac",
    "ciaddr", "yiaddr", "requestedIPv4", "serverIdentifier",
    "sourceIPv4", "destinationIPv4", "sourceUdpPort", "destinationUdpPort",
    "ethernetSourceMac", "ethernetDestinationMac",
    "leaseSeconds", "renewSeconds", "rebindSeconds",
    "ipv4ChecksumValid", "udpChecksumStatus",
    "dhcpPayloadSha256", "frameSha256",
)


def decode_dhcp_pcap_upload(payload: Mapping[str, Any]) -> tuple[bytes, dict[str, str] | None]:
    """The HTTP boundary accepts only bytes and an optional expected pool.

    No filesystem path, engine assertion, cached parser output, URL or
    caller-selected proof identity is accepted.
    """
    if type(payload) is not dict or set(payload) not in (
        {"pcapBase64"}, {"pcapBase64", "expectedPool"}):
        raise ValueError("DHCP PCAP upload accepts pcapBase64 and optional expectedPool")
    encoded = payload["pcapBase64"]
    if (type(encoded) is not str or len(encoded) < 4
            or len(encoded) > MAX_BASE64_CHARS
            or len(encoded) % 4 != 0
            or not encoded.isascii()):
        raise ValueError("DHCP PCAP must contain at most 8 MiB of base64 bytes")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("DHCP PCAP input is not valid base64") from error
    if not 24 <= len(raw) <= MAX_BYTES:
        raise ValueError("DHCP PCAP file must be between 24 bytes and 8 MiB")
    pool = payload.get("expectedPool")
    if pool is not None:
        if (type(pool) is not dict or set(pool) != {"start", "end"}
                or any(type(pool[key]) is not str for key in ("start", "end"))):
            raise ValueError("expectedPool requires only start and end IPv4 strings")
        try:
            lo, hi = (ipaddress.IPv4Address(pool[key])
                      for key in ("start", "end"))
        except ipaddress.AddressValueError as error:
            raise ValueError("expectedPool contains invalid IPv4") from error
        if (int(lo) <= 0 or int(lo) > int(hi)
                or lo.is_multicast or hi.is_multicast
                or lo.is_unspecified or hi.is_unspecified):
            raise ValueError("expectedPool must be a nonempty unicast IPv4 range")
        pool = {"start": str(lo), "end": str(hi)}
    return raw, pool


def analyze_dhcp_pcap(raw: bytes, *,
                      expected_pool: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Reconstruct observed DHCP ACKs without inventing lease ownership.

    Detect only facts visible on the provided wire: competing ACKs whose
    advertised validity intervals overlap, out-of-pool offers/ACKs
    against an explicitly supplied pool, and changed xid in the
    DISCOVER->OFFER->REQUEST exchange. No received-client or server
    internal-state claim is made from the capture alone.
    """
    if type(raw) is not bytes or not 24 <= len(raw) <= MAX_BYTES:
        raise ValueError("DHCP PCAP bytes must be between 24 bytes and 8 MiB")
    pool: dict[str, str] | None = None
    if expected_pool is not None:
        # Reuse the exact strict pool validation also applied to uploads.
        _, pool = decode_dhcp_pcap_upload({
            "pcapBase64": base64.b64encode(raw).decode("ascii"),
            "expectedPool": dict(expected_pool),
        })
    parsed = inspect_ethernet_dhcp_pcap(raw)
    if (parsed.get("captureComplete") is not True
            or parsed.get("truncatedRecords") != 0):
        raise ValueError("DHCP PCAP contains incomplete packet records")
    low = int(ipaddress.IPv4Address(pool["start"])) if pool else None
    high = int(ipaddress.IPv4Address(pool["end"])) if pool else None
    clients: dict[str, dict[str, Any]] = {}
    last_offer: dict[str, dict[str, Any]] = {}
    leases: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    wire: list[dict[str, Any]] = []

    def report(code: str, message: str, packet: Mapping[str, Any],
               *, address: str | None = None, severity: str = "warning") -> None:
        result = {
            "code": code, "severity": severity, "description": message,
            "captureIndex": packet["captureIndex"],
            "timeSeconds": packet["timeSeconds"],
            "clientMac": packet["clientMac"],
        }
        if address is not None:
            result["address"] = address
        issues.append(result)

    for packet in parsed["observations"]:
        event = {field: packet[field] for field in _WIRE_FIELDS if field in packet}
        event["requestPhase"] = None
        kind, mac = packet["messageType"], packet["clientMac"]
        instant = Decimal(packet["timeSeconds"])
        if kind == "request":
            if packet["ciaddr"] != ZERO:
                event["requestPhase"] = (
                    "REBINDING_BROADCAST" if packet["destinationIPv4"] == "255.255.255.255"
                    else "RENEWAL_UNICAST")
            elif packet.get("requestedIPv4"):
                event["requestPhase"] = "SELECTING_OR_INIT_REBOOT"
            else:
                event["requestPhase"] = "UNCLASSIFIED_REQUEST"
        wire.append(event)

        if mac not in clients:
            clients[mac] = {
                "clientMac": mac, "firstObservedSeconds": packet["timeSeconds"],
                "lastObservedSeconds": packet["timeSeconds"],
                "discovers": 0, "offers": 0, "requests": 0, "acks": 0,
                "lastAckAddress": None, "lastLeaseExpiresSeconds": None,
            }
        client = clients[mac]
        client["lastObservedSeconds"] = packet["timeSeconds"]
        client[{"discover":"discovers", "offer":"offers",
                "request":"requests", "ack":"acks"}[kind]] += 1

        address = (packet["yiaddr"] if kind in {"offer", "ack"} else None)
        if kind == "offer":
            last_offer[mac] = packet
        if kind == "request" and event["requestPhase"] == "SELECTING_OR_INIT_REBOOT":
            offered = last_offer.get(mac)
            if (offered is not None
                    and offered["yiaddr"] == packet.get("requestedIPv4")
                    and offered["xid"] != packet["xid"]):
                report("DISCOVER_REQUEST_XID_DISCONTINUITY",
                       "The DHCPREQUEST changed xid after a matching DHCPOFFER.",
                       packet, address=packet.get("requestedIPv4"))
            last_offer.pop(mac, None)
        if address and address != ZERO and low is not None:
            value = int(ipaddress.IPv4Address(address))
            if not low <= value <= high:
                report(("OFFER_OUTSIDE_DECLARED_POOL" if kind == "offer"
                        else "ACK_OUTSIDE_DECLARED_POOL"),
                       "Observed address is outside the operator-declared pool.",
                       packet, address=address)
        if kind != "ack":
            continue
        ip = (packet["yiaddr"] if packet["yiaddr"] != ZERO
              else packet["ciaddr"] if packet["ciaddr"] != ZERO else None)
        if ip is None:
            report("ACK_WITHOUT_IPV4", "DHCPACK contains neither yiaddr nor ciaddr.",
                   packet)
            continue
        if (packet["yiaddr"] != ZERO and packet["ciaddr"] != ZERO
                and packet["yiaddr"] != packet["ciaddr"]):
            report("ACK_ADDRESS_DISAGREEMENT", "DHCPACK yiaddr differs from ciaddr.",
                   packet, address=ip)
        client["lastAckAddress"] = ip
        duration = packet.get("leaseSeconds")
        if type(duration) is not int or duration < 1:
            report("ACK_WITHOUT_LEASE_DURATION",
                   "No positive DHCP lease duration was observed.",
                   packet, address=ip, severity="info")
            continue
        expires = instant + Decimal(duration)
        lease = {
            "clientMac": mac, "address": ip,
            "serverIdentifier": packet.get("serverIdentifier"),
            "ackAtSeconds": packet["timeSeconds"],
            "leaseSeconds": duration,
            "advertisedExpiresSeconds": format(expires, "f"),
            "captureIndex": packet["captureIndex"],
        }
        client["lastLeaseExpiresSeconds"] = lease["advertisedExpiresSeconds"]
        # A new ACK for the same client replaces its previous observed lease.
        # Only *different* MACs with overlapping ACKed leases are a conflict.
        leases = [earlier for earlier in leases if earlier["clientMac"] != mac
                  or Decimal(earlier["advertisedExpiresSeconds"]) <= instant]
        for earlier in leases:
            if (earlier["address"] == ip
                    and earlier["clientMac"] != mac
                    and Decimal(earlier["advertisedExpiresSeconds"]) > instant):
                report("OVERLAPPING_ACKED_IPV4",
                       "Two different client MACs have overlapping advertised DHCPACK leases.",
                       packet, address=ip, severity="critical")
        leases.append(lease)
    return {
        "status": "DHCP_PCAP_DECODED",
        "claim": "WIRE_OBSERVATION_ONLY_NOT_AN_ENGINE_OR_CLIENT_STATE_PROOF",
        "captureSha256": hashlib.sha256(raw).hexdigest(),
        "captureBytes": len(raw),
        "capturedFrameRecords": parsed["packetRecords"],
        "observedDhcpFrames": parsed["dhcpFrames"],
        "capturedThroughSeconds": (wire[-1]["timeSeconds"] if wire else None),
        "expectedPool": pool,
        "clients": sorted(clients.values(), key=lambda item: item["clientMac"]),
        "observedLeases": leases,
        "issues": issues,
        "events": wire,
        "productDhcpBindingAuthorized": False,
        "actualClientInterfaceAssignmentVerified": False,
    }
