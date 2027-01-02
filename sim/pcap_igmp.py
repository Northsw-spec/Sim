"""Replay the bounded IGMPv2 profile from SHA-checked native Ethernet captures."""
from __future__ import annotations

import hashlib
import ipaddress
import re
import struct
from pathlib import Path
from typing import Any, Mapping

from .evidence_io import read_bounded_regular_bytes
from .pcap import MAX_CAPTURE_BYTES, _MAGIC, inspect_ethernet_pcap
from .pcap_udp import _checksum_valid

_CAPTURE = re.compile(r"results/sim-ethernet-[0-9a-f]{20}\.pcap\Z")


def inspect_igmpv2_capture(raw: bytes) -> list[dict[str, Any]]:
    """Read complete checksum-valid IGMPv2 packets; infer no packet delivery."""
    framing = inspect_ethernet_pcap(raw, require_pinned_inet47_original_fcs=True)
    if framing["truncatedPacketRecords"]:
        raise ValueError("truncated native IGMP capture")
    endian, precision, _digits = _MAGIC[raw[:4]]
    cursor, index = 24, 0
    events = []
    while cursor < len(raw):
        sec, fraction, size, original = struct.unpack_from(endian + "IIII", raw, cursor)
        cursor += 16
        index += 1
        frame = raw[cursor:cursor + size - 4]  # pinned INET original Ethernet FCS
        cursor += size
        if size != original:
            raise ValueError("incomplete IGMP Ethernet record")
        ethertype, offset = int.from_bytes(frame[12:14], "big"), 14
        for _ in range(2):
            if ethertype not in (0x8100, 0x88a8):
                break
            if len(frame) < offset + 4:
                raise ValueError("truncated Ethernet VLAN header")
            ethertype = int.from_bytes(frame[offset + 2:offset + 4], "big")
            offset += 4
        if ethertype in (0x8100, 0x88a8):
            raise ValueError("excessive Ethernet VLAN tags")
        if ethertype != 0x0800:
            continue
        if len(frame) < offset + 20 or frame[offset] >> 4 != 4:
            raise ValueError("invalid IPv4 header")
        ihl = (frame[offset] & 15) * 4
        total = int.from_bytes(frame[offset + 2:offset + 4], "big")
        if ihl < 20 or total < ihl or offset + total > len(frame):
            raise ValueError("truncated IPv4 datagram")
        if frame[offset + 9] != 2:
            continue
        fragment = int.from_bytes(frame[offset + 6:offset + 8], "big")
        if fragment & 0xBFFF:
            raise ValueError("fragmented or invalid IGMP IPv4 datagram")
        if not _checksum_valid(frame[offset:offset + ihl]) or frame[offset + 8] != 1:
            raise ValueError("invalid IGMP IPv4 checksum or TTL")
        message = frame[offset + ihl:offset + total]
        if len(message) != 8 or not _checksum_valid(message):
            raise ValueError("invalid IGMPv2 length or checksum")
        typ, response = message[:2]
        if typ not in (0x11, 0x16, 0x17):
            raise ValueError("unsupported IGMP message type")
        group = ipaddress.IPv4Address(message[4:8])
        source = ipaddress.IPv4Address(frame[offset + 12:offset + 16])
        destination = ipaddress.IPv4Address(frame[offset + 16:offset + 20])
        if typ == 0x11:
            if (group.is_unspecified and str(destination) != "224.0.0.1") or (
                    not group.is_unspecified and (not group.is_multicast or destination != group)):
                raise ValueError("invalid IGMPv2 query destination")
        elif response != 0 or not group.is_multicast or (
                typ == 0x16 and destination != group) or (
                typ == 0x17 and str(destination) != "224.0.0.2"):
            raise ValueError("invalid IGMPv2 report or leave")
        events.append({
            "index": index,
            "timeNanoseconds": sec * 1_000_000_000 + fraction * (1 if precision == 1_000_000_000 else 1000),
            "type": {0x11: "query", 0x16: "report", 0x17: "leave"}[typ],
            "source": str(source), "destination": str(destination), "group": str(group),
            "maxResponseDeciseconds": response, "frameSha256": hashlib.sha256(frame).hexdigest(),
        })
        if len(events) > 500:
            raise ValueError("IGMP capture exceeds the bounded observation limit")
    return events


def verify_igmp_capture(root: Path, manifest: Mapping[str, Any],
                        document: Mapping[str, Any]) -> dict[str, Any]:
    """Verify the exact source-owned querier and optional host membership."""
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("IGMP native capture was not requested")
    facts = document["facts"]
    querier, = (f for f in facts if f["kind"] == "network.ipv4.igmp-querier" and f["kindVersion"] == 1)
    probe, = (f for f in facts if f["kind"] == "network.traffic.icmp" and f["kindVersion"] == 2)
    host_id, router_id = probe["ownerId"], querier["ownerId"]
    elements = {e["id"]: e for e in document["elements"]}
    addresses = {}
    for fact in facts:
        if fact["kind"] == "network.ipv4.address" and fact["kindVersion"] == 1:
            port = elements[fact["ownerId"]]
            addresses[port["parentId"]] = (port["id"], fact["data"]["address"])
    host_port, host_ip = addresses[host_id]
    _router_port, router_ip = addresses[router_id]
    members = [f for f in facts if f["kind"] == "network.ipv4.igmp-membership"
               and f["kindVersion"] == 1]
    if len(members) > 1 or any(f["ownerId"] != host_port for f in members):
        raise ValueError("IGMP proof requires at most one membership on the observed host")
    group = members[0]["data"]["group"] if members else None
    capture, = (c for c in manifest["pcapCaptures"] if c.get("sourcePortId") == host_port)
    relative = capture.get("relativePath")
    if not isinstance(relative, str) or not _CAPTURE.fullmatch(relative):
        raise ValueError("IGMP capture path differs from the generated contract")
    expected = manifest.get("rawFilesSha256", {}).get(relative)
    if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise ValueError("IGMP capture lacks a trusted raw hash")
    raw = read_bounded_regular_bytes(root / relative, MAX_CAPTURE_BYTES)
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("IGMP capture differs from the native raw hash")
    events = inspect_igmpv2_capture(raw)
    queries = [e for e in events if e["type"] == "query" and e["source"] == router_ip
               and e["destination"] == "224.0.0.1" and e["group"] == "0.0.0.0"]
    reports = [e for e in events if e["type"] == "report"]
    interval_ns = querier["data"]["querySeconds"] * 1_000_000_000
    if (len(queries) < 2 or any(e["maxResponseDeciseconds"] != querier["data"]["responseSeconds"] * 10
                                for e in queries)
            or not any(abs(b["timeNanoseconds"] - a["timeNanoseconds"] - interval_ns) <= 1000
                       for a, b in zip(queries, queries[1:]))):
        raise ValueError("native IGMP queries do not match the authored interval and response time")
    if (bool(reports) != bool(members)
            or any(e["source"] != host_ip or e["group"] != group
                   or e["destination"] != group for e in reports)):
        raise ValueError("native IGMP membership reports contradict the source")
    return {"claim": "NATIVE_IGMPV2_CAPTURED_HEADERS_ONLY", "sourcePortId": host_port,
            "rawSha256": expected, "group": group, "membershipConfigured": bool(members),
            "queries": queries, "reports": reports, "packetDeliveryVerified": False,
            "multicastForwardingVerified": False}
