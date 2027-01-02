"""Replay bounded native PIM control and UDP multicast captures for the routed fixture."""
from __future__ import annotations

import hashlib
from ipaddress import IPv4Address
from pathlib import Path
import re
import struct
from typing import Any, Mapping

from .evidence_io import read_bounded_regular_bytes
from .pcap import MAX_CAPTURE_BYTES, _MAGIC, inspect_ethernet_pcap
from .pcap_udp import _checksum_valid, parse_ethernet_ipv4_udp_pcap

_CAPTURE = re.compile(r"results/sim-ethernet-[0-9a-f]{20}\.pcap\Z")
_PORTS = ("source-eth", "r1-source", "r1-transit", "r2-transit", "r2-receiver", "receiver-eth")


def _join_prune(message: bytes) -> dict[str, Any]:
    """Decode only native IPv4 Join/Prune encoding used by this bounded profile."""
    if len(message) < 14 or message[4:6] != b"\x01\x00" or message[10] != 0:
        raise ValueError("invalid IPv4 PIM Join/Prune header")
    upstream = str(IPv4Address(message[6:10]))
    groups, cursor = [], 14
    for _ in range(message[11]):
        if cursor + 12 > len(message) or message[cursor:cursor + 2] != b"\x01\x00":
            raise ValueError("invalid PIM group encoding")
        mask = message[cursor + 3]
        group = str(IPv4Address(message[cursor + 4:cursor + 8]))
        joined, pruned = struct.unpack_from("!HH", message, cursor + 8)
        cursor += 12
        if mask != 32 or not IPv4Address(group).is_multicast or joined + pruned > 256:
            raise ValueError("invalid PIM group or source count")
        sources = []
        for _ in range(joined + pruned):
            if (cursor + 8 > len(message) or message[cursor:cursor + 2] != b"\x01\x00"
                    or message[cursor + 3] != 32):
                raise ValueError("invalid PIM source encoding")
            sources.append({"address": str(IPv4Address(message[cursor + 4:cursor + 8])),
                            "flags": message[cursor + 2] & 7})
            cursor += 8
        groups.append({"group": group, "joined": sources[:joined], "pruned": sources[joined:]})
    if cursor != len(message):
        raise ValueError("unexpected bytes after PIM Join/Prune")
    return {"upstream": upstream, "groups": groups,
            "holdSeconds": int.from_bytes(message[12:14], "big")}


def _pim_controls(raw: bytes) -> list[dict[str, Any]]:
    inspect_ethernet_pcap(raw, require_pinned_inet47_original_fcs=True)
    endian, _, _ = _MAGIC[raw[:4]]
    cursor, observations = 24, []
    while cursor < len(raw):
        _, _, size, original = struct.unpack_from(endian + "IIII", raw, cursor)
        cursor += 16
        frame = raw[cursor:cursor + size - 4]
        cursor += size
        if size != original:
            raise ValueError("incomplete PIM capture frame")
        if len(frame) < 14:
            raise ValueError("truncated Ethernet frame")
        ether, offset, tags = int.from_bytes(frame[12:14], "big"), 14, 0
        while ether in (0x8100, 0x88A8):
            if tags >= 2 or offset + 4 > len(frame):
                raise ValueError("invalid PIM capture VLAN")
            ether = int.from_bytes(frame[offset + 2:offset + 4], "big")
            offset, tags = offset + 4, tags + 1
        if ether != 0x0800:
            continue
        if len(frame) < offset + 20 or frame[offset] >> 4 != 4:
            raise ValueError("invalid PIM IPv4 header")
        length = (frame[offset] & 15) * 4
        total = int.from_bytes(frame[offset + 2:offset + 4], "big")
        if length < 20 or total < length or offset + total > len(frame):
            raise ValueError("truncated PIM IPv4 datagram")
        if frame[offset + 9] != 103:
            continue
        header = frame[offset:offset + length]
        message = frame[offset + length:offset + total]
        source = str(IPv4Address(frame[offset + 12:offset + 16]))
        destination = str(IPv4Address(frame[offset + 16:offset + 20]))
        fragment = int.from_bytes(frame[offset + 6:offset + 8], "big")
        if (not _checksum_valid(header) or fragment & 0xBFFF or frame[offset + 8] != 1
                or destination != "224.0.0.13" or len(message) < 4
                or message[0] >> 4 != 2 or message[1] != 0 or not _checksum_valid(message)):
            raise ValueError("invalid PIM control checksum, version, destination or hop limit")
        kind = message[0] & 15
        if kind not in (0, 3):
            raise ValueError("unexpected PIM message in bounded forwarding fixture")
        item = {"type": kind, "source": source, "destination": destination}
        if kind == 3:
            item["joinPrune"] = _join_prune(message)
        observations.append(item)
        if len(observations) > 500:
            raise ValueError("PIM control observation limit exceeded")
    return observations


def verify_pim_forwarding(root: Path, manifest: Mapping[str, Any],
                          document: Mapping[str, Any]) -> dict[str, Any]:
    from tools.typed_v3_pim_forwarding_fixture import CASE_IDS, GROUP, forwarding_document
    identity = document.get("id")
    if identity not in CASE_IDS or document != forwarding_document(identity):
        raise ValueError("unexpected PIM forwarding source document")
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("PIM forwarding capture was not requested")
    captures = manifest.get("pcapCaptures")
    hashes = manifest.get("rawFilesSha256")
    if not isinstance(captures, list) or not isinstance(hashes, Mapping):
        raise ValueError("PIM forwarding raw inventory missing")
    by_port = {c.get("sourcePortId"): c for c in captures if isinstance(c, Mapping)}
    if len(by_port) != len(captures) or set(by_port) != set(_PORTS):
        raise ValueError("PIM forwarding requires exactly the six authored Ethernet ports")
    data_by_port, controls, raw_hashes = {}, {}, {}
    for port in _PORTS:
        relative = by_port[port].get("relativePath")
        if not isinstance(relative, str) or not _CAPTURE.fullmatch(relative):
            raise ValueError("unexpected PIM forwarding capture path")
        raw = read_bounded_regular_bytes(root / relative, MAX_CAPTURE_BYTES)
        digest = hashlib.sha256(raw).hexdigest()
        if hashes.get(relative) != digest:
            raise ValueError("PIM forwarding capture differs from its original hash")
        raw_hashes[port] = digest
        packets = parse_ethernet_ipv4_udp_pcap(
            raw, required_port=5000, require_pinned_inet47_original_fcs=True)
        for packet in packets:
            if (packet["sourceIPv4"] != "10.77.1.2" or packet["destinationIPv4"] != GROUP
                    or packet["destinationPort"] != 5000 or packet["udpChecksumValid"] is not True
                    or len(packet["payload"]) != 100):
                raise ValueError("unexpected UDP multicast packet in " + port)
        data_by_port[port] = [(p["sourcePort"], p["payloadSha256"]) for p in packets]
        controls[port] = _pim_controls(raw)
    enabled = identity.endswith("-forward")
    source_packets = data_by_port["source-eth"]
    if len(source_packets) != 6 or data_by_port["r1-source"] != source_packets:
        raise ValueError("source did not transmit all six native multicast datagrams")
    for port in ("r1-transit", "r2-transit", "r2-receiver", "receiver-eth"):
        if data_by_port[port] != (source_packets if enabled else []):
            raise ValueError("multicast forwarding contradicts the downstream control at " + port)
    transit = controls["r2-transit"]
    hello_sources = {p["source"] for p in transit if p["type"] == 0}
    expected_hellos = {"10.77.2.1", "10.77.2.2"} if enabled else {"10.77.2.1"}
    if hello_sources != expected_hellos:
        raise ValueError("PIM Hello peers contradict the downstream control")
    joins = [p for p in transit if p["type"] == 3 and p["source"] == "10.77.2.2"
             and p["joinPrune"]["upstream"] == "10.77.2.1"
             and any(g["group"] == GROUP and any(
                 s["address"] == "10.77.2.1" and s["flags"] == 7 for s in g["joined"])
                 for g in p["joinPrune"]["groups"])]
    if "-sm-" in identity and bool(joins) != enabled:
        raise ValueError("PIM-SM shared-tree Join contradicts the downstream control")
    return {"claim": "NATIVE_IPV4_PIM_MULTICAST_DELIVERY", "mode": "sm" if "-sm-" in identity else "dm",
            "downstreamPimEnabled": enabled, "udpPacketsByPort": {
                p: len(data_by_port[p]) for p in _PORTS},
            "transitHelloSources": sorted(hello_sources), "matchingSharedTreeJoins": len(joins),
            "rawCaptureSha256ByPort": raw_hashes, "registerVerified": False,
            "stateRefreshVerified": False}
