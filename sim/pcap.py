"""Bounded classic Ethernet PCAP inspection; never synthesizes packet traffic.

Raw engine-produced .pcap bytes remain the source of truth. This parser does
not infer delivery, deduplicate frames, or pair ARP requests and replies.
PCAPng and unsupported link layers are rejected rather than guessed.
"""
from __future__ import annotations

import ipaddress
import struct
from typing import Any

MAX_CAPTURE_BYTES = 8 * 1024 * 1024
MAX_CAPTURE_PACKETS = 50000
MAX_FRAME_BYTES = 65535
MAX_VISIBLE_ARP_FRAMES = 500

_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000, 6),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000, 6),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000, 9),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000, 9),
}


def _mac(raw: bytes) -> str:
    return ":".join(f"{part:02x}" for part in raw)


def _ethernet_arp(frame: bytes) -> dict[str, Any] | None:
    if len(frame) < 14:
        raise ValueError("PCAP Ethernet frame is truncated before its type")
    dest_mac, source_mac = _mac(frame[:6]), _mac(frame[6:12])
    eth_type = int.from_bytes(frame[12:14], "big")
    cursor = 14
    vlans = []
    while eth_type in (0x8100, 0x88a8):
        if len(vlans) >= 2 or len(frame) < cursor + 4:
            raise ValueError("PCAP Ethernet VLAN tag is invalid or truncated")
        vlans.append(int.from_bytes(frame[cursor:cursor + 2], "big") & 0x0fff)
        eth_type = int.from_bytes(frame[cursor + 2:cursor + 4], "big")
        cursor += 4
    if eth_type != 0x0806:
        return None
    if len(frame) < cursor + 28:
        raise ValueError("PCAP Ethernet ARP payload is truncated")
    arp = frame[cursor:cursor + 28]
    hardware, protocol, hardware_len, protocol_len, opcode = struct.unpack_from("!HHBBH", arp)
    if (hardware, protocol, hardware_len, protocol_len) != (1, 0x0800, 6, 4):
        raise ValueError("PCAP Ethernet ARP has unsupported hardware/protocol fields")
    if opcode not in (1, 2):
        raise ValueError("PCAP Ethernet ARP opcode is not a request or reply")
    return {
        "ethernetSourceMac": source_mac,
        "ethernetDestinationMac": dest_mac,
        "senderMac": _mac(arp[8:14]),
        "senderIPv4": str(ipaddress.IPv4Address(arp[14:18])),
        "targetMac": _mac(arp[18:24]),
        "targetIPv4": str(ipaddress.IPv4Address(arp[24:28])),
        "opcode": "request" if opcode == 1 else "reply",
        "vlanIds": vlans,
    }


def inspect_ethernet_pcap(raw: bytes) -> dict[str, Any]:
    """Parse immutable PCAP bytes, preserving bounded ARP frame metadata.

    A decoded ARP request/reply is direct evidence of *captured bytes at this
    capture point*, not proof that the message traversed an adjacent cable.
    """
    if not isinstance(raw, bytes):
        raise TypeError("PCAP parser requires immutable bytes")
    if len(raw) > MAX_CAPTURE_BYTES:
        raise ValueError("PCAP snapshot exceeds configured size limit")
    if len(raw) < 24 or raw[:4] not in _MAGIC:
        raise ValueError("missing supported classic PCAP header")
    endian, precision, digits = _MAGIC[raw[:4]]
    major, minor, _zone, _sigfigs, snaplen, network = struct.unpack_from(
        endian + "HHIIII", raw, 4)
    if major != 2 or minor != 4 or not 1 <= snaplen <= MAX_FRAME_BYTES or network != 1:
        raise ValueError("unsupported PCAP version, snaplen or Ethernet link type")
    cursor = 24
    count, arp_total = 0, 0
    captured = []
    while cursor < len(raw):
        if len(raw) - cursor < 16:
            raise ValueError("PCAP packet record header is truncated")
        sec, fraction, captured_len, original_len = struct.unpack_from(
            endian + "IIII", raw, cursor)
        cursor += 16
        if (fraction >= precision or captured_len > original_len
                or captured_len > snaplen or original_len < 14
                or captured_len < 14 or captured_len > len(raw) - cursor):
            raise ValueError("PCAP packet timestamp or captured length is invalid")
        count += 1
        if count > MAX_CAPTURE_PACKETS:
            raise ValueError("PCAP exceeds maximum packet records")
        frame = raw[cursor:cursor + captured_len]
        cursor += captured_len
        arp = _ethernet_arp(frame)
        if arp is None:
            continue
        arp_total += 1
        if len(captured) < MAX_VISIBLE_ARP_FRAMES:
            captured.append({
                "captureIndex": count,
                "timeSeconds": f"{sec}.{fraction:0{digits}d}",
                "capturedBytes": captured_len,
                "originalBytes": original_len,
                **arp,
            })
    return {
        "schemaVersion": 1,
        "claim": "ENGINE_CAPTURED_ETHERNET_ARP_FRAMES_ONLY",
        "linkType": "ETHERNET",
        "timePrecision": "nanoseconds" if precision == 1_000_000_000 else "microseconds",
        "packetRecords": count,
        "arpFrames": arp_total,
        "observations": captured,
        "truncatedForDisplay": arp_total > len(captured),
        "requestReplyPaired": False,
        "packetPathVerified": False,
        "neighborMappingVerified": False,
        "deliveredAtDestinationVerified": False,
    }
