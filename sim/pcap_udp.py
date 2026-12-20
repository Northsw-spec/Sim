"""Bounded replay of original Ethernet/IPv4/UDP bytes from classic PCAP."""
from __future__ import annotations

import hashlib
import ipaddress
import struct
from typing import Any

from .pcap import (
    _MAGIC, inspect_ethernet_pcap,
)


def _checksum_valid(data: bytes) -> bool:
    if len(data) % 2:
        data += b"\x00"
    total = sum((data[pos] << 8) | data[pos + 1]
                for pos in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def parse_ethernet_ipv4_udp_pcap(
    raw: bytes, *, required_port: int | None = None,
    require_pinned_inet47_original_fcs: bool = False,
) -> list[dict[str, Any]]:
    """Decode complete IPv4 UDP datagrams without inferring packet delivery.

    The parser checks PCAP framing, every complete IPv4 header checksum and
    every nonzero checksum on complete IPv4 UDP datagrams before applying the
    optional port filter. IPv4 fragments are omitted because this bounded
    parser does not perform reassembly. Optional INET FCS validation applies
    to every captured Ethernet frame before protocol filtering.
    """
    if not isinstance(raw, bytes):
        raise TypeError("UDP PCAP parser requires immutable bytes")
    if required_port is not None and (
            type(required_port) is not int or not 1 <= required_port <= 65535):
        raise ValueError("required UDP port must be an integer in 1..65535")
    if type(require_pinned_inet47_original_fcs) is not bool:
        raise TypeError("pinned INET FCS option must be a bool")
    capture = inspect_ethernet_pcap(
        raw, require_pinned_inet47_original_fcs=require_pinned_inet47_original_fcs,
    )
    endian, precision, _digits = _MAGIC[raw[:4]]
    cursor, packet_index = 24, 0
    packets: list[dict[str, Any]] = []
    while cursor < len(raw):
        seconds, fraction, captured_len, _original_len = struct.unpack_from(
            endian + "IIII", raw, cursor,
        )
        cursor += 16
        packet_index += 1
        frame_with_fcs = raw[cursor:cursor + captured_len]
        cursor += captured_len
        frame = frame_with_fcs[:-4] if require_pinned_inet47_original_fcs else frame_with_fcs
        if len(frame) < 14:
            raise ValueError("captured Ethernet frame is truncated")
        ether_type = int.from_bytes(frame[12:14], "big")
        ip_start = 14
        vlan_count = 0
        while ether_type in (0x8100, 0x88A8):
            if vlan_count >= 2 or len(frame) < ip_start + 4:
                raise ValueError("captured Ethernet VLAN header is invalid or truncated")
            ether_type = int.from_bytes(frame[ip_start + 2:ip_start + 4], "big")
            ip_start += 4
            vlan_count += 1
        if ether_type != 0x0800:
            continue
        if len(frame) < ip_start + 20:
            raise ValueError("captured IPv4 header is truncated")
        first = frame[ip_start]
        version, header_len = first >> 4, (first & 0x0F) * 4
        total_len = int.from_bytes(frame[ip_start + 2:ip_start + 4], "big")
        if (version != 4 or header_len < 20 or len(frame) < ip_start + header_len
                or total_len < header_len or ip_start + total_len > len(frame)):
            raise ValueError("captured IPv4 header or total length is invalid")
        ip_header = frame[ip_start:ip_start + header_len]
        if not _checksum_valid(ip_header):
            raise ValueError("captured IPv4 header checksum is invalid")
        fragment = int.from_bytes(frame[ip_start + 6:ip_start + 8], "big")
        if fragment & 0x8000:
            raise ValueError("captured IPv4 reserved fragment bit is set")
        if frame[ip_start + 9] != 17 or fragment & 0x3FFF:
            continue
        udp_start = ip_start + header_len
        if total_len - header_len < 8:
            raise ValueError("captured UDP header is truncated")
        source_port, destination_port, udp_len, checksum = struct.unpack_from(
            "!HHHH", frame, udp_start,
        )
        if udp_len != total_len - header_len or udp_len < 8:
            raise ValueError("captured UDP length conflicts with IPv4 total length")
        udp = frame[udp_start:udp_start + udp_len]
        source_ip = frame[ip_start + 12:ip_start + 16]
        destination_ip = frame[ip_start + 16:ip_start + 20]
        checksum_valid: bool | None = None
        if checksum:
            pseudo = source_ip + destination_ip + b"\x00\x11" + struct.pack("!H", udp_len)
            if not _checksum_valid(pseudo + udp):
                raise ValueError("captured UDP checksum is invalid")
            checksum_valid = True
        if required_port is not None and required_port not in (source_port, destination_port):
            continue
        packets.append({
            "captureIndex": packet_index,
            "timeNanoseconds": seconds * 1_000_000_000 + fraction * (
                1 if precision == 1_000_000_000 else 1_000
            ),
            "sourceIPv4": str(ipaddress.IPv4Address(source_ip)),
            "destinationIPv4": str(ipaddress.IPv4Address(destination_ip)),
            "sourceMac": frame[6:12].hex(":"),
            "destinationMac": frame[:6].hex(":"),
            "sourcePort": source_port,
            "destinationPort": destination_port,
            "payload": udp[8:],
            "payloadSha256": hashlib.sha256(udp[8:]).hexdigest(),
            "udpChecksumPresent": checksum != 0,
            "udpChecksumValid": checksum_valid,
            "ipv4HeaderChecksumValid": True,
            "frameSha256": hashlib.sha256(frame_with_fcs).hexdigest(),
        })
    if require_pinned_inet47_original_fcs and not capture.get("nativeEthernetFcsVerified"):
        raise ValueError("native INET Ethernet FCS was not completely verified")
    return packets
