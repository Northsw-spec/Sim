"""Replay bounded IPv4 PIMv2 Hello headers from SHA-bound native PCAP files."""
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
_ALL_PIM_ROUTERS = "224.0.0.13"
_PIM_PROTOCOL = 103
_MAX_HELLOS = 500


def inspect_pimv2_capture(raw: bytes) -> list[dict[str, Any]]:
    """Return checksum-valid Hello headers and options from an INET Ethernet PCAP."""
    framing = inspect_ethernet_pcap(raw, require_pinned_inet47_original_fcs=True)
    if framing["truncatedPacketRecords"]:
        raise ValueError("truncated native PIM capture")
    endian, precision, _digits = _MAGIC[raw[:4]]
    cursor, events = 24, []
    while cursor < len(raw):
        sec, fraction, size, original = struct.unpack_from(endian + "IIII", raw, cursor)
        cursor += 16
        frame = raw[cursor:cursor + size - 4]
        cursor += size
        if size != original:
            raise ValueError("incomplete native PIM Ethernet record")
        ethertype, offset = int.from_bytes(frame[12:14], "big"), 14
        tags = 0
        while ethertype in (0x8100, 0x88A8):
            if tags >= 2 or len(frame) < offset + 4:
                raise ValueError("invalid or excessive PIM capture VLAN tags")
            ethertype = int.from_bytes(frame[offset + 2:offset + 4], "big")
            offset += 4
            tags += 1
        if ethertype != 0x0800:
            continue
        if len(frame) < offset + 20 or frame[offset] >> 4 != 4:
            raise ValueError("invalid IPv4 header in native PIM capture")
        ihl = (frame[offset] & 15) * 4
        total = int.from_bytes(frame[offset + 2:offset + 4], "big")
        if ihl < 20 or total < ihl or offset + total > len(frame):
            raise ValueError("truncated IPv4 datagram in native PIM capture")
        if frame[offset + 9] != _PIM_PROTOCOL:
            continue
        fragment = int.from_bytes(frame[offset + 6:offset + 8], "big")
        if fragment & 0xBFFF:
            raise ValueError("fragmented PIM control packet is unsupported")
        if not _checksum_valid(frame[offset:offset + ihl]) or frame[offset + 8] != 1:
            raise ValueError("invalid IPv4 header checksum or PIM hop limit")
        source = ipaddress.IPv4Address(frame[offset + 12:offset + 16])
        destination = ipaddress.IPv4Address(frame[offset + 16:offset + 20])
        if (source.is_multicast or source.is_unspecified or source.is_loopback
                or source.is_link_local or source.is_reserved
                or str(destination) != _ALL_PIM_ROUTERS):
            raise ValueError("invalid IPv4 addresses for a PIMv2 Hello")
        message = frame[offset + ihl:offset + total]
        if len(message) < 4 or message[0] >> 4 != 2 or message[0] & 0x0F != 0 or message[1] != 0:
            raise ValueError("native PIM packet is not a PIMv2 Hello")
        if not _checksum_valid(message):
            raise ValueError("invalid PIM Hello checksum")
        options, option_types, option_cursor = {}, [], 4
        while option_cursor < len(message):
            if len(message) - option_cursor < 4:
                raise ValueError("truncated PIM Hello option header")
            option_type, option_length = struct.unpack_from("!HH", message, option_cursor)
            option_cursor += 4
            if option_length > len(message) - option_cursor:
                raise ValueError("truncated PIM Hello option value")
            value = message[option_cursor:option_cursor + option_length]
            option_cursor += option_length
            if option_type in options:
                raise ValueError("duplicate PIM Hello option")
            option_types.append(option_type)
            if option_type == 1:
                if option_length != 2:
                    raise ValueError("invalid PIM Holdtime option")
                options[option_type] = int.from_bytes(value, "big")
            elif option_type == 19:
                if option_length != 4:
                    raise ValueError("invalid PIM DR Priority option")
                options[option_type] = int.from_bytes(value, "big")
            elif option_type == 20:
                if option_length != 4:
                    raise ValueError("invalid PIM Generation ID option")
                options[option_type] = int.from_bytes(value, "big")
            else:
                options[option_type] = value.hex()
        if 1 not in options or 20 not in options:
            raise ValueError("PIM Hello lacks INET's Holdtime or Generation ID option")
        events.append({
            "timeNanoseconds": sec * 1_000_000_000
                              + fraction * (1 if precision == 1_000_000_000 else 1000),
            "source": str(source), "destination": str(destination),
            "version": 2, "type": "hello", "optionTypes": option_types,
            "holdTimeSeconds": options[1], "generationId": options[20],
            "designatedRouterPriority": options.get(19),
            "frameSha256": hashlib.sha256(frame).hexdigest(),
        })
        if len(events) > _MAX_HELLOS:
            raise ValueError("PIM capture exceeds the bounded Hello observation limit")
    return events


def verify_pim_captures(root: Path, manifest: Mapping[str, Any],
                        document: Mapping[str, Any]) -> dict[str, Any]:
    """Verify Hello source addresses against typed PIM interface ownership."""
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("native PIM packet capture was not requested")
    elements = {element["id"]: element for element in document["elements"]}
    addresses: dict[str, list[str]] = {}
    for fact in document["facts"]:
        if fact["kind"] == "network.ipv4.address" and fact["kindVersion"] == 1:
            addresses.setdefault(fact["ownerId"], []).append(fact["data"]["address"])
    pim_ports: dict[str, str] = {}
    expected_sources = set()
    for fact in document["facts"]:
        if fact["kind"] not in {"network.routing.pim-dm", "network.routing.pim-sm"}:
            continue
        if fact["kindVersion"] != 1:
            raise ValueError("unsupported typed PIM fact version in native proof")
        refs = [ref["targetId"] for ref in fact["references"] if ref["role"] == "interface"]
        if len(refs) != 1 or refs[0] in pim_ports:
            raise ValueError("PIM evidence requires unique source-owned ports")
        port_id = refs[0]
        ip_rows = addresses.get(port_id, [])
        if len(ip_rows) != 1:
            raise ValueError("PIM source interface lacks one typed IPv4 address")
        pim_ports[port_id] = ip_rows[0]
        expected_sources.add(ip_rows[0])
    if not pim_ports:
        raise ValueError("native PIM proof source has no PIM ports")
    captures = manifest.get("pcapCaptures")
    raw_hashes = manifest.get("rawFilesSha256")
    if not isinstance(captures, list) or not isinstance(raw_hashes, Mapping):
        raise ValueError("native PIM PCAP inventory is missing")
    by_port = {item.get("sourcePortId"): item for item in captures
               if isinstance(item, Mapping)}
    if any(port_id not in by_port for port_id in pim_ports):
        raise ValueError("a typed PIM interface has no native Ethernet capture")

    events_by_port: dict[str, list[dict[str, Any]]] = {}
    unique_events: dict[tuple[str, int], dict[str, Any]] = {}
    for port_id in pim_ports:
        capture = by_port[port_id]
        relative = capture.get("relativePath")
        if not isinstance(relative, str) or not _CAPTURE.fullmatch(relative):
            raise ValueError("PIM capture path differs from the generated product contract")
        expected_hash = raw_hashes.get(relative)
        if not isinstance(expected_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_hash):
            raise ValueError("PIM capture has no trusted native raw hash")
        raw = read_bounded_regular_bytes(root / relative, MAX_CAPTURE_BYTES)
        if hashlib.sha256(raw).hexdigest() != expected_hash:
            raise ValueError("PIM capture differs from the original native raw hash")
        events = inspect_pimv2_capture(raw)
        events_by_port[port_id] = events
        for event in events:
            unique_events.setdefault((event["frameSha256"], event["timeNanoseconds"]), event)
    observed_sources = {event["source"] for event in unique_events.values()}
    if observed_sources != expected_sources:
        raise ValueError("native PIM Hello sources contradict the enabled typed interfaces")
    for port_id, address in pim_ports.items():
        if not any(event["source"] == address for event in events_by_port[port_id]):
            raise ValueError("native PIM Hello was not captured on its source-owned interface")
    return {
        "claim": "NATIVE_PIMV2_HELLO_HEADERS_ONLY",
        "sourcePortIds": sorted(pim_ports),
        "expectedSourceAddresses": sorted(expected_sources),
        "observedSourceAddresses": sorted(observed_sources),
        "uniqueHelloPackets": sorted(unique_events.values(), key=lambda event: (event["timeNanoseconds"], event["source"])),
        "rawCaptureSha256ByPort": {
            port_id: raw_hashes[by_port[port_id]["relativePath"]]
            for port_id in sorted(pim_ports)
        },
        "neighborStateVerified": False,
        "multicastForwardingVerified": False,
    }

