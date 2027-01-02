"""Independent replay of bounded RIPng messages from hash-bound native PCAP."""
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
_RIPNG_ROUTERS = ipaddress.IPv6Address("ff02::9")
_UDP_PORT = 521
_MAX_MESSAGES = 500


def inspect_ripng_capture(raw: bytes) -> list[dict[str, Any]]:
    """Decode complete IPv6/UDP RIPng datagrams, checking native framing and checksums."""
    framing = inspect_ethernet_pcap(raw, require_pinned_inet47_original_fcs=True)
    if framing["truncatedPacketRecords"]:
        raise ValueError("truncated native RIPng capture")
    endian, precision, _digits = _MAGIC[raw[:4]]
    cursor, packet_index, events = 24, 0, []
    while cursor < len(raw):
        seconds, fraction, size, original = struct.unpack_from(endian + "IIII", raw, cursor)
        cursor += 16
        packet_index += 1
        frame_with_fcs = raw[cursor:cursor + size]
        cursor += size
        if size != original or len(frame_with_fcs) < 18:
            raise ValueError("incomplete native RIPng Ethernet record")
        frame = frame_with_fcs[:-4]
        ethertype, offset, vlan_count = int.from_bytes(frame[12:14], "big"), 14, 0
        while ethertype in (0x8100, 0x88A8):
            if vlan_count >= 2 or len(frame) < offset + 4:
                raise ValueError("invalid or excessive RIPng capture VLAN tags")
            ethertype = int.from_bytes(frame[offset + 2:offset + 4], "big")
            offset += 4
            vlan_count += 1
        if ethertype != 0x86DD:
            continue
        if len(frame) < offset + 40 or frame[offset] >> 4 != 6:
            raise ValueError("invalid IPv6 header in native RIPng capture")
        payload_length = int.from_bytes(frame[offset + 4:offset + 6], "big")
        next_header, hop_limit = frame[offset + 6], frame[offset + 7]
        if payload_length < 8 or offset + 40 + payload_length > len(frame):
            raise ValueError("truncated IPv6 datagram in native RIPng capture")
        if next_header != 17:
            continue
        source = ipaddress.IPv6Address(frame[offset + 8:offset + 24])
        destination = ipaddress.IPv6Address(frame[offset + 24:offset + 40])
        udp_start = offset + 40
        source_port, destination_port, udp_length, checksum = struct.unpack_from("!HHHH", frame, udp_start)
        if udp_length != payload_length or udp_length < 12:
            raise ValueError("invalid RIPng UDP length")
        udp = frame[udp_start:udp_start + udp_length]
        if source_port != _UDP_PORT and destination_port != _UDP_PORT:
            continue
        pseudo = source.packed + destination.packed + struct.pack("!I3xB", udp_length, 17)
        if checksum == 0 or not _checksum_valid(pseudo + udp):
            raise ValueError("invalid RIPng IPv6 UDP checksum")
        payload = udp[8:]
        command, version, reserved = payload[0], payload[1], int.from_bytes(payload[2:4], "big")
        if (not source.is_link_local or hop_limit == 0 or version != 1 or reserved != 0
                or command not in (1, 2) or (len(payload) - 4) % 20):
            raise ValueError("invalid RFC 2080 RIPng header, source, or hop limit")
        if ((command == 1 and destination_port != _UDP_PORT)
                or (command == 2 and source_port != _UDP_PORT)):
            raise ValueError("RIPng request or response uses an invalid UDP port")
        if destination != _RIPNG_ROUTERS and not destination.is_link_local:
            raise ValueError("RIPng datagram destination is outside link-local scope")
        if destination.is_multicast and hop_limit != 255:
            raise ValueError("multicast RIPng datagram does not use hop limit 255")
        entries = []
        for index in range(4, len(payload), 20):
            address = ipaddress.IPv6Address(payload[index:index + 16])
            route_tag = int.from_bytes(payload[index + 16:index + 18], "big")
            prefix_length, metric = payload[index + 18], payload[index + 19]
            if metric == 0xFF:
                if route_tag != 0 or prefix_length != 0 or (
                        not address.is_unspecified and not address.is_link_local):
                    raise ValueError("invalid RIPng next-hop route entry")
                entries.append({"type": "next-hop", "address": str(address),
                                "prefixLength": prefix_length, "routeTag": route_tag,
                                "metric": metric})
            else:
                if (prefix_length > 128 or not 1 <= metric <= 16
                        or address.is_link_local or address.is_multicast):
                    raise ValueError("invalid RIPng route-entry prefix or metric")
                entries.append({"type": "prefix", "address": str(address),
                                "prefixLength": prefix_length, "routeTag": route_tag,
                                "metric": metric})
        events.append({
            "captureIndex": packet_index,
            "timeNanoseconds": seconds * 1_000_000_000
                              + fraction * (1 if precision == 1_000_000_000 else 1000),
            "command": "request" if command == 1 else "response",
            "version": version, "source": str(source), "destination": str(destination),
            "sourcePort": source_port, "destinationPort": destination_port,
            "hopLimit": hop_limit, "entries": entries,
            "frameSha256": hashlib.sha256(frame_with_fcs).hexdigest(),
        })
        if len(events) > _MAX_MESSAGES:
            raise ValueError("RIPng capture exceeds the bounded message limit")
    return events


def verify_ripng_captures(root: Path, manifest: Mapping[str, Any],
                          document: Mapping[str, Any], *, expect_exchange: bool) -> dict[str, Any]:
    """Replay both transit-interface captures against explicit RIPng source facts."""
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("RIPng native packet capture was not requested")
    if type(expect_exchange) is not bool:
        raise TypeError("RIPng expected exchange must be a bool")
    elements = {item["id"]: item for item in document["elements"]}
    router_ids = {item["id"] for item in document["elements"]
                  if item.get("kind") == "network.device"
                  and item.get("properties", {}).get("binding", {}).get("nedType") == "inet.node.inet.Router"}
    router_links = [row for row in document["relations"] if row.get("kind") == "network.physical-link"
                    and elements[row["sourceId"]].get("parentId") in router_ids
                    and elements[row["targetId"]].get("parentId") in router_ids]
    if len(router_ids) != 2 or len(router_links) != 1:
        raise ValueError("RIPng replay received an unexpected router-pair topology")
    peer_ports = {router_links[0]["sourceId"], router_links[0]["targetId"]}
    interfaces = [fact for fact in document["facts"]
                  if fact.get("kind") == "network.routing.ripng.interface" and fact.get("kindVersion") == 1]
    if ({fact.get("ownerId") for fact in interfaces if fact.get("ownerId") in peer_ports} != peer_ports
            or len(interfaces) != 4):
        raise ValueError("RIPng replay source lacks one policy per router interface")
    peer_policy = {fact["ownerId"]: fact["data"]["mode"] for fact in interfaces
                   if fact.get("ownerId") in peer_ports}
    disabled_ports = {port for port, mode in peer_policy.items() if mode == "NoRIP"}
    if expect_exchange and disabled_ports:
        raise ValueError("RIPng positive proof has a disabled peer interface")
    if not expect_exchange and len(disabled_ports) != 1:
        raise ValueError("RIPng negative proof requires one typed peer interface disabled")

    captures = manifest.get("pcapCaptures")
    raw_hashes = manifest.get("rawFilesSha256")
    if not isinstance(captures, list) or not isinstance(raw_hashes, Mapping):
        raise ValueError("RIPng native capture inventory is missing")
    by_port = {item.get("sourcePortId"): item for item in captures if isinstance(item, Mapping)}
    if any(port not in by_port for port in peer_ports):
        raise ValueError("RIPng peer interface has no native Ethernet capture")
    addresses = {fact["ownerId"]: ipaddress.IPv6Address(fact["data"]["address"])
                 for fact in document["facts"] if fact.get("kind") == "network.ipv6.address"
                 and fact.get("kindVersion") == 1}
    router_by_port = {port: elements[port]["parentId"] for port in peer_ports}
    host_prefix_by_router = {}
    for link in document["relations"]:
        if link.get("kind") != "network.physical-link":
            continue
        left, right = link["sourceId"], link["targetId"]
        for router_port, other_port in ((left, right), (right, left)):
            owner = elements[router_port].get("parentId")
            if owner in router_ids and other_port not in peer_ports:
                host_prefix_by_router[owner] = ipaddress.IPv6Network((addresses[router_port], 64), strict=False)
    if set(host_prefix_by_router) != router_ids:
        raise ValueError("RIPng replay lacks one host-facing prefix per router")
    events_by_port, hashes = {}, {}
    for port in sorted(peer_ports):
        relative = by_port[port].get("relativePath")
        if not isinstance(relative, str) or not _CAPTURE.fullmatch(relative):
            raise ValueError("RIPng capture path differs from the product contract")
        digest = raw_hashes.get(relative)
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("RIPng capture lacks a trusted raw hash")
        raw = read_bounded_regular_bytes(root / relative, MAX_CAPTURE_BYTES)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("RIPng capture differs from the hash-bound native source")
        events_by_port[port] = inspect_ripng_capture(raw)
        hashes[port] = digest
    all_events = [event for rows in events_by_port.values() for event in rows]
    advertised = {
        ipaddress.IPv6Network((entry["address"], entry["prefixLength"]), strict=False)
        for event in all_events if event["command"] == "response"
        for entry in event["entries"] if entry["type"] == "prefix" and entry["metric"] < 16
    }
    if expect_exchange:
        if not all_events or not any(event["command"] == "response" and event["entries"]
                                     for event in all_events):
            raise ValueError("native RIPng response entries were not observed on the router transit link")
        if not all(any(event["command"] == "response" for event in events_by_port[port])
                   for port in peer_ports):
            raise ValueError("RIPng response was not observed on both peer interfaces")
        observed_sources = {event["source"] for event in all_events}
        if len(observed_sources) != 2:
            raise ValueError("native RIPng exchange did not observe both router sources")
        if not set(host_prefix_by_router.values()) <= advertised:
            raise ValueError("native RIPng exchange lacks an authored host-facing prefix")
    else:
        if not all_events or not all(any(event["command"] == "response" for event in events_by_port[port])
                                     for port in peer_ports):
            raise ValueError("RIPng disabled-peer control lacks native one-way advertisements")
        if len({event["source"] for event in all_events}) != 1:
            raise ValueError("RIPng disabled-peer control observed an unexpected second router source")
        enabled_router = router_by_port[next(iter(peer_ports - disabled_ports))]
        disabled_router = router_by_port[next(iter(disabled_ports))]
        if (host_prefix_by_router[enabled_router] not in advertised
                or host_prefix_by_router[disabled_router] in advertised):
            raise ValueError("RIPng disabled-peer control advertises unexpected host prefixes")
    return {"claim": "NATIVE_RFC2080_RIPNG_MESSAGES_AND_HOP_LIMIT",
            "peerPortIds": sorted(peer_ports), "expectedExchange": expect_exchange,
            "messageCountByPort": {port: len(events_by_port[port]) for port in sorted(peer_ports)},
            "messagesByPort": events_by_port, "rawCaptureSha256ByPort": hashes,
            "advertisedHostPrefixes": sorted(str(p) for p in advertised
                                              if p in host_prefix_by_router.values())}
