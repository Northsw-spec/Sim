"""Replay bounded native OSPFv3 headers and routed ICMPv6 packet evidence."""
from __future__ import annotations

import hashlib
import ipaddress
import struct
from pathlib import Path
from typing import Any, Mapping

from .evidence_io import read_bounded_regular_bytes
from .pcap import MAX_CAPTURE_BYTES, MAX_CAPTURE_PACKETS, _MAGIC, inspect_ethernet_pcap
from .pcap_ndp import inspect_ndp_capture


def _checksum_valid(data: bytes) -> bool:
    if len(data) % 2:
        data += b"\0"
    total = sum(value[0] for value in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def inspect_ospfv3_capture(raw: bytes) -> list[dict[str, Any]]:
    """Decode only bounded, unfragmented IPv6 packets with protocol number 89."""
    inspect_ethernet_pcap(raw, require_pinned_inet47_original_fcs=True)
    endian, _, _ = _MAGIC[raw[:4]]
    cursor, index = 24, 0
    events: list[dict[str, Any]] = []
    while cursor < len(raw):
        sec, fraction, size, original = struct.unpack_from(endian + "IIII", raw, cursor)
        cursor += 16
        index += 1
        if index > MAX_CAPTURE_PACKETS or size != original:
            raise ValueError("truncated or excessive OSPFv3 capture")
        frame = raw[cursor:cursor + size]
        cursor += size
        if len(frame) < 14:
            raise ValueError("truncated Ethernet frame")
        if frame[12:14] != b"\x86\xdd":
            continue
        if len(frame) < 58 or frame[14] >> 4 != 6:
            raise ValueError("invalid or truncated IPv6 frame")
        payload_size = int.from_bytes(frame[18:20], "big")
        if len(frame) < 54 + payload_size:
            raise ValueError("truncated IPv6 payload")
        if frame[20] != 89:
            continue
        if payload_size < 16:
            raise ValueError("truncated OSPFv3 packet header")
        payload = frame[54:54 + payload_size]
        version, packet_type, packet_size = payload[0], payload[1], int.from_bytes(payload[2:4], "big")
        if (version != 3 or packet_type not in {1, 2, 3, 4, 5}
                or packet_size != payload_size or payload[15] != 0):
            raise ValueError("invalid OSPFv3 version, type, length or reserved field")
        source = ipaddress.IPv6Address(frame[22:38])
        destination = ipaddress.IPv6Address(frame[38:54])
        if not source.is_link_local or frame[21] != 1:
            raise ValueError("OSPFv3 packet must use a link-local source and IPv6 hop limit 1")
        pseudo_header = (source.packed + destination.packed
                         + struct.pack("!I3xB", packet_size, 89))
        if not _checksum_valid(pseudo_header + payload):
            raise ValueError("invalid OSPFv3 IPv6 pseudo-header checksum")
        if packet_type == 4:
            if packet_size < 20:
                raise ValueError("truncated OSPFv3 Link State Update")
            lsa_count = int.from_bytes(payload[16:20], "big")
            if not lsa_count or lsa_count > (packet_size - 20) // 20:
                raise ValueError("OSPFv3 Link State Update must contain bounded LSAs")
            lsa_offset = 20
            for _ in range(lsa_count):
                if lsa_offset + 20 > packet_size:
                    raise ValueError("truncated OSPFv3 LSA header")
                lsa_length = int.from_bytes(payload[lsa_offset + 18:lsa_offset + 20], "big")
                if lsa_length < 20 or lsa_offset + lsa_length > packet_size:
                    raise ValueError("invalid OSPFv3 LSA length")
                lsa_offset += lsa_length
            if lsa_offset != packet_size:
                raise ValueError("OSPFv3 Link State Update length does not match its LSAs")
        event: dict[str, Any] = {
            "index": index, "seconds": sec, "fraction": fraction,
            "type": packet_type,
            "routerId": str(ipaddress.IPv4Address(payload[4:8])),
            "areaId": str(ipaddress.IPv4Address(payload[8:12])),
            "instanceId": payload[14],
            "source": str(source), "destination": str(destination),
            "sourceMac": frame[6:12].hex(":"),
            "destinationMac": frame[:6].hex(":"),
            "packetSha256": hashlib.sha256(payload).hexdigest(),
        }
        if packet_type == 1:
            if payload_size < 36:
                raise ValueError("truncated OSPFv3 Hello body")
            neighbor_bytes = payload[36:packet_size]
            if len(neighbor_bytes) % 4:
                raise ValueError("misaligned OSPFv3 Hello neighbor list")
            hello_interval = int.from_bytes(payload[24:26], "big")
            dead_interval = int.from_bytes(payload[26:28], "big")
            if hello_interval < 1 or dead_interval <= hello_interval:
                raise ValueError("invalid OSPFv3 Hello and Dead Interval values")
            event["routerPriority"] = payload[20]
            event["helloIntervalSeconds"] = hello_interval
            event["deadIntervalSeconds"] = dead_interval
            event["neighbors"] = [str(ipaddress.IPv4Address(neighbor_bytes[i:i + 4]))
                                  for i in range(0, len(neighbor_bytes), 4)]
        events.append(event)
    return events


def verify_ospfv3_observations(run_root: Path, manifest: Mapping[str, Any],
                               document: Mapping[str, Any], reachable: bool) -> dict[str, Any]:
    """Verify native neighbor hellos and the authored IPv6 routed path."""
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("OSPFv3 proof requires native PCAP capture")
    facts = document["facts"]
    ports = {item["id"]: item for item in document["elements"]
             if item.get("kind") == "network.interface"}
    instances = {fact["ownerId"]: fact["data"] for fact in facts
                 if fact["kind"] == "network.routing.ospfv3.instance"}
    interface_facts = {fact["ownerId"]: fact["data"] for fact in facts
                       if fact["kind"] == "network.routing.ospfv3.interface"}
    address_facts = {fact["ownerId"]: fact["data"] for fact in facts
                     if fact["kind"] == "network.ipv6.address"}
    probe, = (fact for fact in facts if fact["kind"] == "network.traffic.icmpv6")
    source_host = probe["ownerId"]
    target_host, = (reference["targetId"] for reference in probe["references"]
                    if reference["role"] == "destination")
    source_port, = (port_id for port_id, port in ports.items()
                    if port["parentId"] == source_host)
    target_port, = (port_id for port_id, port in ports.items()
                    if port["parentId"] == target_host)
    source_router_port = next((port_id for port_id in ports
                               if any({port_id, source_port} == {link["sourceId"], link["targetId"]}
                                      for link in document["relations"]
                                      if link["kind"] == "network.physical-link")), None)
    target_router_port = next((port_id for port_id in ports
                               if any({port_id, target_port} == {link["sourceId"], link["targetId"]}
                                      for link in document["relations"]
                                      if link["kind"] == "network.physical-link")), None)
    if source_router_port is None or target_router_port is None:
        raise ValueError("OSPFv3 endpoint cable is missing")
    source_router = ports[source_router_port]["parentId"]
    target_router = ports[target_router_port]["parentId"]
    transit_link, = (link for link in document["relations"]
                     if link["kind"] == "network.physical-link"
                     and ports[link["sourceId"]]["parentId"] in instances
                     and ports[link["targetId"]]["parentId"] in instances)
    transit_ports = {ports[transit_link["sourceId"]]["parentId"]: transit_link["sourceId"],
                     ports[transit_link["targetId"]]["parentId"]: transit_link["targetId"]}
    if set(transit_ports) != set(instances) or source_router == target_router:
        raise ValueError("OSPFv3 transit link does not join the two configured routers")

    capture_rows = manifest.get("pcapCaptures", [])
    raw_hashes = manifest.get("rawFilesSha256", {})

    def read_capture(port_id: str) -> tuple[bytes, str]:
        rows = [row for row in capture_rows if row.get("sourcePortId") == port_id]
        if len(rows) != 1:
            raise ValueError("missing unique native capture for " + port_id)
        name = rows[0].get("relativePath")
        if not isinstance(name, str):
            raise ValueError("invalid native capture path")
        raw = read_bounded_regular_bytes(run_root / name, MAX_CAPTURE_BYTES)
        digest = hashlib.sha256(raw).hexdigest()
        if raw_hashes.get(name) != digest:
            raise ValueError("native capture hash mismatch for " + port_id)
        return raw, digest

    control: dict[str, list[dict[str, Any]]] = {}
    digests: dict[str, str] = {}
    for router, port_id in transit_ports.items():
        raw, digests[port_id] = read_capture(port_id)
        control[router] = inspect_ospfv3_capture(raw)
    source_raw, digests[source_port] = read_capture(source_port)
    source_events = inspect_ndp_capture(source_raw)

    router_ids = {router: instances[router]["routerId"] for router in instances}
    hello_by_router: dict[str, dict[str, Any]] = {}
    for router, events in control.items():
        peer = next(identity for identity in instances if identity != router)
        expected_area = interface_facts[transit_ports[router]]["areaId"]
        hellos = [event for event in events if event["type"] == 1
                  and event["routerId"] == router_ids[router]
                  and event["areaId"] == expected_area]
        if reachable:
            hello, = (event for event in hellos if router_ids[peer] in event["neighbors"])
        else:
            if not hellos or any(router_ids[peer] in event["neighbors"] for event in hellos):
                raise ValueError("area-mismatch control unexpectedly formed an OSPFv3 neighbor")
            hello = hellos[0]
        expected_policy = interface_facts[transit_ports[router]]
        if (hello["helloIntervalSeconds"] != expected_policy["helloIntervalSeconds"]
                or hello["deadIntervalSeconds"] != expected_policy["deadIntervalSeconds"]
                or hello["routerPriority"] != expected_policy["routerPriority"]):
            raise ValueError("native OSPFv3 Hello does not match the typed interface facts")
        hello_by_router[router] = hello

    source_address = address_facts[source_port]["address"]
    target_address = probe["data"]["destinationAddress"]
    requests = [event for event in source_events if event["type"] == 128
                and event["source"] == source_address and event["destination"] == target_address]
    replies = [event for event in source_events if event["type"] == 129
               and event["source"] == target_address and event["destination"] == source_address]
    keys = ("identifier", "sequence", "payloadSha256")
    if not reachable:
        if not requests or replies:
            raise ValueError("OSPFv3 area mismatch did not preserve failed ICMPv6 delivery")
        return {"reachable": False, "helloByRouter": hello_by_router,
                "echoRequestCount": len(requests), "echoReplyCount": 0,
                "captureSha256": digests}

    source_transit = transit_ports[source_router]
    target_transit = transit_ports[target_router]
    target_access_raw, digests[target_router_port] = read_capture(target_router_port)
    target_access_events = inspect_ndp_capture(target_access_raw)
    target_host_raw, digests[target_port] = read_capture(target_port)
    target_host_events = inspect_ndp_capture(target_host_raw)
    source_transit_raw, digests[source_transit] = read_capture(source_transit)
    source_transit_events = inspect_ndp_capture(source_transit_raw)
    target_transit_raw, digests[target_transit] = read_capture(target_transit)
    target_transit_events = inspect_ndp_capture(target_transit_raw)
    # Both routers must have emitted an OSPFv3 Link State Update on the
    # transit link before the packet path is accepted as learned routing.
    for router, port_id in transit_ports.items():
        expected_area = interface_facts[port_id]["areaId"]
        if not any(event["type"] == 4 and event["routerId"] == router_ids[router]
                   and event["areaId"] == expected_area for event in control[router]):
            raise ValueError("missing native OSPFv3 Link State Update from " + router)

    def timestamp(event: Mapping[str, Any]) -> tuple[int, int]:
        return event["seconds"], event["fraction"]

    for request in requests:
        forwarded_from_a = [event for event in source_transit_events
                            if event["type"] == 128 and event["source"] == source_address
                            and event["destination"] == target_address
                            and all(event[key] == request[key] for key in keys)
                            and event["hopLimit"] == request["hopLimit"] - 1]
        for first in forwarded_from_a:
            forwarded_from_b = [event for event in target_access_events
                                if event["type"] == 128 and event["source"] == source_address
                                and event["destination"] == target_address
                                and all(event[key] == request[key] for key in keys)
                                and event["hopLimit"] == first["hopLimit"] - 1]
            delivered = [event for event in target_host_events
                         if event["type"] == 128 and event["source"] == source_address
                         and event["destination"] == target_address
                         and all(event[key] == request[key] for key in keys)
                         and event["hopLimit"] == first["hopLimit"] - 1]
            matching_reply = [event for event in replies
                              if timestamp(event) >= timestamp(request)
                              and all(event[key] == request[key] for key in keys)]
            for delivery in delivered:
                for reply in matching_reply:
                    reply_origins = [event for event in target_host_events
                                     if event["type"] == 129
                                     and event["source"] == target_address
                                     and event["destination"] == source_address
                                     and all(event[key] == request[key] for key in keys)
                                     and timestamp(event) >= timestamp(delivery)]
                    for reply_origin in reply_origins:
                        # Prove the echo response crossed both routers in the
                        # reverse direction and reached the original source.
                        reply_on_b_transit = [event for event in target_transit_events
                                              if event["type"] == 129
                                              and event["source"] == target_address
                                              and event["destination"] == source_address
                                              and all(event[key] == request[key] for key in keys)
                                              and event["hopLimit"] == reply_origin["hopLimit"] - 1
                                              and timestamp(event) >= timestamp(reply_origin)]
                        reply_on_a_transit = [event for event in source_transit_events
                                              if event["type"] == 129
                                              and event["source"] == target_address
                                              and event["destination"] == source_address
                                              and all(event[key] == request[key] for key in keys)
                                              and timestamp(event) >= timestamp(reply_origin)]
                        for reply_b in reply_on_b_transit:
                            for reply_a in reply_on_a_transit:
                                if (reply_a["hopLimit"] == reply_b["hopLimit"]
                                        and timestamp(reply_a) >= timestamp(reply_b)
                                        and timestamp(reply) >= timestamp(reply_a)
                                        and reply["hopLimit"] == reply_a["hopLimit"] - 1):
                                    return {"reachable": True, "helloByRouter": hello_by_router,
                                            "linkStateUpdateObserved": True, "sourceRequest": request,
                                            "routerAForward": first, "routerBForward": forwarded_from_b[0],
                                            "targetDelivery": delivery, "targetReply": reply_origin,
                                            "routerBReturn": reply_b, "routerAReturn": reply_a,
                                            "sourceReply": reply, "captureSha256": digests}
    raise ValueError("no single ICMPv6 request traversed both OSPFv3 routers with a matching reply")
