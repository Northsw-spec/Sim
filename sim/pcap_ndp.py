"""Decode bounded native Ethernet IPv6/ICMPv6 captures for on-link ND evidence.

Only unfragmented IPv6 with ICMPv6 as the immediate next header is covered.
No traffic is generated or inferred from configuration.
"""
from __future__ import annotations

import hashlib
import heapq
import ipaddress
import struct
from pathlib import Path
from typing import Any, Mapping

from .pcap import _MAGIC, MAX_CAPTURE_BYTES, MAX_CAPTURE_PACKETS, inspect_ethernet_pcap, verify_pcap_capture_set
from .evidence_io import read_bounded_regular_bytes


def _checksum(data: bytes) -> bool:
    data += b"\0" if len(data) % 2 else b""
    total = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total == 65535


def frame_mac(raw: bytes) -> str:
    return raw.hex(":")


def _frame(frame: bytes) -> dict[str, Any] | None:
    if len(frame) < 14:
        raise ValueError("truncated Ethernet frame")
    if frame[12:14] != b"\x86\xdd":
        return None
    if len(frame) < 54 or frame[14] >> 4 != 6:
        raise ValueError("invalid IPv6 header")
    size = int.from_bytes(frame[18:20], "big")
    if len(frame) < 54 + size:
        raise ValueError("truncated IPv6 payload")
    if frame[20] != 58:
        return None
    payload = frame[54:54 + size]
    if len(payload) < 8:
        raise ValueError("truncated ICMPv6 header")
    typ, code = payload[:2]
    if typ not in (128, 129, 134, 135, 136):
        return None
    source, destination = frame[22:38], frame[38:54]
    pseudo = source + destination + struct.pack("!I3xB", size, 58)
    if code != 0:
        raise ValueError("invalid ICMPv6 code")
    # INET 4.7.0 Icmpv6::insertChecksum serializes the ICMP chunk alone.
    # Preserve the distinction from RFC 4443 pseudoheader validation.
    if _checksum(pseudo + payload):
        checksum_basis = "IPV6_PSEUDOHEADER"
    elif _checksum(payload):
        checksum_basis = "INET_4_7_ICMP_BYTES_ONLY"
    else:
        raise ValueError("invalid native ICMPv6 checksum")
    result = {"type": typ, "source": str(ipaddress.IPv6Address(source)),
              "destination": str(ipaddress.IPv6Address(destination)), "hopLimit": frame[21],
              "sourceMac": frame[6:12].hex(":"), "destinationMac": frame[:6].hex(":"),
              "checksumBasis": checksum_basis}
    if typ == 134:
        if len(payload) < 16 or frame[21] != 255 or not ipaddress.IPv6Address(source).is_link_local:
            raise ValueError("invalid Router Advertisement header")
        result["routerLifetime"] = int.from_bytes(payload[6:8], "big")
        prefixes = []
        cursor = 16
        while cursor < len(payload):
            if cursor + 2 > len(payload) or not payload[cursor + 1]:
                raise ValueError("invalid Router Advertisement option")
            option_type, units = payload[cursor], payload[cursor + 1]
            end = cursor + units * 8
            if end > len(payload):
                raise ValueError("truncated Router Advertisement option")
            if option_type == 3:
                if units != 4 or payload[cursor + 2] > 128:
                    raise ValueError("invalid advertised prefix")
                length, flags = payload[cursor + 2:cursor + 4]
                address = ipaddress.IPv6Address(payload[cursor + 16:end])
                prefix = str(ipaddress.IPv6Network((address, length), strict=False))
                prefixes.append({"prefix": prefix, "onLink": bool(flags & 0x80),
                                 "autonomous": bool(flags & 0x40),
                                 "validLifetime": int.from_bytes(payload[cursor + 4:cursor + 8], "big"),
                                 "preferredLifetime": int.from_bytes(payload[cursor + 8:cursor + 12], "big")})
            cursor = end
        result["prefixes"] = prefixes
    elif typ in (135, 136):
        if len(payload) < 24 or frame[21] != 255:
            raise ValueError("invalid Neighbor Discovery header or hop limit")
        target = ipaddress.IPv6Address(payload[8:24])
        if target.is_multicast or target.is_unspecified:
            raise ValueError("invalid Neighbor Discovery target")
        result["target"] = str(target)
        result["solicited"] = bool(payload[4] & 0x40) if typ == 136 else False
        # Reject malformed ND options, including zero-length loops.
        cursor = 24
        link_options = {}
        while cursor < len(payload):
            if cursor + 2 > len(payload) or not payload[cursor + 1]:
                raise ValueError("invalid Neighbor Discovery option")
            option_type, units = payload[cursor], payload[cursor + 1]
            if option_type in (1, 2):
                if units != 1 or option_type in link_options:
                    raise ValueError("invalid or duplicate ND link-layer option")
                link_options[option_type] = frame_mac(payload[cursor + 2:cursor + 8])
            cursor += 8 * units
            if cursor > len(payload):
                raise ValueError("truncated Neighbor Discovery option")
        if typ == 135 and source == bytes(16):
            solicited_node = int(ipaddress.IPv6Address("ff02::1:ff00:0")) | (int(target) & 0xffffff)
            if 1 in link_options or int.from_bytes(destination, "big") != solicited_node:
                raise ValueError("invalid duplicate address detection solicitation")
        if typ == 136 and (source == bytes(16) or (result["solicited"] and destination[0] == 255)):
            raise ValueError("invalid Neighbor Advertisement source or solicited destination")
        result["sourceLinkLayerOption"] = link_options.get(1)
        result["targetLinkLayerOption"] = link_options.get(2)
    else:
        result.update(identifier=int.from_bytes(payload[4:6], "big"),
                      sequence=int.from_bytes(payload[6:8], "big"),
                      payloadSha256=hashlib.sha256(payload[8:]).hexdigest())
    return result


def inspect_ndp_capture(raw: bytes) -> list[dict[str, Any]]:
    # Validate the original pinned recorder's FCS and monotonically ordered
    # timestamps before interpreting any payload. DAD is not address resolution.
    inspect_ethernet_pcap(raw, require_pinned_inet47_original_fcs=True)
    endian, _, _ = _MAGIC[raw[:4]]
    cursor, index = 24, 0
    events = []
    while cursor < len(raw):
        sec, fraction, size, original = struct.unpack_from(endian + "IIII", raw, cursor)
        cursor += 16
        index += 1
        if index > MAX_CAPTURE_PACKETS or size != original:
            raise ValueError("truncated or excessive native capture")
        frame = raw[cursor:cursor + size]
        cursor += size
        event = _frame(frame[:-4])
        if event is not None:
            events.append({"index": index, "seconds": sec, "fraction": fraction, **event})
    return events


def _capture_reader(root, manifest, elements):
    """Validate the complete recorder contract before reading any selected path."""
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("IPv6 evidence requires explicitly requested PCAP capture")
    captures = manifest["pcapCaptures"]
    hashes = manifest["rawFilesSha256"]
    verify_pcap_capture_set(root, captures, hashes)
    precision = None

    def read(port):
        nonlocal precision
        item, = (c for c in captures if c["sourcePortId"] == port)
        owner = elements[port].get("parentId")
        if not owner or elements[port]["kind"] != "network.interface" or item.get("sourceModuleId") != owner:
            raise ValueError("IPv6 recorder owner differs from the declared interface")
        name = item["relativePath"]
        raw = read_bounded_regular_bytes(root / name, MAX_CAPTURE_BYTES)
        digest = hashlib.sha256(raw).hexdigest()
        if digest != hashes.get(name):
            raise ValueError("native IPv6 capture hash mismatch")
        resolution = _MAGIC[raw[:4]][1]
        if precision is not None and precision != resolution:
            raise ValueError("cannot order IPv6 events with mixed PCAP timestamp resolutions")
        precision = resolution
        return inspect_ndp_capture(raw), digest

    return read


def _echo_identity(event):
    return event["identifier"], event["sequence"], event["payloadSha256"]


def verify_ipv6_observations(run_root: Path, manifest: Mapping[str, Any],
                             document: Mapping[str, Any], reachable: bool) -> dict[str, Any]:
    facts = document["facts"]
    probe, = (f for f in facts if f["kind"] == "network.traffic.icmpv6")
    elements = {e["id"]: e for e in document["elements"]}
    source_host = probe["ownerId"]
    source_fact, = (f for f in facts if f["kind"] == "network.ipv6.address"
                    and elements[f["ownerId"]]["parentId"] == source_host)
    source = str(ipaddress.IPv6Address(source_fact["data"]["address"]))
    target = str(ipaddress.IPv6Address(probe["data"]["destinationAddress"]))
    target_host, = (r["targetId"] for r in probe["references"] if r["role"] == "destination")
    target_fact, = (f for f in facts if f["kind"] == "network.ipv6.address"
                    and elements[f["ownerId"]]["parentId"] == target_host)
    if type(reachable) is not bool or target_fact["data"]["address"] != target or source == target:
        raise ValueError("IPv6 probe does not identify a distinct destination interface")
    events, digest = _capture_reader(run_root, manifest, elements)(source_fact["ownerId"])
    requests = [e for e in events if e["type"] == 128 and e["source"] == source
                and e["destination"] == target]
    replies = [e for e in events if e["type"] == 129 and e["source"] == target
               and e["destination"] == source]
    if not reachable:
        if requests or replies:
            raise ValueError("isolated destination unexpectedly exchanged IPv6 echo")
        return {"source": source, "target": target, "isolatedEchoAbsent": True,
                "captureSha256": digest}
    multicast = ipaddress.IPv6Address(int(ipaddress.IPv6Address("ff02::1:ff00:0")) |
                                     (int(ipaddress.IPv6Address(target)) & 0xffffff))
    # Keep only prefixes already seen in capture order. Broadcast NAs from
    # INET are matched through their advertised MAC and solicitation address.
    solicitations = {}
    neighbors = {}
    pending = {}
    for event in events:
        kind = event["type"]
        src, dst = event["source"], event["destination"]
        smac, dmac = event["sourceMac"], event["destinationMac"]
        if (kind == 135 and event["target"] == target and dst == str(multicast)
                and (src == source or ipaddress.IPv6Address(src).is_link_local)
                and event["sourceLinkLayerOption"] in (None, smac)):
            solicitations[src] = event
        elif (kind == 136 and event["solicited"] and event["target"] == target
              and (src == target or ipaddress.IPv6Address(src).is_link_local)
              and event["targetLinkLayerOption"] == smac):
            ns = solicitations.get(dst)
            if ns and dmac in (ns["sourceMac"], "ff:ff:ff:ff:ff:ff"):
                neighbors[ns["sourceMac"], smac] = ns, event
        elif kind == 128 and src == source and dst == target and (smac, dmac) in neighbors:
            pending[_echo_identity(event), smac, dmac] = (*neighbors[smac, dmac], event)
        elif kind == 129 and src == target and dst == source:
            match = pending.get((_echo_identity(event), dmac, smac))
            if match:
                ns, na, req = match
                return {"source": source, "target": target, "neighborSolicitation": ns,
                        "neighborAdvertisement": na, "echoRequest": req, "echoReply": event,
                        "captureSha256": digest}
    summary = events[:10]
    raise ValueError("no ordered, matching NS/NA and ICMPv6 echo exchange on source interface: "
                     + repr(summary))


def verify_ipv6_routing(run_root: Path, manifest: Mapping[str, Any],
                        document: Mapping[str, Any], reachable: bool) -> dict[str, Any]:
    """Prove a source-bound IPv6 request crossed the declared router interface."""
    facts = document["facts"]
    probe, = (f for f in facts if f["kind"] == "network.traffic.icmpv6")
    elements = {e["id"]: e for e in document["elements"]}
    source_host = probe["ownerId"]
    source_route, = (f for f in facts if f["kind"] == "network.ipv6.static-route"
                     and f["ownerId"] == source_host)
    source_port, = (r["targetId"] for r in source_route["references"]
                    if r["role"] == "outgoing-interface")
    gateway = ipaddress.IPv6Address(source_route["data"]["nextHop"])
    gateway_fact, = (f for f in facts if f["kind"] == "network.ipv6.address"
                     and ipaddress.IPv6Address(f["data"]["address"]) == gateway)
    router = elements[gateway_fact["ownerId"]]["parentId"]
    target_host, = (r["targetId"] for r in probe["references"] if r["role"] == "destination")
    target_fact, = (f for f in facts if f["kind"] == "network.ipv6.address"
                    and elements[f["ownerId"]]["parentId"] == target_host)
    target_port = target_fact["ownerId"]
    link, = (r for r in document["relations"] if r["kind"] == "network.physical-link"
             and target_port in (r["sourceId"], r["targetId"]))
    router_port = link["targetId"] if link["sourceId"] == target_port else link["sourceId"]
    if elements[router_port]["parentId"] != router:
        raise ValueError("destination is not connected to the declared next-hop router")
    source_fact, = (f for f in facts if f["kind"] == "network.ipv6.address"
                    and f["ownerId"] == source_port)
    source = str(ipaddress.IPv6Address(source_fact["data"]["address"]))
    target = str(ipaddress.IPv6Address(probe["data"]["destinationAddress"]))

    if (type(reachable) is not bool or elements[source_port]["parentId"] != source_host
            or target_fact["data"]["address"] != target or source == target
            or router_port == gateway_fact["ownerId"]
            or not any(link["kind"] == "network.physical-link"
                       and {link["sourceId"], link["targetId"]} == {source_port, gateway_fact["ownerId"]}
                       for link in document["relations"])):
        raise ValueError("IPv6 route does not connect the declared source, gateway and destination")
    capture = _capture_reader(run_root, manifest, elements)
    first, first_hash = capture(source_port)
    second, second_hash = capture(router_port)
    requests = [e for e in first if e["type"] == 128 and e["source"] == source
                and e["destination"] == target]
    replies = [e for e in first if e["type"] == 129 and e["source"] == target
               and e["destination"] == source]
    if not reachable and replies:
        raise ValueError("unexpected IPv6 reply in missing-return control")
    # Both streams are monotonic. At equal timestamps, process source
    # requests before forwarding and replies after it, preserving source order.
    def stamp(event):
        return event["seconds"], event["fraction"]

    pending = {}
    forwarded = {}
    source_stream = ((stamp(e), 0, e) for e in requests)
    router_stream = ((stamp(e), 1, e) for e in second if e["type"] == 128)
    # Compare replies separately so equal timestamps retain source capture order.
    for _, side, event in heapq.merge(source_stream, router_stream, key=lambda row: row[0]):
        if event["source"] != source or event["destination"] != target or event["type"] != 128:
            continue
        identity = _echo_identity(event)
        if not side:
            pending.setdefault((identity, event["hopLimit"]), event)
            continue
        req = pending.get((identity, event["hopLimit"] + 1))
        if not req or not event["hopLimit"] or event["sourceMac"] == req["sourceMac"]:
            continue
        forwarded.setdefault(identity, (req, event))
    if not reachable and forwarded:
        req, packet = next(iter(forwarded.values()))
        reply = None
    else:
        for reply in replies:
            pair = forwarded.get(_echo_identity(reply))
            if not pair:
                continue
            req, packet = pair
            if (reply["index"] > req["index"] and stamp(reply) >= stamp(packet)
                    and reply["destinationMac"] == req["sourceMac"]
                    and reply["sourceMac"] == req["destinationMac"]):
                break
        else:
            raise ValueError("no matching native routed IPv6 request and expected return behavior")
    return {"source": source, "target": target, "nextHop": str(gateway),
            "sourceRequest": req, "routerForwardedRequest": packet,
            "sourceReply": reply, "sourceCaptureSha256": first_hash,
            "routerCaptureSha256": second_hash, "returnEchoAbsent": not replies}


def verify_ipv6_slaac(run_root: Path, manifest: Mapping[str, Any],
                      document: Mapping[str, Any], autonomous: bool) -> dict[str, Any]:
    """Replay the advertisement and the address actually used by the client."""
    facts = document["facts"]
    client, = (f for f in facts if f["kind"] == "network.ipv6.slaac-client")
    ad, = (f for f in facts if f["kind"] == "network.ipv6.router-advertisement")
    address, = (f for f in facts if f["kind"] == "network.ipv6.address")
    probe, = (f for f in facts if f["kind"] == "network.traffic.icmpv6")
    elements = {e["id"]: e for e in document["elements"]}
    if (client["references"] != [{"role": "advertising-interface", "targetId": ad["ownerId"]}]
            or address["ownerId"] != ad["ownerId"]
            or probe["ownerId"] != elements[client["ownerId"]]["parentId"]
            or ad["data"]["autonomous"] is not autonomous):
        raise ValueError("SLAAC proof does not match the authored link")
    if type(autonomous) is not bool or not any(
            link["kind"] == "network.physical-link"
            and {link["sourceId"], link["targetId"]} == {client["ownerId"], ad["ownerId"]}
            for link in document["relations"]):
        raise ValueError("SLAAC client and advertising interface must share a link")
    events, digest = _capture_reader(run_root, manifest, elements)(client["ownerId"])
    policy = ad["data"]
    prefix = ipaddress.IPv6Network(policy["prefix"])
    target = str(ipaddress.IPv6Address(address["data"]["address"]))
    if (probe["data"]["destinationAddress"] != target
            or probe["references"] != [{"role": "destination",
                                       "targetId": elements[ad["ownerId"]]["parentId"]}]):
        raise ValueError("SLAAC probe must target the advertising router")
    advertisements = [e for e in events if e["type"] == 134
                      and e["routerLifetime"] == policy["routerLifetime"]
                      and any(all(p[k] == policy[k] for k in
                                  ("prefix", "onLink", "autonomous", "validLifetime", "preferredLifetime"))
                              for p in e["prefixes"])]
    if not advertisements:
        raise ValueError("no matching native Router Advertisement")
    dad = [e for e in events if e["type"] == 135 and e["source"] == "::"
           and ipaddress.IPv6Address(e["target"]) in prefix]
    requests = [e for e in events if e["type"] == 128
                and ipaddress.IPv6Address(e["source"]) in prefix and e["destination"] == target]
    if not autonomous:
        if dad or requests:
            raise ValueError("non-autonomous prefix unexpectedly produced a global address")
        return {"advertisement": advertisements[0], "globalDadAbsent": True,
                "globalEchoAbsent": True, "captureSha256": digest}
    # Each DAD must follow an advertisement from the router actually used
    # for the echo. Index events instead of enumerating all possible chains.
    routers = {}
    addresses = {}
    pending = {}
    matching_ads = {e["index"] for e in advertisements}
    for event in events:
        smac, dmac = event["sourceMac"], event["destinationMac"]
        if event["index"] in matching_ads:
            routers.setdefault(smac, event)
        elif event["type"] == 135 and event["source"] == "::":
            addresses[event["target"], smac] = event
        elif (event["type"] == 128 and event["destination"] == target
              and ipaddress.IPv6Address(event["source"]) in prefix and event["source"] != target):
            ra = routers.get(dmac)
            ns = addresses.get((event["source"], smac))
            if ra and ns and ra["index"] < ns["index"]:
                pending[_echo_identity(event), event["source"], smac, dmac] = ra, ns, event
        elif event["type"] == 129 and event["source"] == target:
            match = pending.get((_echo_identity(event), event["destination"], dmac, smac))
            if match:
                ra, ns, req = match
                return {"advertisement": ra, "globalDad": ns, "echoRequest": req,
                        "echoReply": event, "captureSha256": digest}
    raise ValueError("no ordered native RA, global DAD and SLAAC-sourced echo exchange: " + repr(events[:12]))
