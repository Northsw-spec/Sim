"""Decode bounded native Ethernet IPv6/ICMPv6 captures for on-link ND evidence.

Only unfragmented IPv6 with ICMPv6 as the immediate next header is covered.
No traffic is generated or inferred from configuration.
"""
from __future__ import annotations

import hashlib
import ipaddress
import struct
from pathlib import Path
from typing import Any, Mapping

from .pcap import _MAGIC, MAX_CAPTURE_BYTES, MAX_CAPTURE_PACKETS, inspect_ethernet_pcap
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
        result["target"] = str(ipaddress.IPv6Address(payload[8:24]))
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
    captures = [c for c in manifest["pcapCaptures"] if c["sourcePortId"] == source_fact["ownerId"]]
    if len(captures) != 1 or manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("missing exact source-interface capture")
    name = captures[0]["relativePath"]
    raw = read_bounded_regular_bytes(run_root / name, MAX_CAPTURE_BYTES)
    if hashlib.sha256(raw).hexdigest() != manifest["rawFilesSha256"].get(name):
        raise ValueError("native capture hash mismatch")
    events = inspect_ndp_capture(raw)
    requests = [e for e in events if e["type"] == 128 and e["source"] == source
                and e["destination"] == target]
    replies = [e for e in events if e["type"] == 129 and e["source"] == target
               and e["destination"] == source]
    if not reachable:
        if requests or replies:
            raise ValueError("isolated destination unexpectedly exchanged IPv6 echo")
        return {"source": source, "target": target, "isolatedEchoAbsent": True,
                "captureSha256": hashlib.sha256(raw).hexdigest()}
    multicast = ipaddress.IPv6Address(int(ipaddress.IPv6Address("ff02::1:ff00:0")) |
                                     (int(ipaddress.IPv6Address(target)) & 0xffffff))
    for req in requests:
        for rep in replies:
            if (rep["index"] <= req["index"] or any(rep[k] != req[k] for k in
                    ("identifier", "sequence", "payloadSha256"))
                    or rep["sourceMac"] != req["destinationMac"]
                    or rep["destinationMac"] != req["sourceMac"]):
                continue
            for ns in events:
                if not (ns["type"] == 135 and (ns["source"] == source or ipaddress.IPv6Address(ns["source"]).is_link_local) and ns["target"] == target
                        and ns["destination"] == str(multicast) and ns["sourceMac"] == req["sourceMac"]):
                    continue
                for na in events:
                    if (na["type"] == 136 and na["solicited"]
                            and (na["source"] == target or ipaddress.IPv6Address(na["source"]).is_link_local)
                            and na["destination"] == ns["source"] and na["target"] == target
                            and na["sourceMac"] == req["destinationMac"]
                            and na["targetLinkLayerOption"] == req["destinationMac"]
                            # INET 4.7 may emit the solicited NA to Ethernet
                            # broadcast. Require its advertised target MAC and
                            # the actual echo next-hop MAC to agree.
                            and na["destinationMac"] in {req["sourceMac"], "ff:ff:ff:ff:ff:ff"}
                            and ns["index"] < na["index"] < req["index"]):
                        return {"source": source, "target": target, "neighborSolicitation": ns,
                                "neighborAdvertisement": na, "echoRequest": req, "echoReply": rep,
                                "captureSha256": hashlib.sha256(raw).hexdigest()}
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

    def capture(port):
        item, = (c for c in manifest["pcapCaptures"] if c["sourcePortId"] == port)
        name = item["relativePath"]
        raw = read_bounded_regular_bytes(run_root / name, MAX_CAPTURE_BYTES)
        digest = hashlib.sha256(raw).hexdigest()
        if digest != manifest["rawFilesSha256"].get(name):
            raise ValueError("native routing capture hash mismatch")
        return inspect_ndp_capture(raw), digest

    first, first_hash = capture(source_port)
    second, second_hash = capture(router_port)
    requests = [e for e in first if e["type"] == 128 and e["source"] == source
                and e["destination"] == target]
    replies = [e for e in first if e["type"] == 129 and e["source"] == target
               and e["destination"] == source]
    keys = ("identifier", "sequence", "payloadSha256")
    for req in requests:
        for forwarded in second:
            if (forwarded["type"] != 128 or forwarded["source"] != source
                    or forwarded["destination"] != target
                    or any(forwarded[k] != req[k] for k in keys)
                    or forwarded["hopLimit"] != req["hopLimit"] - 1
                    or forwarded["sourceMac"] == req["sourceMac"]
                    or (forwarded["seconds"], forwarded["fraction"]) < (req["seconds"], req["fraction"])):
                continue
            matching = [rep for rep in replies if rep["index"] > req["index"]
                        and all(rep[k] == req[k] for k in keys)]
            if reachable and not matching or not reachable and replies:
                continue
            return {"source": source, "target": target, "nextHop": str(gateway),
                    "sourceRequest": req, "routerForwardedRequest": forwarded,
                    "sourceReply": matching[0] if reachable else None,
                    "sourceCaptureSha256": first_hash, "routerCaptureSha256": second_hash,
                    "returnEchoAbsent": not replies}
    raise ValueError("no matching native routed IPv6 request and expected return behavior")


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
    item, = (c for c in manifest["pcapCaptures"] if c["sourcePortId"] == client["ownerId"])
    name = item["relativePath"]
    raw = read_bounded_regular_bytes(run_root / name, MAX_CAPTURE_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != manifest["rawFilesSha256"].get(name):
        raise ValueError("native SLAAC capture hash mismatch")
    events = inspect_ndp_capture(raw)
    policy = ad["data"]
    prefix = ipaddress.IPv6Network(policy["prefix"])
    target = str(ipaddress.IPv6Address(address["data"]["address"]))
    if probe["data"]["destinationAddress"] != target:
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
    for ra in advertisements:
        for ns in dad:
            if ns["index"] <= ra["index"]:
                continue
            for req in requests:
                if (req["index"] <= ns["index"] or req["source"] != ns["target"]
                        or req["sourceMac"] != ns["sourceMac"] or req["destinationMac"] != ra["sourceMac"]):
                    continue
                for rep in events:
                    if (rep["type"] == 129 and rep["index"] > req["index"]
                            and rep["source"] == target and rep["destination"] == req["source"]
                            and rep["sourceMac"] == req["destinationMac"]
                            and rep["destinationMac"] == req["sourceMac"]
                            and all(rep[k] == req[k] for k in ("identifier", "sequence", "payloadSha256"))):
                        return {"advertisement": ra, "globalDad": ns, "echoRequest": req,
                                "echoReply": rep, "captureSha256": digest}
    raise ValueError("no ordered native RA, global DAD and SLAAC-sourced echo exchange: " + repr(events[:12]))
