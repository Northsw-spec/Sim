"""Conservative IPv4/ICMP Echo decoding from exact native Ethernet PCAP bytes.

RFC 791 IPv4 and RFC 792 ICMP headers are parsed only when the *entire*
captured IPv4 datagram is available with both valid Internet checksums.
No IPv4 reassembly, packet forwarding, network simulation or RTT estimation.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import struct
from collections import Counter
from decimal import Decimal
from typing import Any

from .pcap import _MAGIC, MAX_CAPTURE_BYTES, MAX_CAPTURE_PACKETS, MAX_FRAME_BYTES

MAX_VISIBLE_ECHO_FRAMES = 500
MAX_VISIBLE_ECHO_CANDIDATES = 250


def _checksum_valid(data: bytes) -> bool:
    if len(data) % 2:
        data += b"\x00"
    total = sum((data[i] << 8) | data[i+1] for i in range(0,len(data),2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total == 0xffff


def _decode_icmp_echo(frame: bytes) -> dict[str, Any] | None:
    if len(frame) < 14:
        raise ValueError("Ethernet packet is truncated")
    etype = int.from_bytes(frame[12:14], "big")
    cursor = 14
    vlans = []
    vlan_tag_types = []
    while etype in (0x8100, 0x88a8):
        if len(vlans) >= 2 or len(frame) < cursor + 4:
            raise ValueError("Ethernet VLAN tag is truncated or excessive")
        vlan_tag_types.append(etype)
        vlans.append(int.from_bytes(frame[cursor:cursor + 2], "big") & 0x0fff)
        etype = int.from_bytes(frame[cursor + 2:cursor + 4], "big")
        cursor += 4
    if etype != 0x0800:
        return None
    if len(frame) < cursor + 20:
        raise ValueError("IPv4 header is truncated")
    start = cursor
    first = frame[start]
    ihl = (first & 15)*4
    if first >> 4 != 4 or ihl < 20 or len(frame) < start + ihl:
        raise ValueError("IPv4 version or header length is invalid")
    total_len = int.from_bytes(frame[start+2:start+4], "big")
    if total_len < ihl or len(frame) < start + total_len:
        raise ValueError("IPv4 datagram is truncated or has invalid total length")
    fragment = int.from_bytes(frame[start+6:start+8], "big")
    if fragment & 0x8000:
        # RFC 791 Flags bit 0 is reserved and MUST be zero. A checksum-
        # corrected malformed datagram is still not a valid IPv4 Echo claim.
        raise ValueError("IPv4 reserved fragmentation flag is set")
    if fragment & 0x3fff:
        # Without reassembly an ICMP header is not a complete echo message.
        return None
    if frame[start+9] != 1:
        return None
    ipv4_header = frame[start:start+ihl]
    if not _checksum_valid(ipv4_header):
        raise ValueError("IPv4 checksum does not match captured original bytes")
    icmp = frame[start+ihl:start+total_len]
    if len(icmp) < 8:
        raise ValueError("ICMP header is truncated")
    if not _checksum_valid(icmp):
        raise ValueError("ICMP checksum does not match captured original bytes")
    typ, code = icmp[:2]
    if typ not in (0, 8) or code != 0:
        return None
    ident, seq = struct.unpack_from("!HH",icmp,4)
    return {
        "opcode": "request" if typ == 8 else "reply",
        "sourceIPv4": str(ipaddress.IPv4Address(frame[start+12:start+16])),
        "destinationIPv4": str(ipaddress.IPv4Address(frame[start+16:start+20])),
        "sourceMac": ":".join(f"{n:02x}" for n in frame[6:12]),
        "destinationMac": ":".join(f"{n:02x}" for n in frame[:6]),
        "ttlObservedAtCapture": frame[start+8],
        "ipv4Identifier": int.from_bytes(frame[start+4:start+6],"big"),
        "icmpIdentifier": ident,
        "icmpSequence": seq,
        "payloadSha256": hashlib.sha256(icmp[8:]).hexdigest(),
        "frameSha256": hashlib.sha256(frame).hexdigest(),
        "vlanIds": vlans,
        "vlanTagTypes": vlan_tag_types,
        "ipv4HeaderChecksumValid": True,
        "icmpChecksumValid": True,
    }


def inspect_ethernet_ipv4_icmp_pcap(raw: bytes) -> dict[str, Any]:
    """Summarize bounded complete native PCAP ICMP Echo bytes, no fake RTT."""
    if not isinstance(raw,bytes):
        raise TypeError("ICMP PCAP parser requires immutable bytes")
    if len(raw)>MAX_CAPTURE_BYTES:
        raise ValueError("ICMP PCAP exceeds bounded size")
    if len(raw)<24 or raw[:4] not in _MAGIC:
        raise ValueError("not a supported classic Ethernet PCAP")
    endian,precision,digits=_MAGIC[raw[:4]]
    major,minor,_zone,_sigfigs,snaplen,linktype=struct.unpack_from(endian+"HHIIII",raw,4)
    if major!=2 or minor!=4 or not 1<=snaplen<=MAX_FRAME_BYTES or linktype!=1:
        raise ValueError("ICMP PCAP version, snaplen or link type is unsupported")
    cursor,packets,requests,replies,truncated = 24,0,0,0,0
    observed=[]
    while cursor < len(raw):
        if len(raw)-cursor<16:
            raise ValueError("ICMP PCAP packet header is truncated")
        sec,fraction,caplen,origlen=struct.unpack_from(endian+"IIII",raw,cursor)
        cursor+=16
        if (fraction>=precision or caplen>origlen or caplen>snaplen
                or caplen<14 or origlen<14 or caplen>len(raw)-cursor):
            raise ValueError("ICMP PCAP packet length/timestamp invalid")
        packets+=1
        if packets>MAX_CAPTURE_PACKETS:
            raise ValueError("ICMP PCAP exceeds bounded packet count")
        frame=raw[cursor:cursor+caplen]
        cursor+=caplen
        if caplen!=origlen:
            truncated+=1
            continue
        echo=_decode_icmp_echo(frame)
        if echo is None:
            continue
        if echo["opcode"]=="request": requests+=1
        else: replies+=1
        if len(observed)<MAX_VISIBLE_ECHO_FRAMES:
            observed.append({
                "captureIndex": packets,
                "timeSeconds": f"{sec}.{fraction:0{digits}d}",
                "capturedBytes": caplen,
                **echo,
            })
    return {
        "schemaVersion": 1,
        "claim": "ENGINE_CAPTURED_CHECKSUM_VALID_IPV4_ICMP_ECHO_BYTES_ONLY",
        "packetRecords": packets,
        "echoRequests": requests,
        "echoReplies": replies,
        "truncatedPacketRecords": truncated,
        "observations": observed,
        "truncatedForDisplay": requests+replies>len(observed),
        "ipv4Reassembled": False,
        "packetPathVerified": False,
        "perRequestReplyMatched": False,
        "rttVerified": False,
        "requestTtlWasUserApplied": False,
    }


def unique_echo_header_candidates(icmp: dict[str, Any]) -> dict[str, Any]:
    """Report unambiguous reversed ICMP Echo headers in ONE native capture.

    RFC 792 identifier, sequence, and exact reply payload can establish a
    unique *header candidate* if observed once each. They cannot establish
    causal ICMP delivery, request/reply packet object equality, measured RTT,
    or a route without more kernel/transport evidence.
    """
    if icmp.get("claim") != "ENGINE_CAPTURED_CHECKSUM_VALID_IPV4_ICMP_ECHO_BYTES_ONLY":
        raise ValueError("ICMP Echo comparison requires checked native PCAP samples")
    samples=icmp.get("observations")
    if not isinstance(samples,list) or len(samples)>MAX_VISIBLE_ECHO_FRAMES:
        raise ValueError("ICMP comparison requires bounded native observations")
    # Visibility is not completeness: either a hidden 501st Echo or a
    # snaplen-truncated *non-Echo* frame can conceal a duplicate request
    # or reply. The UI prefix and the parser's decoder counts alone cannot
    # authorize uniqueness. Missing or inconsistent parser counters fail
    # closed as well.
    if (icmp.get("truncatedForDisplay") is not False
            or type(icmp.get("truncatedPacketRecords")) is not int
            or icmp["truncatedPacketRecords"] != 0
            or type(icmp.get("echoRequests")) is not int
            or type(icmp.get("echoReplies")) is not int
            or icmp["echoRequests"] < 0 or icmp["echoReplies"] < 0
            or icmp["echoRequests"] + icmp["echoReplies"] != len(samples)):
        return {
            "claim": "UNIQUE_ICMP_ECHO_HEADER_CANDIDATES_IN_ONE_PCAP_ONLY",
            "uniqueHeaderCandidates": 0, "observations": [],
            "truncatedForDisplay": True, "comparisonComplete": False,
            "packetPathVerified": False, "packetIdentityVerified": False,
            "rttVerified": False, "causalRequestReplyVerified": False,
        }
    requests=[s for s in samples if s["opcode"]=="request"]
    replies=[s for s in samples if s["opcode"]=="reply"]
    def key(s: dict[str,Any],reverse: bool=False):
        return (
            s["destinationIPv4"] if reverse else s["sourceIPv4"],
            s["sourceIPv4"] if reverse else s["destinationIPv4"],
            s["icmpIdentifier"],s["icmpSequence"],s["payloadSha256"],
            tuple(s["vlanIds"]), tuple(s["vlanTagTypes"]),
        )
    request_counts=Counter(key(s) for s in requests)
    reply_counts=Counter(key(s,True) for s in replies)
    unique_replies={key(s,True):s for s in replies if reply_counts[key(s,True)]==1}
    candidates=[]
    for req in requests:
        k=key(req)
        if request_counts[k]!=1 or k not in unique_replies:
            continue
        rep=unique_replies[k]
        if Decimal(rep["timeSeconds"]) < Decimal(req["timeSeconds"]):
            continue
        if len(candidates)<MAX_VISIBLE_ECHO_CANDIDATES:
            candidates.append({
                "identifier": req["icmpIdentifier"],
                "sequence": req["icmpSequence"],
                "sourceIPv4": req["sourceIPv4"],
                "destinationIPv4": req["destinationIPv4"],
                "payloadSha256": req["payloadSha256"],
                "vlanIds": req["vlanIds"],
                "vlanTagTypes": req["vlanTagTypes"],
                "requestFrameSha256": req["frameSha256"],
                "replyFrameSha256": rep["frameSha256"],
                "requestCaptureIndex": req["captureIndex"],
                "replyCaptureIndex": rep["captureIndex"],
                "requestTimeSeconds": req["timeSeconds"],
                "replyTimeSeconds": rep["timeSeconds"],
            })
    return {
        "claim": "UNIQUE_ICMP_ECHO_HEADER_CANDIDATES_IN_ONE_PCAP_ONLY",
        "uniqueHeaderCandidates": len(candidates),
        "observations": candidates,
        "truncatedForDisplay": False,
        "comparisonComplete": True,
        "packetPathVerified": False,
        "packetIdentityVerified": False,
        "rttVerified": False,
        "causalRequestReplyVerified": False,
    }


MAX_VISIBLE_CABLE_ECHO_BYTE_MATCHES = 250


def compare_declared_cable_icmp_echo_capture_bytes(
    captures: list[dict[str, Any]], document: dict[str, Any],
) -> dict[str, Any]:
    """Cross-reference complete, checksum-valid ICMP Echo Ethernet bytes.

    Every capture must already be bound to a source-v3 physical interface and
    replayed from the engine's hashed raw PCAP. An identical Ethernet-frame
    digest on two distinct ends of one declared cable is an observation at
    both ports, NOT causal delivery, packet identity, RTT or a hop sequence.

    Unique frame-byte matches are considered ONLY when the two complete
    capture observation sets are available: late hidden duplicates or
    snaplen-truncated records must not manufacture uniqueness.
    """
    claim = "IDENTICAL_CHECKSUM_VALID_ICMP_ECHO_BYTES_ON_DECLARED_CABLES_ONLY"
    if not isinstance(document, dict) or document.get("schemaVersion") != 3:
        raise ValueError("ICMP cable comparison requires a canonical v3 source")
    if not isinstance(captures, list) or len(captures) > 8:
        raise ValueError("ICMP cable comparison needs at most eight capture points")

    def result(*, compared: int = 0, count: int = 0,
               observations: list[dict[str, Any]] | None = None,
               truncated: bool = False, complete: bool = True,
               incomplete_cables: int = 0) -> dict[str, Any]:
        return {
            "schemaVersion": 1,
            "claim": claim,
            "declaredCablesCompared": compared,
            "rawFrameByteMatches": count,
            "observations": observations if observations is not None else [],
            "truncatedForDisplay": truncated,
            "comparisonComplete": complete,
            "incompleteCables": incomplete_cables,
            "packetIdentityVerified": False,
            "packetPathVerified": False,
            "cableDeliveryVerified": False,
            "icmpRequestReplyPaired": False,
            "rttVerified": False,
        }

    by_port: dict[str, dict[str, Any]] = {}
    for entry in captures:
        if not isinstance(entry, dict):
            raise ValueError("ICMP cable capture must be an observation record")
        capture = entry.get("capture")
        echo = entry.get("icmpEcho")
        if not isinstance(capture, dict) or not isinstance(echo, dict):
            raise ValueError("ICMP cable capture lacks native input identity")
        port = capture.get("sourcePortId")
        if not isinstance(port, str) or not port or port in by_port:
            raise ValueError("ICMP cable capture has duplicate or missing source port")
        if echo.get("claim") != "ENGINE_CAPTURED_CHECKSUM_VALID_IPV4_ICMP_ECHO_BYTES_ONLY":
            raise ValueError("ICMP cable capture has no native checksum-verified evidence")
        if (type(echo.get("truncatedForDisplay")) is not bool
                or type(echo.get("truncatedPacketRecords")) is not int):
            raise ValueError("ICMP cable capture has ambiguous completeness markers")
        by_port[port] = echo

    # Compare each physical cable independently. A missing capture suffix on
    # one unrelated port cannot create a false match, nor should it erase
    # fully observed frame-byte matches on a separate physical cable.
    compared, incomplete_cables, total = 0, 0, 0
    observations: list[dict[str, Any]] = []
    relation_ids: set[str] = set()
    seen_pairs: set[frozenset[str]] = set()
    for relation in document["relations"]:
        if relation["kind"] != "network.physical-link":
            continue
        left_port, right_port = relation["sourceId"], relation["targetId"]
        if left_port not in by_port or right_port not in by_port:
            continue
        pair = frozenset((left_port, right_port))
        if (left_port == right_port or pair in seen_pairs
                or relation["id"] in relation_ids):
            raise ValueError("ambiguous physical cable for ICMP capture points")
        seen_pairs.add(pair)
        relation_ids.add(relation["id"])
        compared += 1
        if any(by_port[port]["truncatedForDisplay"] or
               by_port[port]["truncatedPacketRecords"] > 0
               for port in (left_port, right_port)):
            incomplete_cables += 1
            continue
        left_samples = by_port[left_port]["observations"]
        right_samples = by_port[right_port]["observations"]
        if (len(left_samples) > MAX_VISIBLE_ECHO_FRAMES
                or len(right_samples) > MAX_VISIBLE_ECHO_FRAMES):
            raise ValueError("ICMP cable samples exceed the inspection limit")

        for sample in left_samples + right_samples:
            digest = sample.get("frameSha256")
            if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
                raise ValueError("ICMP cable sample lacks a valid frame digest")
            if not sample.get("ipv4HeaderChecksumValid") or not sample.get("icmpChecksumValid"):
                raise ValueError("ICMP cable sample has no validated IPv4 and ICMP checksums")
        left_counts = Counter(sample["frameSha256"] for sample in left_samples)
        right_counts = Counter(sample["frameSha256"] for sample in right_samples)
        right_unique = {sample["frameSha256"]: sample for sample in right_samples
                        if right_counts[sample["frameSha256"]] == 1}
        for sample in left_samples:
            digest = sample["frameSha256"]
            if left_counts[digest] != 1 or digest not in right_unique:
                continue
            other = right_unique[digest]
            for field in ("opcode", "sourceIPv4", "destinationIPv4",
                          "icmpIdentifier", "icmpSequence", "payloadSha256",
                          "vlanIds", "vlanTagTypes", "capturedBytes"):
                if sample[field] != other[field]:
                    raise ValueError("identical ICMP frame hash has contradictory fields")
            total += 1
            if len(observations) < MAX_VISIBLE_CABLE_ECHO_BYTE_MATCHES:
                observations.append({
                    "relationId": relation["id"],
                    "firstPortId": left_port, "secondPortId": right_port,
                    "frameSha256": digest,
                    "opcode": sample["opcode"],
                    "sourceIPv4": sample["sourceIPv4"],
                    "destinationIPv4": sample["destinationIPv4"],
                    "identifier": sample["icmpIdentifier"],
                    "sequence": sample["icmpSequence"],
                    "payloadSha256": sample["payloadSha256"],
                    "firstCaptureIndex": sample["captureIndex"],
                    "secondCaptureIndex": other["captureIndex"],
                    "firstTimeSeconds": sample["timeSeconds"],
                    "secondTimeSeconds": other["timeSeconds"],
                })
    return result(compared=compared, count=total, observations=observations,
                  truncated=total > len(observations) or incomplete_cables > 0,
                  complete=incomplete_cables == 0,
                  incomplete_cables=incomplete_cables)
