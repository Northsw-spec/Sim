"""Bounded classic Ethernet PCAP inspection; never synthesizes packet traffic.

Raw engine-produced .pcap bytes remain the source of truth. This parser does
not infer delivery, deduplicate frames, or pair ARP requests and replies.
PCAPng and unsupported link layers are rejected rather than guessed.
"""
from __future__ import annotations

import hashlib
from collections import Counter
import ipaddress
import re
import zlib
from pathlib import Path
from typing import Mapping

from .evidence_io import read_bounded_regular_bytes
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
    vlan_tag_types = []
    while eth_type in (0x8100, 0x88a8):
        if len(vlans) >= 2 or len(frame) < cursor + 4:
            raise ValueError("PCAP Ethernet VLAN tag is invalid or truncated")
        vlan_tag_types.append(eth_type)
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
        # Retain exact original RFC826 28-octet payload, never derived from
        # packet names, scalars or decoded textual address values.
        "rawArpHex": arp.hex(),
        "senderIPv4": str(ipaddress.IPv4Address(arp[14:18])),
        "targetMac": _mac(arp[18:24]),
        "targetIPv4": str(ipaddress.IPv4Address(arp[24:28])),
        "opcode": "request" if opcode == 1 else "reply",
        "vlanIds": vlans,
        "vlanTagTypes": vlan_tag_types,
    }


def inspect_ethernet_pcap(
    raw: bytes, *, require_pinned_inet47_original_fcs: bool = False,
) -> dict[str, Any]:
    """Parse immutable PCAP bytes, preserving bounded ARP frame metadata.

    A decoded ARP request/reply is direct evidence of *captured bytes at this
    capture point*, not proof that the message traversed an adjacent cable.

    The native INET 4.7.0 research recorder includes 4 original Ethernet
    FCS octets. Its explicitly opt-in proof verifies all recorded frames,
    not just ARP, against little-endian IEEE CRC-32. Generic DLT1 Ethernet
    PCAP does not guarantee FCS inclusion and remains unaffected by default.
    """
    if type(require_pinned_inet47_original_fcs) is not bool:
        raise ValueError("pinned native Ethernet FCS option must be a bool")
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
    count, arp_total, truncated_records, verified_fcs = 0, 0, 0, 0
    previous_native_time: int | None = None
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
        if captured_len != original_len:
            truncated_records += 1
        frame = raw[cursor:cursor + captured_len]
        cursor += captured_len
        if require_pinned_inet47_original_fcs:
            # This flag means the source is the dedicated single-run
            # INET 4.7.0 recorder, NOT arbitrary Ethernet PCAP. Its
            # original packet records are written at current simTime().
            # Enforce nondecreasing timestamps for every frame, even
            # non-ARP frames invisible to the RFC826 observations.
            native_time = sec * precision + fraction
            if previous_native_time is not None and native_time < previous_native_time:
                raise ValueError("nonmonotonic pinned native Ethernet PCAP record timestamps")
            previous_native_time = native_time
            if original_len != captured_len or len(frame) < 18:
                raise ValueError("pinned native Ethernet PCAP has missing/truncated FCS")
            actual_fcs = int.from_bytes(frame[-4:], "little")
            expected_fcs = zlib.crc32(frame[:-4]) & 0xFFFFFFFF
            if actual_fcs != expected_fcs:
                raise ValueError("pinned native Ethernet PCAP original FCS CRC32 mismatch")
            verified_fcs += 1
        arp = _ethernet_arp(frame)
        if arp is None:
            continue
        arp_total += 1
        if len(captured) < MAX_VISIBLE_ARP_FRAMES:
            captured.append({
                "captureIndex": count,
                "frameSha256": hashlib.sha256(frame).hexdigest(),
                "timeSeconds": f"{sec}.{fraction:0{digits}d}",
                "capturedBytes": captured_len,
                "originalBytes": original_len,
                **arp,
            })
    parsed = {
        "schemaVersion": 1,
        "claim": "ENGINE_CAPTURED_ETHERNET_ARP_FRAMES_ONLY",
        "linkType": "ETHERNET",
        "timePrecision": "nanoseconds" if precision == 1_000_000_000 else "microseconds",
        "packetRecords": count,
        "truncatedPacketRecords": truncated_records,
        "arpFrames": arp_total,
        "observations": captured,
        "truncatedForDisplay": arp_total > len(captured),
        "requestReplyPaired": False,
        "packetPathVerified": False,
        "neighborMappingVerified": False,
        "deliveredAtDestinationVerified": False,
    }
    if require_pinned_inet47_original_fcs:
        parsed.update({
            "nativeEthernetFcsVerified": verified_fcs == count and count > 0,
            "nativeEthernetRecordTimeOrderVerified": verified_fcs == count and count > 0,
            "nativeEthernetFcsValidatedFrames": verified_fcs,
            "nativeEthernetFcsValidatedArpFrames": arp_total,
            "pinnedInet47OriginalFcsCrc32IntegrityOnly": True,
            "ethernetPacketInstanceCausalityVerified": False,
        })
        if count == 0:
            raise ValueError("pinned Ethernet FCS gate has no native packet records")
    return parsed


_CAPTURE_PATH = re.compile(r"results/sim-ethernet-[0-9a-f]{20}\.pcap\Z")


def verify_pcap_capture_set(
    run_root: Path, captures: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    file_hashes: Mapping[str, str],
    *, allowed_wifi_paths: tuple[str, ...] = (),
    permit_empty_recorder_output: bool = False,
) -> list[dict[str, Any]]:
    """Independently replay exact, SHA-checked native capture files.

    A source owner and concrete interface identity are obtained ONLY from
    previously compiled, trusted capture declarations; the file contents
    alone cannot self-assign their topology. Missing, extra or altered
    captures fail closed. No packet pairing or delivery is inferred.
    """
    if not isinstance(run_root, Path) or not isinstance(captures, (list, tuple)):
        raise ValueError("PCAP verification needs a trusted root and capture contract")
    if type(permit_empty_recorder_output) is not bool:
        raise ValueError("empty native PCAP allowance must be an explicit bool")
    results = run_root / "results"
    if results.is_symlink() or not results.is_dir():
        raise ValueError("PCAP result directory is unavailable or symlinked")
    expected = []
    for item in captures:
        if not isinstance(item, dict):
            raise ValueError("PCAP expected capture must be a mapping")
        path = item.get("relativePath")
        if not isinstance(path, str) or not _CAPTURE_PATH.fullmatch(path):
            raise ValueError("PCAP capture path differs from generated engine contract")
        expected.append(path)
    if len(set(expected)) != len(expected):
        raise ValueError("PCAP capture paths are not unique")
    # Another *independently compiled runner-owned* capture family may
    # coexist, but untrusted source INI may never introduce extra paths.
    if (not isinstance(allowed_wifi_paths, tuple)
            or len(set(allowed_wifi_paths)) != len(allowed_wifi_paths)
            or any(not re.fullmatch(r"results/sim-wifi-[0-9a-f]{20}\.pcap", name)
                   for name in allowed_wifi_paths)):
        raise ValueError("untrusted additional native Wi-Fi capture path")
    actual = sorted("results/" + path.name for path in results.iterdir()
                    if path.suffix in (".pcap", ".pcapng"))
    if actual != sorted(expected + list(allowed_wifi_paths)):
        raise ValueError("missing or unexpected native PCAP files")
    from .pcap_icmp import inspect_ethernet_ipv4_icmp_pcap
    replayed: list[dict[str, Any]] = []
    for item in captures:
        name = item["relativePath"]
        expected_hash = file_hashes.get(name)
        if not isinstance(expected_hash, str) or not re.fullmatch(r"[a-f0-9]{64}",expected_hash):
            raise ValueError("PCAP has no trusted raw-file SHA-256")
        raw = read_bounded_regular_bytes(run_root / name, MAX_CAPTURE_BYTES)
        sha = hashlib.sha256(raw).hexdigest()
        if sha != expected_hash:
            raise ValueError("PCAP raw bytes differ from archived engine evidence")
        if not raw and permit_empty_recorder_output:
            # INET 4.7 PcapWriter.open() creates an empty file, but delays
            # the classic PCAP global header until its first writePacket().
            # A zero-byte SHA-bound recorder output is NOT a valid PCAP,
            # and is NOT independent evidence that no traffic occurred.
            # Expose an incomplete capture instead of creating fake data.
            replayed.append({
                "capture": dict(item),
                "rawSha256": sha,
                "emptyRecorderOutput": True,
                "claim": "HEADERLESS_EMPTY_NATIVE_RECORDER_OUTPUT_NO_TRAFFIC_PROOF",
                "linkType": None,
                "timePrecision": None,
                "packetRecords": None,
                "truncatedPacketRecords": None,
                "arpFrames": None,
                "observations": [],
                "truncatedForDisplay": True,
                "requestReplyPaired": False,
                "packetPathVerified": False,
                "neighborMappingVerified": False,
                "deliveredAtDestinationVerified": False,
                "icmpEcho": None,
            })
            continue
        parsed = inspect_ethernet_pcap(raw)
        echo = inspect_ethernet_ipv4_icmp_pcap(raw)
        replayed.append({
            "capture": dict(item),
            "rawSha256": sha,
            "emptyRecorderOutput": False,
            **parsed,
            "icmpEcho": echo,
        })
    return replayed


def compare_two_ethernet_arp_capture_points(
    captures: list[dict[str, Any]], document: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Report only identical ARP Ethernet *bytes* at two trusted ports.

    Even a unique hash appearing once at each independent capture point
    does NOT prove that it is the very same physical packet instance,
    forwarding path, causal delivery, or an ARP request/reply pair.
    Retransmissions with duplicate bytes are intentionally not matched.
    """
    if not isinstance(captures, list) or len(captures) != 2:
        return {
            "claim": "NO_TWO_PORT_BYTE_COMPARISON",
            "matches": [], "rawByteMatches": 0,
            "comparisonComplete": False,
            "packetIdentityVerified": False, "packetPathVerified": False,
            "arpSessionVerified": False, "requestReplyPaired": False,
        }
    first, second = captures
    a, b = first["capture"], second["capture"]
    if (a["relativePath"] == b["relativePath"]
            or a["engineInterfaceModule"] == b["engineInterfaceModule"]):
        raise ValueError("two capture points are not distinct physical interfaces")
    aa, bb = first["observations"], second["observations"]
    for row in aa + bb:
        if not isinstance(row.get("frameSha256"), str) or not re.fullmatch(
                r"[a-f0-9]{64}", row["frameSha256"]):
            raise ValueError("ARP frame lacks immutable raw-byte digest")
    # The parser retains only the earliest 500 frames per interface. A later
    # repeated frame might invalidate uniqueness, so refuse comparisons over
    # any incomplete capture instead of using a display prefix as all frames.
    if (first["truncatedForDisplay"] or second["truncatedForDisplay"]
            or first.get("truncatedPacketRecords", 0) > 0
            or second.get("truncatedPacketRecords", 0) > 0):
        return {
            "claim": "IDENTICAL_ARP_ETHERNET_BYTES_AT_TWO_CAPTURE_POINTS_ONLY",
            "matches": [], "rawByteMatches": 0,
            "declaredDirectCableId": None,
            "truncatedForDisplay": True, "comparisonComplete": False,
            "packetIdentityVerified": False, "packetPathVerified": False,
            "arpSessionVerified": False, "requestReplyPaired": False,
        }
    ac, bc = Counter(x["frameSha256"] for x in aa), Counter(x["frameSha256"] for x in bb)
    declared_cable_id = None
    if document is not None:
        first_port, second_port = a.get("sourcePortId"), b.get("sourcePortId")
        if not isinstance(first_port,str) or not isinstance(second_port,str):
            raise ValueError("capture must provide exact canonical source port identities")
        links=[r["id"] for r in document["relations"]
               if r["kind"] == "network.physical-link"
               and {r["sourceId"],r["targetId"]} == {first_port,second_port}]
        if len(links)>1:
            raise ValueError("ambiguous physical link between captured source ports")
        if links:
            declared_cable_id=links[0]
    right_unique = {x["frameSha256"]: x for x in bb if bc[x["frameSha256"]] == 1}
    matches = []
    for row in aa:
        digest = row["frameSha256"]
        if (ac[digest] != 1 or digest not in right_unique
                or row["capturedBytes"] != row["originalBytes"]):
            continue
        other = right_unique[digest]
        if other["capturedBytes"] != other["originalBytes"]:
            continue
        # SHA-256 is over the entire captured Ethernet byte string; still
        # validate the independently parsed source fields for consistency.
        if any(row[key] != other[key] for key in
               ("opcode", "senderMac", "senderIPv4", "targetMac", "targetIPv4",
                "ethernetSourceMac", "ethernetDestinationMac", "vlanIds",
                "vlanTagTypes")):
            raise ValueError("identical frame digest has contradictory ARP fields")
        matches.append({
            "frameSha256": digest,
            "opcode": row["opcode"],
            "senderIPv4": row["senderIPv4"],
            "targetIPv4": row["targetIPv4"],
            "firstInterfaceModule": a["engineInterfaceModule"],
            "firstCaptureIndex": row["captureIndex"],
            "firstTimeSeconds": row["timeSeconds"],
            "secondInterfaceModule": b["engineInterfaceModule"],
            "secondCaptureIndex": other["captureIndex"],
            "secondTimeSeconds": other["timeSeconds"],
        })
    return {
        "claim": "IDENTICAL_ARP_ETHERNET_BYTES_AT_TWO_CAPTURE_POINTS_ONLY",
        "matches": matches, "rawByteMatches": len(matches),
        "declaredDirectCableId": declared_cable_id,
        "truncatedForDisplay": False,
        "comparisonComplete": True,
        "packetIdentityVerified": False, "packetPathVerified": False,
        "arpSessionVerified": False, "requestReplyPaired": False,
    }


MAX_VISIBLE_LINK_BYTE_MATCHES = 400


def compare_declared_cable_arp_capture_bytes(
    captures: list[dict[str, Any]], document: Mapping[str, Any],
) -> dict[str, Any]:
    """Cross-reference complete, unique captured ARP bytes at v3 cable ends.

    It is intentionally an observation join, NOT a forwarding algorithm.
    The declared link is a source fact; matching frame bytes on its two
    independently configured capture interfaces are engine observations.
    Neither fact alone, nor their combination, is an end-to-end hop proof.
    """
    if document.get("schemaVersion") != 3:
        raise ValueError("multi-port capture comparison requires v3 source facts")
    if len(captures) > 8:
        raise ValueError("more than eight PCAP interfaces cannot be compared")
    by_port = {}
    for entry in captures:
        capture = entry["capture"]
        port = capture.get("sourcePortId")
        if not isinstance(port, str) or not port or port in by_port:
            raise ValueError("duplicate or missing canonical PCAP port identity")
        by_port[port] = entry
    links = set()
    seen_pairs: set[frozenset[str]] = set()
    observations = []
    compared = 0
    incomplete_cables = 0
    count = 0
    for relation in document["relations"]:
        if relation["kind"] != "network.physical-link":
            continue
        left, right = relation["sourceId"], relation["targetId"]
        if left not in by_port or right not in by_port:
            continue
        link_id = relation["id"]
        pair = frozenset((left, right))
        if left == right or pair in seen_pairs:
            raise ValueError("ambiguous or self-linked physical cable in PCAP evidence")
        if link_id in links:
            raise ValueError("duplicate canonical cable identity in PCAP evidence")
        seen_pairs.add(pair)
        links.add(link_id)
        # A capture truncated for display may hide repeated ARP frames.
        # Skip only affected cables; other fully observed cables may still
        # report genuine byte matches without claiming complete topology.
        if (by_port[left].get("emptyRecorderOutput") is True
                or by_port[right].get("emptyRecorderOutput") is True
                or by_port[left]["truncatedForDisplay"]
                or by_port[right]["truncatedForDisplay"]
                or by_port[left].get("truncatedPacketRecords", 0) > 0
                or by_port[right].get("truncatedPacketRecords", 0) > 0):
            incomplete_cables += 1
            compared += 1
            continue
        left_samples, right_samples = (
            by_port[left]["observations"], by_port[right]["observations"])
        for sample in left_samples + right_samples:
            if (not isinstance(sample.get("frameSha256"), str)
                    or not re.fullmatch(r"[a-f0-9]{64}", sample["frameSha256"])):
                raise ValueError("capture frame lacks immutable raw-byte digest")
        left_counts = Counter(sample["frameSha256"] for sample in left_samples)
        right_counts = Counter(sample["frameSha256"] for sample in right_samples)
        right_unique = {sample["frameSha256"]: sample for sample in right_samples
                        if right_counts[sample["frameSha256"]] == 1}
        for sample in left_samples:
            digest = sample["frameSha256"]
            if (left_counts[digest] != 1 or digest not in right_unique
                    or sample["capturedBytes"] != sample["originalBytes"]):
                continue
            other = right_unique[digest]
            if other["capturedBytes"] != other["originalBytes"]:
                continue
            if (sample["opcode"] != other["opcode"]
                    or sample["senderIPv4"] != other["senderIPv4"]
                    or sample["targetIPv4"] != other["targetIPv4"]
                    or sample["vlanIds"] != other["vlanIds"]
                    or sample["vlanTagTypes"] != other["vlanTagTypes"]):
                raise ValueError("equal frame digest has contradictory ARP fields")
            count += 1
            if len(observations) < MAX_VISIBLE_LINK_BYTE_MATCHES:
                observations.append({
                    "relationId": link_id,
                    "sourcePortId": left, "targetPortId": right,
                    "frameSha256": digest,
                    "opcode": sample["opcode"],
                    "senderIPv4": sample["senderIPv4"],
                    "targetIPv4": sample["targetIPv4"],
                    "sourceTimeSeconds": sample["timeSeconds"],
                    "targetTimeSeconds": other["timeSeconds"],
                })
        compared += 1
    return {
        "schemaVersion": 1,
        "claim": "IDENTICAL_ARP_CAPTURE_BYTES_ON_DECLARED_CABLES_ONLY",
        "declaredCablesCompared": compared,
        "rawByteMatches": count,
        "observations": observations,
        "truncatedForDisplay": count > len(observations)
            or any(entry["truncatedForDisplay"]
                   or entry.get("emptyRecorderOutput") is True
                   or (entry.get("truncatedPacketRecords") or 0) > 0
                   for entry in captures),
        "comparisonComplete": incomplete_cables == 0,
        "incompleteCables": incomplete_cables,
        "packetIdentityVerified": False,
        "packetPathVerified": False,
        "forwardingVerified": False,
        "arpSessionVerified": False,
        "cableDeliveryVerified": False,
    }


def select_exact_pcap_probe_source(
    captures: list[dict[str, Any]], source_module_id: str, source_port_id: str,
) -> dict[str, Any]:
    """Select the immutable v3 source *interface*, not merely its parent host.

    An INET StandardHost may own several Ethernet capture points. The
    original probe binding gives one exact sourcePortId, and only that
    capture can be used to attribute ARP/ICMP header observations.
    """
    if not isinstance(source_module_id, str) or not source_module_id:
        raise ValueError("PCAP probe lacks exact source device identity")
    if not isinstance(source_port_id, str) or not source_port_id:
        raise ValueError("PCAP probe lacks exact source interface identity")
    if not isinstance(captures, list) or len(captures) > 8:
        raise ValueError("PCAP probe capture count is not bounded")
    matches=[
        x for x in captures if isinstance(x,dict)
        and isinstance(x.get("capture"),dict)
        and x["capture"].get("sourceModuleId")==source_module_id
        and x["capture"].get("sourcePortId")==source_port_id
    ]
    if len(matches)!=1:
        raise ValueError("PCAP probe source is not one uniquely bound native interface")
    return matches[0]
