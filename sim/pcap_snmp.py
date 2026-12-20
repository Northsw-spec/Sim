"""Independent BER and Ethernet replay for the bounded SNMPv2c GET profile."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from pathlib import Path
from typing import Any, Mapping

from .duration_values import duration_seconds
from .evidence_io import read_bounded_regular_bytes
from .inet_snmp_binding import SYS_NAME, UNKNOWN_OBJECT
from .pcap import MAX_CAPTURE_BYTES
from .pcap_udp import parse_ethernet_ipv4_udp_pcap


def _tlv(data: bytes, pos: int, tag: int) -> tuple[bytes, int]:
    if pos + 2 > len(data) or data[pos] != tag:
        raise ValueError("SNMP BER tag is invalid")
    size = data[pos + 1]
    end = pos + 2 + size
    if size >= 128 or end > len(data):
        raise ValueError("SNMP BER length is outside the profile")
    return data[pos + 2:end], end


def _fields(data: bytes, tags: tuple[int, ...]) -> list[bytes]:
    values, pos = [], 0
    for tag in tags:
        value, pos = _tlv(data, pos, tag)
        values.append(value)
    if pos != len(data):
        raise ValueError("SNMP BER contains trailing fields")
    return values


def _decode(payload: bytes, reply: bool, oid: str, name: str) -> int:
    body, = _fields(payload, (0x30,))
    version, community, pdu = _fields(body, (2, 4, 0xa2 if reply else 0xa0))
    if version != b"\x01" or community != b"public":
        raise ValueError("SNMP version or community differs from the profile")
    request_id, status, index, bindings = _fields(pdu, (2, 2, 2, 0x30))
    if len(request_id) != 1 or not 1 <= request_id[0] <= 100 or status != b"\0" or index != b"\0":
        raise ValueError("SNMP request identifier or error fields are invalid")
    binding, = _fields(bindings, (0x30,))
    tag = 5 if not reply else 4 if oid == SYS_NAME else 0x80
    encoded_oid, value = _fields(binding, (6, tag))
    expected_oid = bytes((43, 6, 1, 2, 1, 1, 5 if oid == SYS_NAME else 99, 0))
    expected_value = name.encode("ascii") if reply and oid == SYS_NAME else b""
    if oid not in (SYS_NAME, UNKNOWN_OBJECT) or encoded_oid != expected_oid or value != expected_value:
        raise ValueError("SNMP OID or value differs from the source contract")
    return request_id[0]


def verify_snmp_capture(root: Path, manifest: Mapping[str, Any], document: Mapping[str, Any]) -> dict[str, Any]:
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("SNMP capture was not requested")
    facts = document["facts"]
    agent, = (f for f in facts if (f["kind"], f["kindVersion"]) == ("network.service.snmp-agent", 1))
    manager, = (f for f in facts if (f["kind"], f["kindVersion"]) == ("network.traffic.snmp-get", 1))
    mp, = (r["targetId"] for r in manager["references"] if r["role"] == "interface")
    ap, = (r["targetId"] for r in agent["references"] if r["role"] == "interface")
    addresses = {f["ownerId"]: str(ipaddress.IPv4Address(f["data"]["address"]))
                 for f in facts if (f["kind"], f["kindVersion"]) == ("network.ipv4.address", 1)}
    mi, ai = addresses[mp], addresses[ap]
    capture, = (item for item in manifest["pcapCaptures"] if item.get("sourcePortId") == mp)
    relative = capture.get("relativePath")
    if not isinstance(relative, str) or not re.fullmatch(r"results/sim-ethernet-[0-9a-f]{20}\.pcap", relative):
        raise ValueError("SNMP capture path is outside the generated contract")
    digest = manifest.get("rawFilesSha256", {}).get(relative)
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("SNMP capture has no trusted SHA-256")
    raw = read_bounded_regular_bytes(root / relative, MAX_CAPTURE_BYTES)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("SNMP capture hash mismatch")
    packets = parse_ethernet_ipv4_udp_pcap(raw, require_pinned_inet47_original_fcs=True)
    data = manager["data"]
    if len(packets) != 2 * data["samples"]:
        raise ValueError("SNMP capture has missing or unexpected datagrams")
    start = int(duration_seconds(data["startTime"]) * 1_000_000_000)
    observations = []
    for index in range(data["samples"]):
        request, response = packets[2 * index:2 * index + 2]
        scheduled = start + index * data["intervalSeconds"] * 1_000_000_000
        if (request["sourceIPv4"] != mi or request["destinationIPv4"] != ai
                or request["destinationPort"] != 161 or request["sourcePort"] <= 0
                or response["sourceIPv4"] != ai or response["destinationIPv4"] != mi
                or response["sourcePort"] != 161 or response["destinationPort"] != request["sourcePort"]
                or response["sourceMac"] != request["destinationMac"]
                or response["destinationMac"] != request["sourceMac"]
                or not scheduled <= request["timeNanoseconds"] <= response["timeNanoseconds"] <= scheduled + 10_000_000):
            raise ValueError("SNMP endpoints or timing differ from the source contract")
        args = data["objectId"], agent["data"]["systemName"]
        request_id = _decode(request["payload"], False, *args)
        if request_id != index + 1 or _decode(response["payload"], True, *args) != request_id:
            raise ValueError("SNMP response does not match the request identifier")
        observations.append({"requestIndex": request["captureIndex"], "responseIndex": response["captureIndex"],
                             "requestId": request_id, "objectId": args[0], "noSuchObject": args[0] != SYS_NAME})
    return {"captureSha256": digest, "exchanges": observations}
