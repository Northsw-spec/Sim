"""Replay bounded NTPv4 unicast exchanges from native Ethernet captures."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from pathlib import Path
from typing import Any, Mapping

from .duration_values import duration_seconds
from .evidence_io import read_bounded_regular_bytes
from .pcap import MAX_CAPTURE_BYTES
from .pcap_udp import parse_ethernet_ipv4_udp_pcap

EPOCH = 3900000000
SCALE = 1 << 32


def _stamp(payload: bytes, offset: int) -> int:
    return int.from_bytes(payload[offset:offset + 8], "big")


def _capture_stamp(ns: int) -> int:
    return EPOCH * SCALE + ns * SCALE // 1_000_000_000


def verify_ntp_capture(root: Path, manifest: Mapping[str, Any], document: Mapping[str, Any]
                       ) -> dict[str, Any]:
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("NTP capture was not requested")
    facts = document["facts"]
    server, = (f for f in facts if (f["kind"], f["kindVersion"]) == ("network.service.ntp-server", 2))
    client, = (f for f in facts if (f["kind"], f["kindVersion"]) == ("network.traffic.ntp-query", 1))
    cp, = (r["targetId"] for r in client["references"] if r["role"] == "interface")
    sp, = (r["targetId"] for r in server["references"] if r["role"] == "interface")
    addresses = {f["ownerId"]: str(ipaddress.IPv4Address(f["data"]["address"]))
                 for f in facts if (f["kind"], f["kindVersion"]) == ("network.ipv4.address", 1)}
    ci, si = addresses[cp], addresses[sp]
    capture, = (item for item in manifest["pcapCaptures"] if item.get("sourcePortId") == cp)
    relative = capture.get("relativePath")
    if not isinstance(relative, str) or not re.fullmatch(r"results/sim-ethernet-[0-9a-f]{20}\.pcap", relative):
        raise ValueError("NTP capture path is outside the generated contract")
    digest = manifest.get("rawFilesSha256", {}).get(relative)
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("NTP capture has no trusted SHA-256")
    raw = read_bounded_regular_bytes(root / relative, MAX_CAPTURE_BYTES)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("NTP capture hash mismatch")
    packets = parse_ethernet_ipv4_udp_pcap(raw, require_pinned_inet47_original_fcs=True)
    respond = server["data"]["respond"]
    samples = client["data"]["samples"]
    if len(packets) != samples * (2 if respond else 1):
        raise ValueError("NTP capture has missing or unexpected datagrams")
    offset_ms = server["data"]["offsetMs"]
    start_ns = int(duration_seconds(client["data"]["startTime"]) * 1_000_000_000)
    observations = []
    previous_time = -1
    for index in range(samples):
        request = packets[index * (2 if respond else 1)]
        payload = request["payload"]
        if (len(payload) != 48 or payload[:4] != bytes([0x23, 0, 4, 0])
                or payload[4:40] != bytes(36) or request["sourceIPv4"] != ci
                or request["destinationIPv4"] != si or request["destinationPort"] != 123
                or request["sourcePort"] <= 0 or request["timeNanoseconds"] < previous_time):
            raise ValueError("NTP request header or endpoints differ from the profile")
        t1 = _stamp(payload, 40)
        scheduled = _capture_stamp(start_ns + index * 16_000_000_000)
        # The first packet can wait for ARP on the direct Ethernet link.
        if abs(t1 - scheduled) > SCALE // 1000 or abs(
                t1 - _capture_stamp(request["timeNanoseconds"])) > SCALE // 200:
            raise ValueError("NTP transmit timestamp differs from the scheduled poll")
        previous_time = request["timeNanoseconds"]
        row = {"requestIndex": request["captureIndex"], "transmitTimestamp": t1}
        if respond:
            reply = packets[index * 2 + 1]
            data = reply["payload"]
            if (len(data) != 48 or data[:4] != bytes([0x24, 1, 4, 236])
                    or data[12:16] != b"GPS\x00" or _stamp(data, 24) != t1
                    or reply["sourceIPv4"] != si or reply["destinationIPv4"] != ci
                    or reply["sourcePort"] != 123 or reply["destinationPort"] != request["sourcePort"]
                    or reply["sourceMac"] != request["destinationMac"]
                    or reply["destinationMac"] != request["sourceMac"]
                    or reply["timeNanoseconds"] < previous_time):
                raise ValueError("NTP reply does not match the request or server contract")
            t2, t3 = _stamp(data, 32), _stamp(data, 40)
            t4 = _capture_stamp(reply["timeNanoseconds"])
            # Check the server clock against the observed return time and the
            # four-timestamp offset. This profile has a direct, low-delay link.
            offset = ((t2 - t1) + (t3 - t4)) * 1000 / (2 * SCALE)
            delay = ((t4 - t1) - (t3 - t2)) * 1000 / SCALE
            if (t2 != t3 or _stamp(data, 16) != t2 or abs(offset - offset_ms) > 5
                    or not -5 <= delay <= 5):
                raise ValueError("NTP clock offset or delay differs from the source contract")
            row.update(replyIndex=reply["captureIndex"], offsetMs=offset, roundTripMs=delay)
            previous_time = reply["timeNanoseconds"]
        observations.append(row)
    return {"captureSha256": digest, "requests": samples, "replies": samples if respond else 0,
            "serverOffsetMs": offset_ms, "exchanges": observations}
