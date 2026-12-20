"""Independent replay of bounded RFC 5424 syslog datagrams."""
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


def verify_syslog_capture(root: Path, manifest: Mapping[str, Any], document: Mapping[str, Any]) -> dict[str, Any]:
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("Syslog capture was not requested")
    facts = document["facts"]
    server, = (f for f in facts if (f["kind"], f["kindVersion"]) == ("network.service.syslog-collector", 1))
    client, = (f for f in facts if (f["kind"], f["kindVersion"]) == ("network.traffic.syslog-send", 1))
    cp, = (r["targetId"] for r in client["references"] if r["role"] == "interface")
    sp, = (r["targetId"] for r in server["references"] if r["role"] == "interface")
    addresses = {f["ownerId"]: str(ipaddress.IPv4Address(f["data"]["address"]))
                 for f in facts if (f["kind"], f["kindVersion"]) == ("network.ipv4.address", 1)}
    ci, si = addresses[cp], addresses[sp]
    capture, = (item for item in manifest["pcapCaptures"] if item.get("sourcePortId") == cp)
    relative = capture.get("relativePath")
    if not isinstance(relative, str) or not re.fullmatch(r"results/sim-ethernet-[0-9a-f]{20}\.pcap", relative):
        raise ValueError("Syslog capture path is outside the generated contract")
    digest = manifest.get("rawFilesSha256", {}).get(relative)
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("Syslog capture has no trusted SHA-256")
    raw = read_bounded_regular_bytes(root / relative, MAX_CAPTURE_BYTES)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Syslog capture hash mismatch")
    packets = parse_ethernet_ipv4_udp_pcap(raw, require_pinned_inet47_original_fcs=True)
    data = client["data"]
    if len(packets) != data["messageCount"]:
        raise ValueError("Syslog capture has missing or unexpected datagrams")
    priority = data["facility"] * 8 + data["severity"]
    start_ns = int(duration_seconds(data["startTime"]) * 1_000_000_000)
    observations = []
    for index, packet in enumerate(packets, 1):
        # The sender emits NILVALUE timestamp and structured data, with an
        # incrementing MSGID. The first frame may wait briefly for ARP.
        expected = f"<{priority}>1 - {ci} Sim - event{index} - {data['messageText']}".encode("ascii")
        scheduled = start_ns + (index - 1) * 1_000_000_000
        if (packet["sourceIPv4"] != ci or packet["destinationIPv4"] != si
                or packet["destinationPort"] != 514 or packet["sourcePort"] <= 0
                or packet["payload"] != expected
                or not scheduled <= packet["timeNanoseconds"] <= scheduled + 10_000_000):
            raise ValueError("Syslog datagram differs from the source contract")
        observations.append({"captureIndex": packet["captureIndex"], "priority": priority,
                             "accepted": data["severity"] <= server["data"]["maxSeverity"]})
    return {"captureSha256": digest, "messages": len(packets), "observations": observations}
