"""Independent replay of bounded TFTP octet reads from native Ethernet captures."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from pathlib import Path
from typing import Any, Mapping

from .evidence_io import read_bounded_regular_bytes
from .pcap import MAX_CAPTURE_BYTES
from .pcap_udp import parse_ethernet_ipv4_udp_pcap


def verify_tftp_capture(root: Path, manifest: Mapping[str, Any], document: Mapping[str, Any]
                        ) -> dict[str, Any]:
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("TFTP capture was not requested")
    facts = document["facts"]
    server, = (f for f in facts if (f["kind"], f["kindVersion"]) == ("network.service.tftp-server", 1))
    client, = (f for f in facts if (f["kind"], f["kindVersion"]) == ("network.traffic.tftp-read", 1))
    interface, = (r["targetId"] for r in client["references"] if r["role"] == "interface")
    server_interface, = (r["targetId"] for r in server["references"] if r["role"] == "interface")
    addresses = {f["ownerId"]: str(ipaddress.IPv4Address(f["data"]["address"]))
                 for f in facts if (f["kind"], f["kindVersion"]) == ("network.ipv4.address", 1)}
    client_ip, server_ip = addresses[interface], addresses[server_interface]
    capture, = (item for item in manifest["pcapCaptures"] if item.get("sourcePortId") == interface)
    relative = capture.get("relativePath")
    if not isinstance(relative, str) or not re.fullmatch(r"results/sim-ethernet-[0-9a-f]{20}\.pcap", relative):
        raise ValueError("TFTP capture path is outside the generated contract")
    expected_hash = manifest.get("rawFilesSha256", {}).get(relative)
    if not isinstance(expected_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_hash):
        raise ValueError("TFTP capture has no trusted SHA-256")
    raw = read_bounded_regular_bytes(root / relative, MAX_CAPTURE_BYTES)
    if hashlib.sha256(raw).hexdigest() != expected_hash:
        raise ValueError("TFTP capture hash mismatch")
    packets = parse_ethernet_ipv4_udp_pcap(raw, require_pinned_inet47_original_fcs=True)
    if not packets:
        raise ValueError("TFTP capture contains no UDP packets")
    request = packets[0]
    client_name = client["data"]["fileName"].encode("ascii")
    server_name = server["data"]["fileName"].encode("ascii")
    content = server["data"]["fileText"].encode("ascii")
    client_port = request["sourcePort"]
    if (request["sourceIPv4"] != client_ip or request["destinationIPv4"] != server_ip
            or request["destinationPort"] != 69 or client_port == 69
            or request["payload"] != b"\x00\x01" + client_name + b"\x00octet\x00"):
        raise ValueError("TFTP RRQ differs from the explicit source contract")
    matches = client_name == server_name
    if matches:
        # RFC 1350 terminates with a short block, including an empty block
        # when the file size is an exact multiple of 512.
        chunks = [content[i:i + 512] for i in range(0, len(content), 512)]
        if len(content) % 512 == 0:
            chunks.append(b"")
        expected = []
        for number, chunk in enumerate(chunks, 1):
            block = number.to_bytes(2, "big")
            expected.extend([(True, b"\x00\x03" + block + chunk),
                             (False, b"\x00\x04" + block)])
    else:
        expected = [(True, b"\x00\x05\x00\x01Not found\x00")]
    if len(packets) != len(expected) + 1:
        raise ValueError("TFTP capture has missing or unexpected datagrams")
    transfer_port = packets[1]["sourcePort"]
    if transfer_port in (0, 69):
        raise ValueError("TFTP server did not use a distinct transfer identifier")
    previous = request
    for packet, (from_server, payload) in zip(packets[1:], expected):
        source, destination = (server_ip, client_ip) if from_server else (client_ip, server_ip)
        sport, dport = (transfer_port, client_port) if from_server else (client_port, transfer_port)
        src_mac, dst_mac = ((request["destinationMac"], request["sourceMac"]) if from_server
                            else (request["sourceMac"], request["destinationMac"]))
        if (packet["sourceIPv4"] != source or packet["destinationIPv4"] != destination
                or packet["sourcePort"] != sport or packet["destinationPort"] != dport
                or packet["sourceMac"] != src_mac or packet["destinationMac"] != dst_mac
                or packet["timeNanoseconds"] < previous["timeNanoseconds"]
                or packet["payload"] != payload):
            raise ValueError("TFTP block, acknowledgement, error or endpoint mismatch")
        previous = packet
    return {"captureSha256": expected_hash, "clientPort": client_port,
            "serverTransferPort": transfer_port, "datagrams": len(packets),
            "completed": matches, "bytes": len(content) if matches else 0,
            "errorCode": None if matches else 1}
