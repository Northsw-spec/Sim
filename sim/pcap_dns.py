"""Bounded replay of original INET Ethernet/IPv4/UDP DNS captures."""
from __future__ import annotations

import hashlib
import ipaddress
import re
import struct
from pathlib import Path
from typing import Any, Mapping

from .evidence_io import read_bounded_regular_bytes
from .pcap import MAX_CAPTURE_BYTES, verify_pcap_capture_set
from .pcap_udp import parse_ethernet_ipv4_udp_pcap

_CAPTURE_PATH = re.compile(r"results/sim-ethernet-[0-9a-f]{20}\.pcap\Z")
_LABEL = re.compile(rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def _question(message: bytes) -> tuple[dict[str, Any], int]:
    if not 12 <= len(message) <= 512:
        raise ValueError("DNS message exceeds the bounded UDP profile")
    transaction, flags, questions, answers, authority, additional = struct.unpack_from(
        "!HHHHHH", message, 0,
    )
    pos = 12
    labels = []
    wire_start = pos
    while True:
        if pos >= len(message):
            raise ValueError("truncated DNS question name")
        size = message[pos]
        pos += 1
        if size == 0:
            break
        if size > 63 or size & 0xC0 or size > len(message) - pos:
            raise ValueError("unsupported DNS name encoding")
        label = message[pos:pos + size]
        pos += size
        if not _LABEL.fullmatch(label):
            raise ValueError("DNS name is outside the lowercase ASCII profile")
        labels.append(label.decode("ascii"))
    if pos - wire_start > 255:
        raise ValueError("DNS wire name exceeds 255 octets")
    if not labels or pos + 4 > len(message):
        raise ValueError("DNS message has no complete question")
    qtype, qclass = struct.unpack_from("!HH", message, pos)
    pos += 4
    return ({"transactionId": transaction, "flags": flags, "qname": ".".join(labels),
             "qtype": qtype, "qclass": qclass,
             "questionBytes": message[wire_start:pos],
             "counts": (questions, answers, authority, additional)}, pos)


def _decode_query(message: bytes) -> dict[str, Any]:
    row, end = _question(message)
    if (row["flags"] != 0x0100 or row["counts"] != (1, 0, 0, 0)
            or end != len(message) or row["qtype"] != 1 or row["qclass"] != 1):
        raise ValueError("DNS request differs from the explicit one-question A/IN profile")
    return row


def _decode_response(message: bytes, request: Mapping[str, Any], server_fact: Mapping[str, Any]
                     ) -> dict[str, Any]:
    row, pos = _question(message)
    rcode = row["flags"] & 0x000F
    if (row["flags"] != (0x8500 | rcode) or row["counts"][0] != 1
            or row["counts"][2:] != (0, 0)
            or row["transactionId"] != request["transactionId"]
            or row["questionBytes"] != request["questionBytes"]
            or row["qname"] != request["qname"] or row["qtype"] != 1
            or row["qclass"] != 1):
        raise ValueError("DNS response header or question does not match the captured request")
    answers = row["counts"][1]
    if rcode == 3 and answers == 0 and pos == len(message):
        return {"rcode": 3, "answerCount": 0, "answerAddress": None, "ttl": None}
    if rcode != 0 or answers != 1 or message[pos:pos + 2] != b"\xc0\x0c":
        raise ValueError("DNS response is outside the single A answer or NXDOMAIN profile")
    if len(message) != pos + 16:
        raise ValueError("DNS A response contains malformed or unsupported resource records")
    qtype, qclass, ttl, rdlength = struct.unpack_from("!HHIH", message, pos + 2)
    if qtype != 1 or qclass != 1 or rdlength != 4:
        raise ValueError("DNS answer is not one IN-class A record")
    address = str(ipaddress.IPv4Address(message[pos + 12:pos + 16]))
    if address != server_fact["data"]["recordAddress"] or ttl != server_fact["data"]["recordTtl"]:
        raise ValueError("DNS A record bytes differ from the explicit source record")
    return {"rcode": 0, "answerCount": 1, "answerAddress": address, "ttl": ttl}


def _ipv4_udp_packets(raw: bytes, server_port: int) -> list[dict[str, Any]]:
    return [{
        "index": packet["captureIndex"],
        "timeSeconds": packet["timeNanoseconds"] / 1_000_000_000,
        "sourceIPv4": packet["sourceIPv4"],
        "destinationIPv4": packet["destinationIPv4"],
        "sourcePort": packet["sourcePort"],
        "destinationPort": packet["destinationPort"],
        "sourceMac": packet["sourceMac"],
        "destinationMac": packet["destinationMac"],
        "dns": packet["payload"],
    } for packet in parse_ethernet_ipv4_udp_pcap(
        raw, required_port=server_port,
        require_pinned_inet47_original_fcs=True,
    )]


def verify_dns_capture(root: Path, manifest: Mapping[str, Any], document: Mapping[str, Any]
                       ) -> dict[str, Any]:
    """Verify one source-owned DNS query and its native captured response."""
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("DNS capture was not requested")
    server, = (fact for fact in document["facts"]
               if fact["kind"] == "network.service.dns-server" and fact["kindVersion"] == 2)
    client, = (fact for fact in document["facts"]
               if fact["kind"] == "network.traffic.dns-query" and fact["kindVersion"] == 1)
    interface, = (row["targetId"] for row in client["references"] if row["role"] == "interface")
    server_interface, = (row["targetId"] for row in server["references"] if row["role"] == "interface")
    destination, = (row["targetId"] for row in client["references"] if row["role"] == "destination")
    elements = {item["id"]: item for item in document["elements"]}

    def address(port, owner):
        item = elements.get(port, {})
        if item.get("kind") != "network.interface" or item.get("parentId") != owner:
            raise ValueError("DNS interface does not belong to its declared endpoint")
        fact, = (row for row in document["facts"] if row["kind"] == "network.ipv4.address"
                 and row["kindVersion"] == 1 and row["ownerId"] == port)
        return str(ipaddress.IPv4Address(fact["data"]["address"]))

    client_ip = address(interface, client["ownerId"])
    server_ip = address(server_interface, server["ownerId"])
    if (destination != server["ownerId"] or client["ownerId"] == destination
            or client_ip == server_ip or client["data"]["destinationAddress"] != server_ip
            or client["data"]["destinationPort"] != server["data"]["listenPort"]):
        raise ValueError("DNS query does not target the declared server interface and port")
    verify_pcap_capture_set(root, manifest["pcapCaptures"], manifest["rawFilesSha256"])
    capture, = (item for item in manifest["pcapCaptures"]
                if item.get("sourcePortId") == interface)
    if capture.get("sourceModuleId") != client["ownerId"]:
        raise ValueError("DNS capture does not belong to the client")
    relative = capture.get("relativePath")
    if not isinstance(relative, str) or not _CAPTURE_PATH.fullmatch(relative):
        raise ValueError("DNS capture path differs from the generated Ethernet contract")
    digest_expected = manifest.get("rawFilesSha256", {}).get(relative)
    if not isinstance(digest_expected, str) or not re.fullmatch(r"[a-f0-9]{64}", digest_expected):
        raise ValueError("DNS capture lacks a trusted raw-file SHA-256")
    raw = read_bounded_regular_bytes(root / relative, MAX_CAPTURE_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != digest_expected:
        raise ValueError("DNS capture bytes differ from their archived source hash")
    packets = _ipv4_udp_packets(raw, server["data"]["listenPort"])
    requests = [packet for packet in packets
                if packet["destinationIPv4"] == server_ip
                and packet["destinationPort"] == server["data"]["listenPort"]]
    replies = [packet for packet in packets
               if packet["sourceIPv4"] == server_ip
               and packet["sourcePort"] == server["data"]["listenPort"]]
    if len(requests) != 1 or len(replies) != 1:
        raise ValueError("DNS proof requires exactly one captured query and response")
    request, response = requests[0], replies[0]
    query = _decode_query(request["dns"])
    expected_name = client["data"]["queryName"]
    expected_rcode = 0 if expected_name == server["data"]["recordName"] else 3
    if (not request["sourcePort"] or query["qname"] != expected_name or query["qtype"] != 1 or query["qclass"] != 1
            or request["sourceIPv4"] != client_ip or request["destinationIPv4"] != server_ip
            or response["sourceIPv4"] != server_ip or response["destinationIPv4"] != client_ip
            or response["sourcePort"] != server["data"]["listenPort"]
            or response["destinationPort"] != request["sourcePort"]
            or response["sourceMac"] != request["destinationMac"]
            or response["destinationMac"] != request["sourceMac"]
            or response["index"] <= request["index"]
            or response["timeSeconds"] < request["timeSeconds"]):
        raise ValueError("captured DNS endpoints or query/reply order differ from source facts")
    result = _decode_response(response["dns"], query, server)
    if result["rcode"] != expected_rcode:
        raise ValueError("captured DNS RCODE differs from the positive/negative source case")
    if expected_rcode == 0 and result["answerAddress"] != server["data"]["recordAddress"]:
        raise ValueError("captured DNS response does not return the source-owned A record")
    return {
        "request": {key: value for key, value in request.items() if key != "dns"},
        "response": {key: value for key, value in response.items() if key != "dns"},
        "qname": query["qname"], **result, "captureSha256": digest,
    }
