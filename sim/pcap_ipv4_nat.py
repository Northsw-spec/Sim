"""Independent, hash-bound replay of the bounded IPv4 static UDP NAT profile."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from pathlib import Path
from typing import Any, Mapping

from .evidence_io import read_bounded_regular_bytes
from .pcap import MAX_CAPTURE_BYTES, verify_pcap_capture_set
from .pcap_udp import parse_ethernet_ipv4_udp_pcap

NAT_KIND = "network.nat.ipv4.static-map"
IPV4_KIND = "network.ipv4.address"
UDP_SOURCE_KIND = "network.traffic.udp-echo"
UDP_SERVICE_KIND = "network.service.udp-echo"
_CAPTURE_PATH = re.compile(r"results/sim-ethernet-[0-9a-f]{20}\.pcap\Z")
_SHA256 = re.compile(r"[a-f0-9]{64}\Z")


def _fact(document: Mapping[str, Any], kind: str, version: int) -> dict[str, Any]:
    matches = [row for row in document.get("facts", [])
               if row.get("kind") == kind and row.get("kindVersion") == version]
    if len(matches) != 1:
        raise ValueError("NAT replay requires one explicit " + kind + " fact")
    return matches[0]


def _address_for_port(document: Mapping[str, Any], port_id: str) -> str:
    facts = [row for row in document.get("facts", [])
             if row.get("kind") == IPV4_KIND and row.get("kindVersion") == 1
             and row.get("ownerId") == port_id]
    if len(facts) != 1:
        raise ValueError("NAT replay requires one IPv4 address fact per observed interface")
    try:
        parsed = ipaddress.IPv4Address(facts[0]["data"]["address"])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("NAT replay source interface address is invalid") from error
    if str(parsed) != facts[0]["data"]["address"]:
        raise ValueError("NAT replay source address is not canonical")
    return str(parsed)


def _packet_view(packet: Mapping[str, Any]) -> dict[str, Any]:
    return {key: packet[key] for key in (
        "captureIndex", "timeNanoseconds", "sourceIPv4", "destinationIPv4",
        "sourcePort", "destinationPort", "payloadSha256", "udpChecksumPresent",
        "udpChecksumValid", "ipv4HeaderChecksumValid", "frameSha256",
    )}


def verify_ipv4_static_udp_nat(
    root: Path, manifest: Mapping[str, Any], document: Mapping[str, Any],
    expected: Mapping[str, str | int], *, translation_enabled: bool,
) -> dict[str, Any]:
    """Re-read original captures and compare observed inside/outside tuples.

    This verifies hash-bound captured packet bytes and their temporal order.
    It does not claim packet-object identity, general forwarding-path proof,
    stateful translation, TCP translation or broad RFC conformance.
    """
    if type(translation_enabled) is not bool:
        raise TypeError("translation state must be an explicit bool")
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("NAT proof did not request native Ethernet PCAP")
    if not isinstance(root, Path) or not root.is_dir():
        raise ValueError("NAT proof root is unavailable")
    required_keys = {
        "insideHostId", "insideInterfaceId", "outsideInterfaceId",
        "insideAddress", "outsideAddress", "serverId", "serverAddress", "serverPort",
    }
    if (set(expected) != required_keys
            or type(expected.get("serverPort")) is not int
            or not 1 <= expected["serverPort"] <= 65535):
        raise ValueError("NAT replay identity contract is malformed")

    nat_facts = [row for row in document.get("facts", [])
                 if row.get("kind") == NAT_KIND]
    if translation_enabled:
        if len(nat_facts) != 1 or nat_facts[0].get("kindVersion") != 1:
            raise ValueError("positive NAT source must contain exactly one static-map fact")
        nat_fact = nat_facts[0]
        roles = {row.get("role"): row.get("targetId") for row in nat_fact.get("references", [])}
        elements = {row.get("id"): row for row in document.get("elements", [])}
        router_id = elements.get(expected["outsideInterfaceId"], {}).get("parentId")
        if (len(nat_fact.get("references", [])) != 3
                or nat_fact.get("ownerId") != router_id
                or nat_fact.get("data") != {"protocol": "udp"}
                or roles != {
                    "inside-host": expected["insideHostId"],
                    "inside-interface": expected["insideInterfaceId"],
                    "outside-interface": expected["outsideInterfaceId"],
                }):
            raise ValueError("positive NAT source mapping differs from the explicit interface facts")
    elif nat_facts:
        raise ValueError("negative NAT control unexpectedly contains a static-map fact")

    elements = {row.get("id"): row for row in document.get("elements", [])}
    inside_ports = [row for row in elements.values()
                    if row.get("kind") == "network.interface"
                    and row.get("parentId") == expected["insideHostId"]]
    if len(inside_ports) != 1:
        raise ValueError("NAT source host must have exactly one bound inside interface")
    inside_host_port_id = inside_ports[0]["id"]
    server_ports = [row["id"] for row in elements.values()
                    if row.get("kind") == "network.interface"
                    and row.get("parentId") == expected["serverId"]]
    if (len(server_ports) != 1
            or _address_for_port(document, server_ports[0]) != expected["serverAddress"]):
        raise ValueError("NAT destination is not the server interface address")
    inner = elements.get(expected["insideInterfaceId"], {})
    outer = elements.get(expected["outsideInterfaceId"], {})
    if (inner.get("kind") != "network.interface" or outer.get("kind") != "network.interface"
            or inner == outer or not outer.get("parentId")
            or inner.get("parentId") != outer["parentId"]
            or outer["parentId"] in (expected["insideHostId"], expected["serverId"])
            or not any(link.get("kind") == "network.physical-link"
                       and {link["sourceId"], link["targetId"]} == {inside_host_port_id, inner["id"]}
                       for link in document["relations"])):
        raise ValueError("NAT replay requires distinct router ports and a direct inside link")
    inside_address = _address_for_port(document, inside_host_port_id)
    outside_address = _address_for_port(document, str(expected["outsideInterfaceId"]))
    server = _fact(document, UDP_SERVICE_KIND, 1)
    source = _fact(document, UDP_SOURCE_KIND, 1)
    if (len({inside_address, outside_address, expected["serverAddress"]}) != 3
            or inside_address != expected["insideAddress"]
            or outside_address != expected["outsideAddress"]
            or server.get("ownerId") != expected["serverId"]
            or server.get("data") != {"listenPort": expected["serverPort"]}
            or source.get("ownerId") != expected["insideHostId"]
            or source.get("data", {}).get("destinationAddress") != expected["serverAddress"]
            or source.get("data", {}).get("destinationPort") != expected["serverPort"]
            or len(source.get("references", [])) != 1
            or not any(ref.get("role") == "destination"
                       and ref.get("targetId") == expected["serverId"]
                       for ref in source.get("references", []))):
        raise ValueError("NAT replay expectations disagree with the typed UDP endpoint facts")

    captures = manifest.get("pcapCaptures")
    if not isinstance(captures, list) or not captures:
        raise ValueError("NAT proof has no generated capture descriptors")
    # Validate the complete runner-generated set, every SHA and path before
    # selecting just the source host and NAT outside-interface observations.
    verify_pcap_capture_set(root, captures, manifest.get("rawFilesSha256", {}))

    def select_capture(port_id: str, module_id: str) -> tuple[dict[str, Any], bytes, list[dict[str, Any]]]:
        matches = [item for item in captures
                   if item.get("sourcePortId") == port_id
                   and item.get("sourceModuleId") == module_id]
        if len(matches) != 1:
            raise ValueError("NAT replay lacks one exact source-bound interface capture")
        relative = matches[0].get("relativePath")
        if not isinstance(relative, str) or not _CAPTURE_PATH.fullmatch(relative):
            raise ValueError("NAT replay capture path differs from the generated Ethernet contract")
        digest_expected = manifest.get("rawFilesSha256", {}).get(relative)
        if not isinstance(digest_expected, str) or not _SHA256.fullmatch(digest_expected):
            raise ValueError("NAT replay capture lacks a trusted raw-file SHA-256")
        raw = read_bounded_regular_bytes(root / relative, MAX_CAPTURE_BYTES)
        digest = hashlib.sha256(raw).hexdigest()
        if digest != digest_expected:
            raise ValueError("NAT replay capture differs from archived original bytes")
        rows = parse_ethernet_ipv4_udp_pcap(
            raw, required_port=expected["serverPort"],
            require_pinned_inet47_original_fcs=True,
        )
        return matches[0], raw, rows

    inside_capture, inside_raw, inside_packets = select_capture(
        inside_host_port_id, str(expected["insideHostId"]),
    )
    outside_owner = elements[str(expected["outsideInterfaceId"])]["parentId"]
    outside_capture, outside_raw, outside_packets = select_capture(
        str(expected["outsideInterfaceId"]), outside_owner,
    )

    def requests(rows: list[dict[str, Any]], source_address: str) -> list[dict[str, Any]]:
        return [row for row in rows
                if row["sourceIPv4"] == source_address
                and row["destinationIPv4"] == expected["serverAddress"]
                and row["destinationPort"] == expected["serverPort"]]

    def replies(rows: list[dict[str, Any]], destination_address: str) -> list[dict[str, Any]]:
        return [row for row in rows
                if row["sourceIPv4"] == expected["serverAddress"]
                and row["sourcePort"] == expected["serverPort"]
                and row["destinationIPv4"] == destination_address]

    inside_requests = requests(inside_packets, inside_address)
    if len(inside_requests) != 1:
        raise ValueError("NAT proof requires exactly one original inside UDP request")
    inside_request = inside_requests[0]
    expected_outside_source = outside_address if translation_enabled else inside_address
    other_source = inside_address if translation_enabled else outside_address
    if (requests(outside_packets, other_source) or replies(outside_packets, other_source)
            or requests(inside_packets, outside_address) or replies(inside_packets, outside_address)):
        raise ValueError("NAT captures contain contradictory translated and untranslated traffic")
    if (not inside_request["sourcePort"]
            or len(inside_request["payload"]) != source["data"]["messageBytes"]):
        raise ValueError("NAT request differs from the configured UDP echo payload")
    outside_requests = requests(outside_packets, expected_outside_source)
    if len(outside_requests) != 1:
        raise ValueError("NAT proof lacks the expected one translated or untranslated outside request")
    outside_request = outside_requests[0]
    if (inside_request["sourcePort"] != outside_request["sourcePort"]
            or inside_request["destinationPort"] != outside_request["destinationPort"]
            or inside_request["payload"] != outside_request["payload"]
            or inside_request["udpChecksumValid"] is not True
            or outside_request["udpChecksumValid"] is not True
            or inside_request["timeNanoseconds"] > outside_request["timeNanoseconds"]):
        raise ValueError("inside/outside UDP request bytes or causal capture ordering differ")

    if translation_enabled:
        outside_replies = replies(outside_packets, outside_address)
        inside_replies = replies(inside_packets, inside_address)
        if len(outside_replies) != 1 or len(inside_replies) != 1:
            raise ValueError("positive NAT proof requires one public-side and one translated inside reply")
        outside_reply, inside_reply = outside_replies[0], inside_replies[0]
        if (outside_reply["destinationPort"] != inside_request["sourcePort"]
                or inside_reply["destinationPort"] != inside_request["sourcePort"]
                or outside_reply["payload"] != inside_request["payload"]
                or inside_reply["payload"] != inside_request["payload"]
                or outside_reply["udpChecksumValid"] is not True
                or inside_reply["udpChecksumValid"] is not True
                or outside_request["captureIndex"] >= outside_reply["captureIndex"]
                or inside_request["captureIndex"] >= inside_reply["captureIndex"]
                or outside_request["timeNanoseconds"] > outside_reply["timeNanoseconds"]
                or outside_reply["timeNanoseconds"] > inside_reply["timeNanoseconds"]):
            raise ValueError("public-to-inside UDP reply translation or causal packet order is invalid")
        return {
            "schemaVersion": 1,
            "claim": "ENGINE_CAPTURED_IPV4_UDP_STATIC_ADDRESS_TRANSLATION_BYTES",
            "translationEnabled": True,
            "insideAddress": inside_address,
            "outsideAddress": outside_address,
            "serverAddress": expected["serverAddress"],
            "serverPort": expected["serverPort"],
            "captureSha256": {
                "inside": hashlib.sha256(inside_raw).hexdigest(),
                "outside": hashlib.sha256(outside_raw).hexdigest(),
            },
            "request": {"inside": _packet_view(inside_request),
                        "outside": _packet_view(outside_request)},
            "reply": {"outside": _packet_view(outside_reply),
                      "inside": _packet_view(inside_reply)},
            "sourceAndDestinationAddressTranslationObserved": True,
            "udpChecksumsValidatedAtCapturePoints": True,
            "causalCaptureOrderVerified": True,
            "packetIdentityVerified": False,
            "completePhysicalPathVerified": False,
            "statefulNatVerified": False,
            "tcpNatVerified": False,
            "rfcConformanceVerified": False,
        }

    inside_replies = replies(inside_packets, inside_address)
    outside_replies = replies(outside_packets, inside_address)
    if inside_replies or outside_replies:
        raise ValueError("negative NAT control unexpectedly captured a reply to the private host")
    return {
        "schemaVersion": 1,
        "claim": "ENGINE_CAPTURED_IPV4_UDP_STATIC_ADDRESS_TRANSLATION_BYTES",
        "translationEnabled": False,
        "insideAddress": inside_address,
        "outsideAddress": outside_address,
        "serverAddress": expected["serverAddress"],
        "serverPort": expected["serverPort"],
        "captureSha256": {
            "inside": hashlib.sha256(inside_raw).hexdigest(),
            "outside": hashlib.sha256(outside_raw).hexdigest(),
        },
        "request": {"inside": _packet_view(inside_request),
                    "outside": _packet_view(outside_request)},
        "sourceAddressTranslationObserved": False,
        "untranslatedSourceObserved": inside_request["sourceIPv4"] == outside_request["sourceIPv4"],
        "noPrivateReplyCaptured": True,
        "packetIdentityVerified": False,
        "completePhysicalPathVerified": False,
        "statefulNatVerified": False,
        "tcpNatVerified": False,
        "rfcConformanceVerified": False,
    }
