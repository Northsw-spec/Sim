"""Replay original hash-bound IPv4/UDP captures for the bounded ACL proof."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .evidence_io import read_bounded_regular_bytes
from .pcap import MAX_CAPTURE_BYTES, verify_pcap_capture_set
from .pcap_udp import parse_ethernet_ipv4_udp_pcap


def verify_ipv4_egress_acl(root, manifest, document, *, case):
    if case not in {"deny", "permit", "no-policy"}:
        raise ValueError("unknown ACL proof case")
    facts = document["facts"]
    def one(kind, owner):
        rows = [f for f in facts if f["kind"] == kind and f["kindVersion"] == 1
                and f["ownerId"] == owner]
        if len(rows) != 1:
            raise ValueError("ACL replay requires one source fact: " + kind)
        return rows[0]

    def address(port):
        return one("network.ipv4.address", port)["data"]["address"]

    src = address("if-client-eth0")
    dst = address("if-server-eth0")
    traffic = one("network.traffic.udp-echo", "client")
    service = one("network.service.udp-echo", "server")
    port = traffic["data"]["destinationPort"]
    if (type(port) is not int or port != (1235 if case == "permit" else 1234)
            or src == dst or traffic["data"]["destinationAddress"] != dst
            or traffic["references"] != [{"role": "destination", "targetId": "server"}]
            or service["data"]["listenPort"] != port):
        raise ValueError("ACL replay traffic does not match endpoint facts")
    acl = [f for f in facts if f["kind"] == "network.security.ipv4.egress-acl"]
    if case == "no-policy":
        if acl:
            raise ValueError("no-policy control has an ACL")
    elif (len(acl) != 1 or acl[0]["kindVersion"] != 1 or len(acl[0]["references"]) != 2
          or acl[0]["ownerId"] != "router"
          or acl[0]["data"] != {"protocol": "udp", "destinationPort": 1234,
                                 "action": "discard", "defaultAction": "bypass"}
          or {r["role"]: r["targetId"] for r in acl[0]["references"]}
          != {"source-host": "client", "destination-host": "server"}
          or (port == 1234) != (case == "deny")):
        raise ValueError("ACL source rule does not match the proof case")

    captures = manifest.get("pcapCaptures")
    if manifest.get("pcapCaptureRequested") is not True or not captures:
        raise ValueError("ACL proof requires native captures")
    verify_pcap_capture_set(root, captures, manifest.get("rawFilesSha256", {}))
    digests = {}
    def capture(port_id, module):
        matches = [c for c in captures if c.get("sourcePortId") == port_id
                   and c.get("sourceModuleId") == module]
        if len(matches) != 1:
            raise ValueError("ACL proof requires one capture per router interface")
        path = matches[0].get("relativePath")
        if not isinstance(path, str) or not re.fullmatch(r"results/sim-ethernet-[0-9a-f]{20}\.pcap", path):
            raise ValueError("invalid ACL capture path")
        raw = read_bounded_regular_bytes(Path(root) / path, MAX_CAPTURE_BYTES)
        digest = hashlib.sha256(raw).hexdigest()
        if digest != manifest["rawFilesSha256"].get(path):
            raise ValueError("ACL capture hash mismatch")
        digests[port_id] = digest
        return parse_ethernet_ipv4_udp_pcap(
            raw, required_port=port, require_pinned_inet47_original_fcs=True)

    ingress = capture("if-router-eth0", "router")
    egress = capture("if-router-eth1", "router")
    def requests(rows):
        return [r for r in rows if r["sourceIPv4"] == src and r["destinationIPv4"] == dst
                and r["destinationPort"] == port]
    incoming, outgoing = requests(ingress), requests(egress)
    if len(incoming) != 1 or incoming[0]["udpChecksumValid"] is not True:
        raise ValueError("ACL proof requires one valid request at router ingress")
    request = incoming[0]
    if not request["sourcePort"] or len(request["payload"]) != traffic["data"]["messageBytes"]:
        raise ValueError("ACL request does not match the configured UDP echo payload")

    def responses(rows):
        return [r for r in rows if r["sourceIPv4"] == dst and r["destinationIPv4"] == src
                and r["sourcePort"] == port]

    server_side, client_side = responses(egress), responses(ingress)
    if case == "deny":
        if server_side or client_side:
            raise ValueError("discarded request has contradictory UDP reply evidence")
        if outgoing:
            raise ValueError("discarded request appeared on router egress")
    else:
        if (len(outgoing) != 1 or outgoing[0]["udpChecksumValid"] is not True
                or outgoing[0]["sourcePort"] != incoming[0]["sourcePort"]
                or outgoing[0]["payload"] != incoming[0]["payload"]
                or outgoing[0]["timeNanoseconds"] < incoming[0]["timeNanoseconds"]):
            raise ValueError("permitted request missing or changed at router egress")
        if len(server_side) != 1 or len(client_side) != 1:
            raise ValueError("permitted request requires a reply on both router interfaces")
        server_reply, client_reply = server_side[0], client_side[0]
        if (any(reply["udpChecksumValid"] is not True
                or reply["destinationPort"] != request["sourcePort"]
                or reply["payload"] != request["payload"]
                for reply in (server_reply, client_reply))
                or server_reply["captureIndex"] <= outgoing[0]["captureIndex"]
                or client_reply["captureIndex"] <= request["captureIndex"]
                or not (outgoing[0]["timeNanoseconds"] <= server_reply["timeNanoseconds"]
                        <= client_reply["timeNanoseconds"])):
            raise ValueError("permitted request lacks a valid, causally ordered UDP reply")
    return {"schemaVersion": 1, "case": case, "source": src, "destination": dst,
            "destinationPort": port, "requestAtIngress": True,
            "requestAtEgress": bool(outgoing), "captureSha256": digests,
            "packetIdentityVerified": False, "generalFirewallVerified": False}
