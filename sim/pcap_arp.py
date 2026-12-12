"""Conservative RFC 826 ARP header candidates from actual native PCAP bytes.

These are unambiguous reversed header observations, never a proven session,
neighbor mapping, delivery, causal reply, route or RTT.
"""
from __future__ import annotations

from collections import Counter
from decimal import Decimal
from typing import Any, Mapping


def unique_arp_header_candidates(observation: Mapping[str, Any]) -> dict[str, Any]:
    """Compare request/reply fields within ONE fully observed native capture."""
    if not isinstance(observation, Mapping) or (
            observation.get("claim") != "ENGINE_CAPTURED_ETHERNET_ARP_FRAMES_ONLY"):
        raise ValueError("ARP candidates need original Ethernet PCAP observations")
    claim = "UNIQUE_ARP_REQUEST_REPLY_HEADER_CANDIDATES_IN_ONE_PCAP_ONLY"

    def report(matches: list[dict[str, Any]], complete: bool) -> dict[str, Any]:
        return {
            "claim": claim, "uniqueHeaderCandidates": len(matches),
            "observations": matches, "comparisonComplete": complete,
            "arpSessionVerified": False, "requestReplyPaired": False,
            "neighborMappingVerified": False, "packetPathVerified": False,
            "rttVerified": False,
        }

    samples = observation.get("observations")
    if not isinstance(samples, list) or len(samples) > 500:
        raise ValueError("ARP source contains invalid or unbounded observations")
    # A hidden 501st ARP packet or snaplen-truncated non-ARP packet may
    # conceal a duplicate. Missing or contradictory completeness counters
    # must not silently turn a partial result into a positive candidate.
    if (observation.get("truncatedForDisplay") is not False
            or type(observation.get("truncatedPacketRecords")) is not int
            or observation["truncatedPacketRecords"] != 0
            or type(observation.get("arpFrames")) is not int
            or observation["arpFrames"] != len(samples)
            or any(row["capturedBytes"] != row["originalBytes"] for row in samples)):
        return report([], False)

    def valid(row: Mapping[str, Any]) -> bool:
        # RFC 5227 probes (sender 0.0.0.0) and announcements (self-target)
        # cannot establish normal request/reply address-resolution headers.
        sender_mac=row.get("senderMac")
        if not isinstance(sender_mac,str) or len(sender_mac)!=17:
            return False
        try:
            # IEEE Ethernet source addresses may not be multicast/broadcast.
            # A spoofed group source MAC is not a normal ARP exchange header.
            group_or_broadcast = bool(int(sender_mac[:2],16)&1)
        except ValueError:
            return False
        return (row.get("senderIPv4") not in ("0.0.0.0", row.get("targetIPv4"))
                and not group_or_broadcast
                and sender_mac != "00:00:00:00:00:00"
                and row.get("senderMac") == row.get("ethernetSourceMac")
                and isinstance(row.get("vlanIds"), list))

    def request_key(row: Mapping[str, Any]) -> tuple:
        return (row["senderIPv4"], row["targetIPv4"],
                row["senderMac"], tuple(row["vlanIds"]),
                tuple(row["vlanTagTypes"]))

    def reply_key(row: Mapping[str, Any]) -> tuple:
        return (row["targetIPv4"], row["senderIPv4"],
                row["targetMac"], tuple(row["vlanIds"]),
                tuple(row["vlanTagTypes"]))

    requests = [r for r in samples if r["opcode"] == "request" and valid(r)]
    replies = [r for r in samples if r["opcode"] == "reply" and valid(r)
               and r["targetMac"] != "00:00:00:00:00:00"
               and r["ethernetDestinationMac"] == r["targetMac"]]
    request_counts = Counter(request_key(r) for r in requests)
    reply_counts = Counter(reply_key(r) for r in replies)
    unique_replies = {reply_key(r): r for r in replies if reply_counts[reply_key(r)] == 1}
    matches = []
    for req in requests:
        key = request_key(req)
        if request_counts[key] != 1 or key not in unique_replies:
            continue
        reply = unique_replies[key]
        if Decimal(reply["timeSeconds"]) < Decimal(req["timeSeconds"]):
            continue
        if len(matches) < 250:
            matches.append({
                "sourceIPv4": req["senderIPv4"],
                "targetIPv4": req["targetIPv4"],
                "sourceMac": req["senderMac"],
                "targetMac": reply["senderMac"],
                "vlanIds": req["vlanIds"],
                "vlanTagTypes": req["vlanTagTypes"],
                "requestFrameSha256": req["frameSha256"],
                "replyFrameSha256": reply["frameSha256"],
                "requestCaptureIndex": req["captureIndex"],
                "replyCaptureIndex": reply["captureIndex"],
                "requestTimeSeconds": req["timeSeconds"],
                "replyTimeSeconds": reply["timeSeconds"],
            })
    return report(matches, True)
