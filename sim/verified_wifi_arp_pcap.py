"""Bounded original DLT105 802.11 ARP RFC826 bytes from native INET PCAP.

Independent of the original MAC-management-frame parser. This module
reads the actual captured IEEE 802.11 data-frame octets and LLC/SNAP,
not inferred UDP packets, fabricated Ethernet cables or GlobalArp.
Exact PCAP SHA and source interface identity must be verified by the
caller before reading this immutable snapshot. Two identical captures
are still *not* proof of independent wireless reception or a unique
causal per-frame packet journey.
"""
from __future__ import annotations

import ipaddress
import struct
from collections import Counter
from decimal import Decimal

MAX_80211_ARP_PCAP_BYTES = 16 * 1024 * 1024
MAX_80211_ARP_PCAP_RECORDS = 4096
MAX_80211_ARP_SAMPLES = 128
SNAP_ARP = b"\xaa\xaa\x03\x00\x00\x00\x08\x06"


def _mac(raw: bytes) -> str:
    return ":".join(f"{p:02x}" for p in raw)


def inspect_ieee80211_arp_bytes(raw: bytes) -> dict:
    if type(raw) is not bytes or len(raw) < 24 or len(raw) > MAX_80211_ARP_PCAP_BYTES:
        raise ValueError("invalid bounded native IEEE80211 ARP PCAP")
    header = {
        b"\xd4\xc3\xb2\xa1": ("<", 1_000_000, 6),
        b"\xa1\xb2\xc3\xd4": (">", 1_000_000, 6),
        b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000, 9),
        b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000, 9),
    }.get(raw[:4])
    if header is None:
        raise ValueError("not native classic IEEE80211 PCAP")
    endian, precision, digits = header
    major, minor, _zone, _sig, snaplen, link_type = struct.unpack_from(
        endian + "HHiiII", raw, 4)
    if major != 2 or minor != 4 or snaplen < 36 or snaplen > 65535 or link_type != 105:
        raise ValueError("native ARP capture is not DLT 105")
    offset, count, seen = 24, 0, []
    operations: Counter = Counter()
    while offset < len(raw):
        count += 1
        if count > MAX_80211_ARP_PCAP_RECORDS or len(raw) - offset < 16:
            raise ValueError("excessive/truncated native Wi-Fi PCAP")
        seconds, fraction, captured, original = struct.unpack_from(
            endian + "IIII", raw, offset)
        offset += 16
        if (fraction >= precision or captured < 2 or captured > snaplen
                or captured > original or offset + captured > len(raw)):
            raise ValueError("invalid native Wi-Fi PCAP packet record")
        frame = raw[offset:offset+captured]
        offset += captured
        ctrl = int.from_bytes(frame[:2], "little")
        version, frame_type, subtype = ctrl & 3, (ctrl >> 2) & 3, (ctrl >> 4) & 15
        if version != 0 or frame_type == 3:
            raise ValueError("malformed original 802.11 frame control")
        if frame_type != 2:
            continue
        to_ds = bool(ctrl & 0x0100)
        from_ds = bool(ctrl & 0x0200)
        qos = bool(subtype & 0x08)
        # 24B basic MAC header, 6B address4 for WDS, 2B QoS Control,
        # optionally 4B HT Control if Order bit set on QoS frames.
        header_bytes = (24 + (6 if to_ds and from_ds else 0)
                        + (2 if qos else 0)
                        + (4 if qos and (ctrl & 0x8000) else 0))
        if len(frame) < header_bytes:
            raise ValueError("truncated original 802.11 data header")
        payload = frame[header_bytes:]
        if not payload.startswith(SNAP_ARP):
            continue
        if len(payload) < len(SNAP_ARP) + 28:
            raise ValueError("truncated original 802.11 LLC/SNAP ARP")
        arp = payload[len(SNAP_ARP):len(SNAP_ARP)+28]
        htype, ptype, hlen, plen, op = struct.unpack_from("!HHBBH", arp)
        if (htype, ptype, hlen, plen) != (1, 0x0800, 6, 4) or op not in (1, 2):
            raise ValueError("invalid RFC826 ARP octets inside native Wi-Fi data frame")
        opcode = "request" if op == 1 else "reply"
        operations[opcode] += 1
        if len(seen) < MAX_80211_ARP_SAMPLES:
            # 802.11 address3 is NOT always the BSSID. Address meaning
            # depends on the ToDS/FromDS bits (IEEE 802.11 three-/four-
            # address framing). In particular, uplink addr3 is DA and
            # downlink addr3 is SA; only non-DS addr3 is BSSID.
            ra, ta, addr3 = frame[4:10], frame[10:16], frame[16:22]
            if to_ds and from_ds:
                source, destination, bssid = frame[24:30], addr3, None
            elif to_ds:
                source, destination, bssid = ta, addr3, ra
            elif from_ds:
                source, destination, bssid = addr3, ra, ta
            else:
                source, destination, bssid = ta, ra, addr3
            seen.append({
                "opcode": opcode,
                "timeSeconds": f"{seconds}.{fraction:0{digits}d}",
                "sourceIpv4": str(ipaddress.IPv4Address(arp[14:18])),
                "targetIpv4": str(ipaddress.IPv4Address(arp[24:28])),
                "arpSourceMac": _mac(arp[8:14]),
                "arpTargetMac": _mac(arp[18:24]),
                "receiverMac80211": _mac(ra),
                "transmitterMac80211": _mac(ta),
                "sourceMac80211": _mac(source),
                "destinationMac80211": _mac(destination),
                "bssidMac80211": _mac(bssid) if bssid is not None else None,
                "toDistributionSystem": to_ds,
                "fromDistributionSystem": from_ds,
                "rawArpHex": arp.hex(),
                "rawSnapHeaderHex": payload[:8].hex(),
            })
    if count == 0:
        raise ValueError("empty native original Wi-Fi ARP PCAP")
    return {
        "schemaVersion": 1,
        "claim": "REAL_INET_80211_RFC826_ARP_PAYLOAD_OCTETS_ONLY",
        "original80211PacketRecords": count,
        "originalArpDataFrames": sum(operations.values()),
        "arpOpcodeCounts": dict(sorted(operations.items())),
        "arpObservations": seen,
        "arpSampleDisplayTruncated": sum(operations.values()) > len(seen),
        "individualArpTransactionCausalityVerified": False,
        "pcapRadioMessageIdJoined": False,
        "airDeliveryVerified": False,
    }


def summarize_native_wifi_capture_provenance(sha256_by_owner: dict[str, str]) -> dict:
    """Classify SHA-checked native capture bytes without inventing independent RF reception.

    Callers MUST first SHA-verify original per-file bytes and module identities.
    Different file hashes do not themselves prove independent receiver delivery.
    """
    if (type(sha256_by_owner) is not dict
            or set(sha256_by_owner) != {"host-a", "access-point"}
            or any(type(value) is not str or len(value) != 64
                   or any(char not in "0123456789abcdef" for char in value)
                   for value in sha256_by_owner.values())):
        raise ValueError("invalid source-bound native WLAN capture SHA-256 provenance")
    ordered = dict(sorted(sha256_by_owner.items()))
    distinct = len(set(ordered.values()))
    return {
        "schemaVersion": 1,
        "sourceBoundCaptureSha256": ordered,
        "distinctRawByteStreams": distinct,
        "sourceBoundCapturesByteIdentical": distinct == 1,
        "independent80211ReceiverObservationVerified": False,
        "radioPacketIdentityJoinedToCaptures": False,
    }


def compare_native_wifi_arp_captures(captures: dict[str, dict], *,
                                     wrong_ssid: bool) -> dict:
    """Require a positive candidate RFC826 ARP request and reverse reply.

    A pair of independently SHA-checked native capture *interfaces*
    can contain identical packets. We DO NOT claim an independent
    receiver confirmation, request/reply causal pairing, transparent
    Ethernet source MAC preservation, or unique radio-to-PCAP identity.
    Pinned INET 4.7 AP 802.11 Address3 rewriting is observed and
    explicitly disclosed; it is NOT promoted to standards fidelity.
    """
    if set(captures) != {"host-a", "access-point"} or type(wrong_ssid) is not bool:
        raise ValueError("wrong source-bound WLAN ARP capture owners")
    left, right = captures["host-a"], captures["access-point"]
    for entry in (left,right):
        if entry.get("claim") != "REAL_INET_80211_RFC826_ARP_PAYLOAD_OCTETS_ONLY":
            raise ValueError("invalid IEEE80211 ARP payload proof contract")
        if entry["arpSampleDisplayTruncated"]:
            raise ValueError("ARP source samples truncated before independent comparison")
    if wrong_ssid:
        if left["originalArpDataFrames"] or right["originalArpDataFrames"]:
            raise ValueError("wrong station SSID still produced native 802.11 ARP data frames")
        request_reply = []
    else:
        def matches(items: list[dict]) -> list[tuple]:
            requests = [item for item in items if item["opcode"] == "request"
                        and item["arpTargetMac"] == "00:00:00:00:00:00"]
            replies = [item for item in items if item["opcode"] == "reply"]
            found = []
            for req in requests:
                for rep in replies:
                    if (req["sourceIpv4"] == rep["targetIpv4"]
                            and req["targetIpv4"] == rep["sourceIpv4"]
                            and req["arpSourceMac"] == rep["arpTargetMac"]
                            and req["sourceIpv4"] != req["targetIpv4"]
                            # Temporal ordering is a necessary, but not a
                            # sufficient, condition for a causal ARP exchange.
                            and Decimal(req["timeSeconds"]) < Decimal(rep["timeSeconds"])
                            # An AP bridge candidate needs an uplink STA
                            # request and a downlink AP reply, with the
                            # same BSSID. Merely finding RFC826 pairs in
                            # unrelated 802.11 frames is not sufficient.
                            and req["toDistributionSystem"] is True
                            and req["fromDistributionSystem"] is False
                            and rep["toDistributionSystem"] is False
                            and rep["fromDistributionSystem"] is True
                            and req["bssidMac80211"] is not None
                            and req["bssidMac80211"] == rep["bssidMac80211"]
                            and req["sourceMac80211"] == req["arpSourceMac"]
                            # Pinned INET 4.7 Ieee80211Mac::encapsulate()
                            # hardcodes AP->STA Address3 to mib->address,
                            # even if the bridged payload's RFC826 sender
                            # is the *wired* host's distinct MAC. This is
                            # a VERIFIED source-address fidelity limitation,
                            # not a reason to reinterpret Address3 as BSSID
                            # or to claim transparent 802.11 L2 bridging.
                            # Full source preservation is NOT proven.
                            and rep["sourceMac80211"] == rep["bssidMac80211"]
                            and rep["arpSourceMac"] != rep["sourceMac80211"]
                            and rep["destinationMac80211"] == req["sourceMac80211"]):
                        found.append((req,rep))
            return found
        a, b = matches(left["arpObservations"]), matches(right["arpObservations"])
        if not a or not b:
            raise ValueError("both original WLAN PCAPs lack reversed ARP request/reply headers")
        request_reply = [{
            "request": a[0][0], "reply": a[0][1],
            "requestAndReplyHeaderCandidatesOnly": True,
            "inet47ApAddress3UsesApMac": True,
            "ethernetOriginMacPreservedIn80211Address3": False,
            "arpPayloadOriginMacPreserved": True,
            "observedAp80211Address3": a[0][1]["sourceMac80211"],
            "observedOriginalArpSenderMac": a[0][1]["arpSourceMac"],
        }]
    return {
        "schemaVersion": 1,
        "claim": "TWO_CAPTURED_80211_ARP_HEADER_CANDIDATES_ONLY",
        "wrongSsid": wrong_ssid,
        "perCaptureArpFrameCounts": {
            key: value["originalArpDataFrames"] for key,value in captures.items()
        },
        "headerCandidates": request_reply,
        "arpRequestReplyCausallyPaired": False,
        "wirelessPacketPathVerified": False,
        "transparent80211SourceMacFidelityVerified": False,
        "pinnedInet47ApAddress3RewritingObserved": not wrong_ssid,
    }
