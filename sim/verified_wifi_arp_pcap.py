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
import re
import struct
import zlib
from collections import Counter
from decimal import Decimal

MAX_80211_ARP_PCAP_BYTES = 16 * 1024 * 1024
MAX_80211_ARP_PCAP_RECORDS = 4096
MAX_80211_ARP_SAMPLES = 128
SNAP_ARP = b"\xaa\xaa\x03\x00\x00\x00\x08\x06"
ARP_ETHERNET_BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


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
    fcs_checked = 0
    previous_record_time: int | None = None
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
        # The SHA-bound pinned INET 4.7.0 recorder emits simTime()
        # in one sequential OMNeT++ discrete-event run. Unlike a
        # generic/merged PCAP, this specific engine-owned recording
        # must have nondecreasing timestamps for ALL native records,
        # including management and control frames and SSID negatives.
        # Equal times are valid: distinct events may share simTime().
        record_time = seconds * precision + fraction
        if previous_record_time is not None and record_time < previous_record_time:
            raise ValueError("nonmonotonic original INET Wi-Fi PCAP record timestamps")
        previous_record_time = record_time
        frame = raw[offset:offset+captured]
        offset += captured
        # INET 4.7.0 pinned DLT105 recorder exports actual 802.11 FCS
        # octets (little-endian CRC32) for ALL recorded frame types.
        # The DLT number alone does not guarantee FCS inclusion in other
        # capture sources. This bounded proof intentionally fails closed
        # rather than parsing a frame with missing/corrupt FCS as genuine
        # original 802.11 packet evidence. Check management/ACK frames
        # too: damaged LLC/SNAP must not be hidden as 'no ARP' in SSID
        # negatives. CRC32 is NOT a cryptographic authenticity proof.
        if captured != original or len(frame) < 8:
            raise ValueError("native 802.11 PCAP has truncated or headerless FCS frame")
        native_fcs = int.from_bytes(frame[-4:], "little")
        computed_fcs = zlib.crc32(frame[:-4]) & 0xFFFFFFFF
        if native_fcs != computed_fcs:
            raise ValueError("native 802.11 frame FCS CRC32 does not match original bytes")
        fcs_checked += 1
        ctrl = int.from_bytes(frame[:2], "little")
        version, frame_type, subtype = ctrl & 3, (ctrl >> 2) & 3, (ctrl >> 4) & 15
        if version != 0 or frame_type == 3:
            raise ValueError("malformed original 802.11 frame control")
        if frame_type != 2:
            continue
        to_ds = bool(ctrl & 0x0100)
        from_ds = bool(ctrl & 0x0200)
        qos = bool(subtype & 0x08)
        # 24B basic MAC header, optional 6B Address4 (WDS), then
        # 2B QoS Control and 4B HT Control when indicated. FCS is a
        # separate four-byte trailer and must NOT overlap these fields.
        qos_offset = 24 + (6 if to_ds and from_ds else 0)
        header_bytes = (qos_offset
                        + (2 if qos else 0)
                        + (4 if qos and (ctrl & 0x8000) else 0))
        if len(frame) < header_bytes + 4:
            raise ValueError("truncated original 802.11 data header or FCS")
        if qos:
            # QoS Control bit 7 = A-MSDU Present (IEEE 802.11).
            # An A-MSDU contains subframe DA/SA/Length headers BEFORE
            # each MSDU; it is not one flat LLC/SNAP payload. Refuse
            # both the positive ARP candidate and a false negative
            # 'no ARP' assertion when that aggregate is not decoded.
            qos_control = int.from_bytes(frame[qos_offset:qos_offset+2], "little")
            if qos_control & 0x0080:
                raise ValueError("unparsed native IEEE80211 A-MSDU aggregate cannot prove ARP presence or absence")
        # A protected MPDU is opaque to this plaintext-only inspector.
        # Fragments can split the SNAP/RFC826 bytes over several frames.
        # Neither can be silently skipped as 'zero ARP' in a negative
        # SSID case just because the visible fragment lacks SNAP.
        if (ctrl & (0x0400 | 0x4000)
                or (int.from_bytes(frame[22:24], "little") & 0x000F)):
            raise ValueError("unsupported protected/fragmented/null-data native 802.11 ARP")
        payload = frame[header_bytes:-4]
        if not payload.startswith(SNAP_ARP):
            continue
        if subtype not in (0, 8):
            raise ValueError("unsupported protected/fragmented/null-data native 802.11 ARP")
        if len(payload) < len(SNAP_ARP) + 28:
            raise ValueError("truncated original 802.11 LLC/SNAP ARP with FCS")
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
        "original80211RecordTimeOrderVerified": True,
        "original80211FrameFcsVerified": fcs_checked == count,
        "nativeFcsValidatedFrameCount": fcs_checked,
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
        if (entry.get("original80211FrameFcsVerified") is not True
                or entry.get("nativeFcsValidatedFrameCount")
                   != entry.get("original80211PacketRecords")):
            raise ValueError("native WLAN ARP provenance lacks verified original frame FCS")
        if entry.get("original80211RecordTimeOrderVerified") is not True:
            raise ValueError("native WLAN ARP provenance lacks verified original record time order")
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
                            # This pinned infrastructure research case
                            # resolves an unknown wired peer via an L2
                            # broadcast ARP request. An 802.11 ToDS
                            # receiver (AP) is unicast, but Address3 is
                            # the original broadcast destination.
                            and req["destinationMac80211"] == ARP_ETHERNET_BROADCAST_MAC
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
        # A common *byte payload* is not necessarily a common packet
        # instance, and the two recorder timestamps can differ. Keep
        # both source-bound observations instead of silently substituting
        # the first owner's timestamps for the access-point recorder.
        # Keyed grouping is bounded by the 128 parsed ARP observations
        # and avoids the quadratic cross-product of all potential pairs.
        def grouped(pairs: list[tuple]) -> dict[tuple[str, str, str], list[tuple]]:
            found: dict[tuple[str, str, str], list[tuple]] = {}
            for request, reply in pairs:
                key = (request["rawArpHex"], reply["rawArpHex"],
                       request["bssidMac80211"])
                found.setdefault(key, []).append((request, reply))
            return found

        owner_a, owner_b = grouped(a), grouped(b)
        common_keys = owner_a.keys() & owner_b.keys()
        if len(common_keys) != 1:
            raise ValueError("native WLAN recorders lack one unambiguous common RFC826 payload pair")
        key = next(iter(common_keys))
        if len(owner_a[key]) != 1 or len(owner_b[key]) != 1:
            # One owner may contain more than one plausible instance of
            # identical raw ARP bytes (retries / repeated transactions).
            # Do NOT silently select the first and claim a unique pair.
            raise ValueError("native WLAN recorders have ambiguous repeated common RFC826 payload pairs")
        req, rep = owner_a[key][0]
        other_req, other_rep = owner_b[key][0]
        request_reply = [{
            "request": req, "reply": rep,
            "sourceBoundWlanHeaderCandidatesByOwner": {
                "host-a": {"request": req, "reply": rep},
                "access-point": {"request": other_req, "reply": other_rep},
            },
            "commonOriginalArpPayloadsAcrossCaptureOwnersVerified": True,
            "requestAndReplyHeaderCandidatesOnly": True,
            "inet47ApAddress3UsesApMac": True,
            "ethernetOriginMacPreservedIn80211Address3": False,
            "arpPayloadOriginMacPreserved": True,
            "observedAp80211Address3": rep["sourceMac80211"],
            "observedOriginalArpSenderMac": rep["arpSourceMac"],
        }]
    return {
        "schemaVersion": 1,
        "claim": "TWO_CAPTURED_80211_ARP_HEADER_CANDIDATES_ONLY",
        "wrongSsid": wrong_ssid,
        "perCaptureArpFrameCounts": {
            key: value["originalArpDataFrames"] for key,value in captures.items()
        },
        "allSourceBound80211FrameFcsVerified": True,
        "allSourceBound80211RecordTimeOrderVerified": True,
        "headerCandidates": request_reply,
        "arpRequestReplyCausallyPaired": False,
        "wirelessPacketPathVerified": False,
        "transparent80211SourceMacFidelityVerified": False,
        "pinnedInet47ApAddress3RewritingObserved": not wrong_ssid,
    }


def verify_arp_cross_medium_temporal_order(
    wifi_candidate: dict, ethernet_captures: list[dict],
    *, expected_ports: dict[str, str],
) -> dict:
    """Check original DLT105 and DLT1 RFC826 octet/timestamp consistency.

    The caller must independently verify each original recorder's SHA-256,
    interface ownership, and source document. The observed four-stage
    ordering is a *necessary* consistency check, not an identification
    of physical frames or a proof of causal bridging.
    """
    if (type(wifi_candidate) is not dict
            or wifi_candidate.get("wrongSsid") is not False
            or type(wifi_candidate.get("headerCandidates")) is not list
            or len(wifi_candidate["headerCandidates"]) != 1
            or type(expected_ports) is not dict
            or len(expected_ports) != 2
            or any(type(p) is not str or not p or type(owner) is not str
                   or not owner for p, owner in expected_ports.items())
            or len(set(expected_ports.values())) != 2
            or type(ethernet_captures) is not list
            or len(ethernet_captures) != 2):
        raise ValueError("invalid source-bound cross-medium ARP proof contract")

    def stamp(value: object) -> Decimal:
        # PCAP v2.4 timestamp fields are unsigned seconds and precisely
        # six or nine decimal fractional digits, never NaN/exponents.
        if (type(value) is not str or not re.fullmatch(
                r"(?:0|[1-9][0-9]{0,9})\.(?:[0-9]{6}|[0-9]{9})", value)):
            raise ValueError("non-native or invalid PCAP timestamp")
        result = Decimal(value)
        if not result.is_finite() or result < 0:
            raise ValueError("nonfinite or negative native PCAP timestamp")
        return result

    candidate = wifi_candidate["headerCandidates"][0]
    if (type(candidate) is not dict
            or candidate.get("requestAndReplyHeaderCandidatesOnly") is not True
            or candidate.get("commonOriginalArpPayloadsAcrossCaptureOwnersVerified") is not True
            or candidate.get("arpPayloadOriginMacPreserved") is not True):
        raise ValueError("unverified common native WLAN ARP payloads")
    req, rep = candidate["request"], candidate["reply"]
    if (req["opcode"] != "request" or rep["opcode"] != "reply"
            or req["rawArpHex"] == rep["rawArpHex"]):
        raise ValueError("invalid original WLAN ARP request/reply candidate")
    # Verify the original 802.11 envelope again at this public proof
    # boundary. A syntactically valid RFC826 request hidden inside a
    # wrong-MAC unicast 802.11 ToDS frame is not the observed broadcast
    # resolution transaction of the pinned network fixture.
    if (req.get("destinationMac80211") != ARP_ETHERNET_BROADCAST_MAC
            or req.get("sourceMac80211") != req.get("arpSourceMac")
            or rep.get("destinationMac80211") != req.get("arpSourceMac")
            or rep.get("arpTargetMac") != req.get("arpSourceMac")
            or req.get("toDistributionSystem") is not True
            or req.get("fromDistributionSystem") is not False
            or rep.get("toDistributionSystem") is not False
            or rep.get("fromDistributionSystem") is not True
            or req.get("bssidMac80211") != rep.get("bssidMac80211")):
        raise ValueError("native infrastructure WLAN ARP L2 envelope mismatch")
    by_owner = candidate.get("sourceBoundWlanHeaderCandidatesByOwner")
    if type(by_owner) is not dict or set(by_owner) != {"host-a", "access-point"}:
        raise ValueError("missing both source-bound original WLAN ARP recorder observations")
    required_header_fields = (
        "opcode", "rawArpHex", "sourceIpv4", "targetIpv4",
        "arpSourceMac", "arpTargetMac", "bssidMac80211",
        "sourceMac80211", "destinationMac80211",
        "toDistributionSystem", "fromDistributionSystem",
    )
    wlan_req_times: dict[str, Decimal] = {}
    wlan_rep_times: dict[str, Decimal] = {}
    for owner in ("host-a", "access-point"):
        pair = by_owner[owner]
        if (type(pair) is not dict
                or set(pair) != {"request", "reply"}
                or type(pair["request"]) is not dict
                or type(pair["reply"]) is not dict):
            raise ValueError("invalid source-bound WLAN ARP request/reply recorder pair")
        owner_req, owner_rep = pair["request"], pair["reply"]
        for observed, selected in ((owner_req, req), (owner_rep, rep)):
            if any(observed.get(key) != selected.get(key)
                   for key in required_header_fields):
                raise ValueError("source-bound WLAN recorder has mismatched original ARP header bytes")
        if owner == "host-a" and (owner_req != req or owner_rep != rep):
            raise ValueError("selected WLAN candidate differs from original host-a recorder")
        wlan_req_times[owner] = stamp(owner_req["timeSeconds"])
        wlan_rep_times[owner] = stamp(owner_rep["timeSeconds"])
        if wlan_req_times[owner] >= wlan_rep_times[owner]:
            raise ValueError("source-bound WLAN recorder request does not precede reply")

    by_port: dict[str, dict] = {}
    for entry in ethernet_captures:
        if type(entry) is not dict or type(entry.get("capture")) is not dict:
            raise ValueError("native Ethernet recorder lacks trusted interface identity")
        capture = entry["capture"]
        port = capture.get("sourcePortId")
        if (port not in expected_ports
                or capture.get("sourceModuleId") != expected_ports[port]
                or port in by_port
                or entry.get("emptyRecorderOutput") is not False
                or entry.get("truncatedForDisplay") is not False
                or entry.get("truncatedPacketRecords") != 0
                or type(entry.get("observations")) is not list
                or entry.get("arpFrames") != len(entry["observations"])):
            raise ValueError("incomplete or misattributed native Ethernet ARP capture")
        by_port[port] = entry
    if set(by_port) != set(expected_ports):
        raise ValueError("missing source-bound Ethernet recorder port")

    native_matches: dict[str, dict[str, dict]] = {}
    for port, entry in by_port.items():
        native_matches[port] = {}
        for opcode, wlan in (("request", req), ("reply", rep)):
            rows = [
                row for row in entry["observations"]
                if (row.get("opcode") == opcode
                    and row.get("rawArpHex") == wlan["rawArpHex"]
                    and row.get("senderMac") == wlan["arpSourceMac"]
                    and row.get("senderIPv4") == wlan["sourceIpv4"]
                    and row.get("targetIPv4") == wlan["targetIpv4"]
                    and row.get("targetMac") == wlan["arpTargetMac"]
                    and row.get("ethernetSourceMac") == wlan["arpSourceMac"]
                    # No VLAN policy is configured in this native ARP
                    # research fixture. A tagged or unexpected unicast
                    # request cannot silently reuse the same 28-byte
                    # RFC826 payload and be called the same L2 exchange.
                    and row.get("vlanIds") == []
                    and row.get("vlanTagTypes") == []
                    and row.get("ethernetDestinationMac") == (
                        ARP_ETHERNET_BROADCAST_MAC if opcode == "request"
                        else req["arpSourceMac"])
                    and row.get("capturedBytes") == row.get("originalBytes"))
            ]
            if len(rows) != 1:
                raise ValueError("missing or ambiguous identical original RFC826 Ethernet frame")
            native_matches[port][opcode] = rows[0]

    for opcode in ("request", "reply"):
        hashes = [native_matches[port][opcode].get("frameSha256")
                  for port in sorted(by_port)]
        if (any(type(d) is not str or not re.fullmatch(r"[a-f0-9]{64}", d)
                for d in hashes) or hashes[0] != hashes[1]):
            raise ValueError("original Ethernet frame bytes differ between declared cable ports")

    request_times = {
        port: stamp(rows["request"]["timeSeconds"])
        for port, rows in native_matches.items()
    }
    reply_times = {
        port: stamp(rows["reply"]["timeSeconds"])
        for port, rows in native_matches.items()
    }
    if not (max(wlan_req_times.values()) < min(request_times.values())
            and max(request_times.values()) < min(reply_times.values())
            and max(reply_times.values()) < min(wlan_rep_times.values())):
        raise ValueError("native Wi-Fi/Ethernet RFC826 packet timestamps are out of order")

    return {
        "schemaVersion": 1,
        "claim": "CONSISTENT_NATIVE_RFC826_CROSS_MEDIUM_PCAP_TIMELINE_ONLY",
        "wifiRequestTimeSeconds": req["timeSeconds"],
        "wifiRequestTimeSecondsByOwner": {
            owner: by_owner[owner]["request"]["timeSeconds"]
            for owner in sorted(by_owner)
        },
        "ethernetRequestTimeSecondsByPort": {
            port: native_matches[port]["request"]["timeSeconds"]
            for port in sorted(by_port)
        },
        "ethernetReplyTimeSecondsByPort": {
            port: native_matches[port]["reply"]["timeSeconds"]
            for port in sorted(by_port)
        },
        "wifiReplyTimeSeconds": rep["timeSeconds"],
        "wifiReplyTimeSecondsByOwner": {
            owner: by_owner[owner]["reply"]["timeSeconds"]
            for owner in sorted(by_owner)
        },
        "bothSourceBoundWlanRecorderTimelinesVerified": True,
        "crossMediumBytePayloadAgreementVerified": True,
        "crossMediumPcapTemporalOrderingVerified": True,
        "ethernetCableEndFrameBytesAgree": True,
        "nativeInfrastructureArpL2BroadcastAndUnicastEnvelopeVerified": True,
        "nativeInfrastructureEthernetArpUntaggedVerified": True,
        "independent80211ReceiverObservationVerified": False,
        "crossMediumPacketIdentityVerified": False,
        "causalRadioToEthernetFrameJoinVerified": False,
        "physicalCableDeliveryVerified": False,
    }
