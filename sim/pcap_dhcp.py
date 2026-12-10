"""Bounded original Ethernet/IPv4/UDP/DHCP PCAP byte decoder.

This module never fabricates network events or authorizes executable v3
DHCP facts. A caller must separately authenticate native PCAP bytes using
the pinned engine evidence SHA-256 before making native claims.
"""
from __future__ import annotations

from decimal import Decimal
import hashlib
import ipaddress
import struct
from typing import Any, Mapping

MAX_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 50000
MAX_DHCP = 200
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000000, 6),
    b"\xa1\xb2\xc3\xd4": (">", 1000000, 6),
    b"\x4d\x3c\xb2\xa1": ("<", 1000000000, 9),
    b"\xa1\xb2\x3c\x4d": (">", 1000000000, 9),
}
_NAMES = {1: "discover", 2: "offer", 3: "request", 5: "ack"}
_SINGLE = frozenset({1, 3, 50, 51, 53, 54, 58, 59})


def _checksum(data: bytes) -> bool:
    if len(data) % 2:
        data += b"\x00"
    total = sum((data[i] << 8) | data[i + 1]
                for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def _ip(raw: bytes) -> str:
    return str(ipaddress.IPv4Address(raw))


def _mac(raw: bytes) -> str:
    return ":".join(f"{n:02x}" for n in raw)


def _dhcp(frame: bytes) -> dict[str, Any] | None:
    if len(frame) < 14:
        raise ValueError("native Ethernet frame is shorter than its header")
    etype = int.from_bytes(frame[12:14], "big")
    cursor, vlans = 14, []
    while etype in (0x8100, 0x88A8):
        if len(vlans) >= 2 or len(frame) < cursor + 4:
            raise ValueError("invalid or excessive Ethernet VLAN tags")
        vlans.append(int.from_bytes(frame[cursor:cursor + 2], "big") & 0xFFF)
        etype = int.from_bytes(frame[cursor + 2:cursor + 4], "big")
        cursor += 4
    if etype != 0x0800:
        return None
    if len(frame) < cursor + 20:
        raise ValueError("truncated native IPv4 header")
    version, ihl = frame[cursor] >> 4, (frame[cursor] & 15) * 4
    if version != 4 or ihl < 20 or len(frame) < cursor + ihl:
        raise ValueError("invalid IPv4 version or header length")
    length = int.from_bytes(frame[cursor + 2:cursor + 4], "big")
    if length < ihl or len(frame) < cursor + length:
        raise ValueError("truncated IPv4 datagram")
    if not _checksum(frame[cursor:cursor + ihl]):
        raise ValueError("native IPv4 checksum invalid")
    flags = int.from_bytes(frame[cursor + 6:cursor + 8], "big")
    if flags & 0x8000:
        raise ValueError("invalid IPv4 reserved fragment bit")
    if frame[cursor + 9] != 17 or flags & 0x3FFF:
        return None
    udp_start = cursor + ihl
    if length - ihl < 8:
        raise ValueError("truncated native UDP header")
    src_port, dst_port, udp_len, checksum = struct.unpack_from("!HHHH", frame, udp_start)
    if (src_port, dst_port) not in ((68, 67), (67, 68)):
        return None
    if udp_len < 8 or udp_len != length - ihl:
        raise ValueError("DHCP UDP length conflicts with IPv4 total length")
    udp = frame[udp_start:udp_start + udp_len]
    if checksum:
        pseudo = (frame[cursor + 12:cursor + 20] + b"\x00\x11"
                  + struct.pack("!H", udp_len))
        if not _checksum(pseudo + udp):
            raise ValueError("DHCP UDP checksum invalid")
    dhcp = udp[8:]
    if len(dhcp) < 241 or dhcp[236:240] != b"\x63\x82\x53\x63":
        raise ValueError("missing DHCP BOOTP header or magic cookie")
    op, htype, hlen, _hops = dhcp[:4]
    if (op not in (1, 2) or htype != 1 or hlen != 6
            or dhcp[10:12] not in (b"\x00\x00", b"\x80\x00")
            or any(dhcp[34:44]) or not any(dhcp[28:34])):
        raise ValueError("invalid DHCP BOOTP header, flags or client MAC")
    options: dict[int, bytes] = {}
    pos, ended = 240, False
    while pos < len(dhcp):
        code = dhcp[pos]
        pos += 1
        if code == 255:
            ended = True
            break
        if code == 0:
            continue
        if pos >= len(dhcp):
            raise ValueError("truncated DHCP option length")
        size = dhcp[pos]
        pos += 1
        if pos + size > len(dhcp):
            raise ValueError("truncated DHCP option body")
        if code in options and code in _SINGLE:
            raise ValueError("ambiguous duplicate DHCP option")
        options[code] = dhcp[pos:pos + size]
        pos += size
    if not ended or any(dhcp[pos:]):
        raise ValueError("missing DHCP END tag or nonzero padding")
    if len(options.get(53, b"")) != 1:
        raise ValueError("missing or invalid DHCP message-type option")
    kind = options[53][0]
    if kind not in _NAMES or (op == 1) != (kind in (1, 3)):
        raise ValueError("DHCP message type and BOOTP opcode conflict")
    if (src_port, dst_port) != ((68, 67) if op == 1 else (67, 68)):
        raise ValueError("DHCP ports contradict the BOOTP opcode")
    for code in (1, 50, 54, 51, 58, 59):
        if code in options and len(options[code]) != 4:
            raise ValueError("DHCP address or timer option has invalid size")
    for code in (3, 6):
        if code in options and (not options[code] or len(options[code]) % 4):
            raise ValueError("DHCP router or DNS option has invalid size")
    if len(options.get(61, b"")) not in (0, 7):
        raise ValueError("unsupported DHCP client identifier")
    result = {
        "messageType": _NAMES[kind],
        "xid": int.from_bytes(dhcp[4:8], "big"),
        "clientMac": _mac(dhcp[28:34]),
        "yiaddr": _ip(dhcp[16:20]),
        "ciaddr": _ip(dhcp[12:16]),
        "giaddr": _ip(dhcp[24:28]),
        "sourceIPv4": _ip(frame[cursor + 12:cursor + 16]),
        "destinationIPv4": _ip(frame[cursor + 16:cursor + 20]),
        "sourceUdpPort": src_port, "destinationUdpPort": dst_port,
        "ethernetSourceMac": _mac(frame[6:12]),
        "ethernetDestinationMac": _mac(frame[:6]),
        "vlanIds": vlans,
        "ipv4ChecksumValid": True,
        "udpChecksumStatus": "VALID" if checksum else "NOT_PRESENT_IPV4_OPTIONAL",
        "dhcpPayloadSha256": hashlib.sha256(dhcp).hexdigest(),
        "frameSha256": hashlib.sha256(frame).hexdigest(),
    }
    for code, name in ((50, "requestedIPv4"), (54, "serverIdentifier"),
                       (1, "subnetMask")):
        if code in options:
            result[name] = _ip(options[code])
    if 3 in options:
        result["routers"] = [
            _ip(options[3][i:i + 4]) for i in range(0, len(options[3]), 4)
        ]
    for code, name in ((51, "leaseSeconds"), (58, "renewSeconds"),
                       (59, "rebindSeconds")):
        if code in options:
            result[name] = int.from_bytes(options[code], "big")
    return result


def inspect_ethernet_dhcp_pcap(raw: bytes) -> dict[str, Any]:
    """Decode bounded classic DLT1 records without inventing deliveries."""
    if type(raw) is not bytes or not 24 <= len(raw) <= MAX_BYTES:
        raise ValueError("invalid or oversized native DHCP PCAP")
    if raw[:4] not in _MAGIC:
        raise ValueError("unsupported classic DHCP PCAP magic")
    endian, precision, digits = _MAGIC[raw[:4]]
    major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack_from(
        endian + "HHIIII", raw, 4)
    if (major, minor) != (2, 4) or linktype != 1 or not 1 <= snaplen <= 65535:
        raise ValueError("unsupported native DHCP PCAP version/snaplen/link type")
    cursor, seen, dropped, prior = 24, 0, 0, -1
    observations: list[dict[str, Any]] = []
    while cursor < len(raw):
        if len(raw) - cursor < 16:
            raise ValueError("truncated native PCAP record header")
        sec, frac, caplen, original = struct.unpack_from(endian + "IIII", raw, cursor)
        cursor += 16
        if (frac >= precision or caplen > snaplen or caplen > original
                or caplen < 14 or caplen > len(raw) - cursor):
            raise ValueError("invalid native PCAP packet length/timestamp")
        instant = sec * precision + frac
        if instant < prior:
            raise ValueError("nonmonotone native PCAP timestamps")
        prior = instant
        seen += 1
        if seen > MAX_RECORDS:
            raise ValueError("excessive native PCAP packet records")
        frame = raw[cursor:cursor + caplen]
        cursor += caplen
        if caplen != original:
            dropped += 1
            continue
        packet = _dhcp(frame)
        if packet is not None:
            if len(observations) >= MAX_DHCP:
                raise ValueError("excessive native DHCP frames")
            observations.append({
                "captureIndex": seen,
                "timeSeconds": f"{sec}.{frac:0{digits}d}",
                **packet,
            })
    return {
        "schemaVersion": 1,
        "claim": "CAPTURED_ETHERNET_IPV4_UDP_DHCP_BYTES_ONLY",
        "packetRecords": seen, "truncatedRecords": dropped,
        "dhcpFrames": len(observations), "observations": observations,
        "captureComplete": dropped == 0,
        "wireDeliveryVerified": False,
        "clientAddressStateVerified": False,
    }


def verify_dhcp_pcap_control(
    positive: Mapping[str, Any], unavailable: Mapping[str, Any],
    *, corrected_research_client: bool = False,
) -> dict[str, Any]:
    """One exact native DORA vs control, with explicit pinned variant."""
    if type(corrected_research_client) is not bool:
        raise ValueError("DHCP client variant must be an explicit bool")
    for label, obs in (("positive", positive), ("negative", unavailable)):
        if (obs.get("claim") != "CAPTURED_ETHERNET_IPV4_UDP_DHCP_BYTES_ONLY"
                or obs.get("captureComplete") is not True
                or obs.get("truncatedRecords") != 0
                or type(obs.get("dhcpFrames")) is not int
                or obs["dhcpFrames"] != len(obs.get("observations", []))):
            raise ValueError(label + ": incomplete native DHCP PCAP")
    stages = positive["observations"]
    if ([stage["messageType"] for stage in stages]
            != ["discover", "offer", "request", "ack"]):
        raise ValueError("positive native PCAP lacks one exact DORA exchange")
    # The original pinned INET client regenerates xid when it sends a
    # DHCPREQUEST. The separately compiled research-only client overrides
    # sendRequest to preserve the original DISCOVER/OFFER xid. Both cases
    # are explicit independent native claims, not product authorization.
    discover_xid = stages[0]["xid"]
    request_xid = stages[2]["xid"]
    mac = {stage["clientMac"] for stage in stages}
    if (type(discover_xid) is not int or type(request_xid) is not int
            or not 0 <= discover_xid <= 0xFFFFFFFF
            or not 0 <= request_xid <= 0xFFFFFFFF
            or stages[1]["xid"] != discover_xid
            or stages[3]["xid"] != request_xid
            or ((discover_xid == request_xid) != corrected_research_client)
            or len(mac) != 1
            or next(iter(mac)) == "00:00:00:00:00:00"):
        raise ValueError("pinned INET DHCP xid exchange pairing/client MAC mismatch")
    times = [Decimal(stage["timeSeconds"]) for stage in stages]
    if times != sorted(times):
        raise ValueError("native DHCP packet timestamps are contradictory")
    if (stages[0]["yiaddr"] != "0.0.0.0"
            or stages[1]["yiaddr"] != "192.0.2.100"
            or stages[3]["yiaddr"] != "192.0.2.100"
            or stages[2].get("requestedIPv4") != "192.0.2.100"
            or any(stage.get("serverIdentifier") != "192.0.2.1"
                   for stage in stages[1:])
            or stages[3].get("subnetMask") != "255.255.255.0"
            or stages[3].get("leaseSeconds") != 30):
        raise ValueError("native DHCP pool, option or lease bytes inconsistent")
    negative_stages = unavailable["observations"]
    if (not negative_stages
            or any(stage["messageType"] != "discover" for stage in negative_stages)):
        raise ValueError("native DHCP no-server control includes response/no Discover")
    return {
        "status": ("NATIVE_DHCP_INITIAL_DORA_XID_CONTINUITY_VERIFIED"
                   if corrected_research_client
                   else "NATIVE_DHCP_BYTE_DECODED_WITH_RFC2131_XID_DIVERGENCE"),
        "clientVariant": ("RESEARCH_RFC2131_SELECTING_PATCH"
                          if corrected_research_client else "UPSTREAM_INET_4_7"),
        "discoverOfferXid": discover_xid,
        "requestAckXid": request_xid,
        "rfc2131DiscoverToRequestXidContinuous": corrected_research_client,
        "rfc2131InitialExchangeXidConformant": corrected_research_client,
        "rfc2131FullComplianceProven": False,
        "rfc2131DoraConformant": False,
        "rfc2131Deviation": (
            None if corrected_research_client else
            "PINNED_INET_4_7_DHCP_CLIENT_REGENERATES_XID_IN_REQUESTING"),
        "clientMac": next(iter(mac)),
        "positiveDhcpFrames": len(stages),
        "negativeDiscoverFrames": len(negative_stages),
        "leaseAddress": "192.0.2.100", "leaseSeconds": 30,
        "wireDeliveryVerified": False,
        "v3DhcpEngineBindingAuthorized": False,
    }
