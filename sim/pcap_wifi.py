"""Bounded native IEEE 802.11 classic PCAP byte inspection, INET 4.7.

Only raw DLT 105 (IEEE802_11) frame headers are interpreted. A capture
point records both directions; a frame's MAC transmitter/receiver fields
are NOT proof that a particular capture point transmitted that frame,
nor proof of a causal air-interface delivery.
Caller must validate each source-bound capture's manifest SHA first.
"""
from __future__ import annotations

import struct

MAX_WIFI_PCAP_BYTES = 16 * 1024 * 1024
MAX_WIFI_PACKETS = 4096
MAX_SNAPLEN = 65535
LINKTYPE_IEEE80211 = 105

MGMT_SUBTYPES = {
    0: "association-request", 1: "association-response",
    2: "reassociation-request", 3: "reassociation-response",
    4: "probe-request", 5: "probe-response", 8: "beacon",
    10: "disassociation", 11: "authentication", 12: "deauthentication",
    13: "action",
}


def _mac(raw: bytes) -> str:
    return ":".join(f"{part:02x}" for part in raw)


def inspect_ieee80211_pcap(raw: bytes) -> dict:
    if not isinstance(raw, bytes) or len(raw) > MAX_WIFI_PCAP_BYTES or len(raw) < 24:
        raise ValueError("invalid bounded native Wi-Fi PCAP")
    encoding = {
        b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
        b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
        b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
        b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    }.get(raw[:4])
    if encoding is None:
        raise ValueError("not a supported classic PCAP byte order")
    endian, time_divisor = encoding
    major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack_from(
        endian + "HHiiII", raw, 4)
    if major != 2 or minor != 4 or snaplen < 24 or snaplen > MAX_SNAPLEN:
        raise ValueError("invalid native Wi-Fi PCAP global header")
    if linktype != LINKTYPE_IEEE80211:
        raise ValueError("native Wi-Fi PCAP must have DLT_IEEE802_11 (105)")

    offset = 24
    count = 0
    management: list[dict] = []
    subtype_counts: dict[str, int] = {}
    while offset < len(raw):
        count += 1
        if count > MAX_WIFI_PACKETS or len(raw) - offset < 16:
            raise ValueError("truncated or excessive Wi-Fi PCAP packet records")
        seconds, fraction, captured, original = struct.unpack_from(
            endian + "IIII", raw, offset)
        offset += 16
        if (fraction >= time_divisor or captured > snaplen or captured > original
                or captured < 2 or offset + captured > len(raw)):
            raise ValueError("invalid or truncated Wi-Fi PCAP packet record")
        frame = raw[offset:offset+captured]
        offset += captured
        ctrl = int.from_bytes(frame[:2], "little")
        version, frame_type, subtype = ctrl & 3, (ctrl >> 2) & 3, (ctrl >> 4) & 15
        if version != 0 or frame_type == 3:
            raise ValueError("invalid 802.11 frame control bytes")
        if frame_type == 0:
            if len(frame) < 24:
                raise ValueError("truncated native 802.11 management frame")
            # Header fields: frame control, duration, receiver/destination,
            # transmitter/source, BSSID, sequence/fragment. MACs from the
            # actual captured octets, not simulated source configuration.
            name = MGMT_SUBTYPES.get(subtype, f"unknown-{subtype}")
            subtype_counts[name] = subtype_counts.get(name, 0) + 1
            if len(management) < 256:
                management.append({
                    "frameType": 0, "subtype": subtype, "subtypeName": name,
                    "receiverMAC": _mac(frame[4:10]),
                    "transmitterMAC": _mac(frame[10:16]),
                    "bssidMAC": _mac(frame[16:22]),
                    "sequenceNumber": int.from_bytes(frame[22:24], "little") >> 4,
                    "timestampSeconds": seconds,
                    "timestampFraction": fraction,
                    "capturedBytes": captured,
                    "rawFrameHex": frame.hex() if len(frame) <= 512 else frame[:32].hex(),
                    "fullFrameRecorded": len(frame) <= 512,
                })
    if count == 0 or not management:
        raise ValueError("no native IEEE 802.11 management frames in PCAP")
    return {
        "schemaVersion": 1,
        "claim": "NATIVE_INET_IEEE80211_MANAGEMENT_HEADER_BYTES_ONLY",
        "pcapLinkType": LINKTYPE_IEEE80211,
        "packetCount": count,
        "managementFrames": sum(subtype_counts.values()),
        "subtypeCounts": subtype_counts,
        "sampleFrames": management,
        "captureDirectionVerified": False,
        "airDeliveryVerified": False,
        "wpaAuthenticationVerified": False,
    }


def verify_native_wifi_captures(run_root, captures, hashes) -> list[dict]:
    """Independently replay exact source-owned 802.11 PCAP bytes and headers.

    Also detects any unexpected/missing Wi-Fi file, type/name substitution,
    symlink, incorrect SHA or invalid native management header.
    """
    import hashlib
    import re
    from collections.abc import Mapping
    from pathlib import Path
    from .evidence_io import read_bounded_regular_bytes

    if not isinstance(run_root, Path) or not isinstance(captures, (tuple, list)):
        raise ValueError("Wi-Fi capture replay requires trusted root and list")
    if len(captures) not in (0, 2):
        raise ValueError("Wi-Fi capture scope must be zero or two bounded WLAN interfaces")
    paths = []
    owners = []
    for item in captures:
        if not isinstance(item, Mapping):
            raise ValueError("Wi-Fi capture contract is not a mapping")
        path, owner, interface = (
            item.get("relativePath"), item.get("sourceModuleId"),
            item.get("engineInterfaceModule"))
        if (not isinstance(path, str)
                or not re.fullmatch(r"results/sim-wifi-[0-9a-f]{20}\.pcap", path)
                or not isinstance(owner, str) or not owner
                or not isinstance(interface, str)
                or not interface.endswith(".wlan[0]")
                or type(item.get("interfaceIndex")) is not int
                or item["interfaceIndex"] != 0):
            raise ValueError("unbound source Wi-Fi interface or path")
        paths.append(path)
        owners.append(owner)
    if len(set(paths)) != len(paths) or len(set(owners)) != len(owners):
        raise ValueError("ambiguous Wi-Fi source captures")
    results = run_root / "results"
    if results.is_symlink() or not results.is_dir():
        raise ValueError("native Wi-Fi PCAP result directory is unsafe")
    found = sorted("results/" + path.name for path in results.iterdir()
                   if path.name.startswith("sim-wifi-") and path.suffix in (".pcap", ".pcapng"))
    if found != sorted(paths):
        raise ValueError("missing or unexpected native Wi-Fi capture")
    replayed = []
    for item in captures:
        relative = item["relativePath"]
        expected = hashes.get(relative) if isinstance(hashes, Mapping) else None
        if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
            raise ValueError("native Wi-Fi raw-file SHA is missing")
        raw = read_bounded_regular_bytes(run_root / relative, MAX_WIFI_PCAP_BYTES)
        sha = hashlib.sha256(raw).hexdigest()
        if sha != expected:
            raise ValueError("native Wi-Fi PCAP bytes differ from raw manifest")
        replayed.append({
            "capture": dict(item), "sourceRawPcapSha256": sha,
            "observations": inspect_ieee80211_pcap(raw),
        })
    return replayed
