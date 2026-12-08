"""Independent SHA-bound INET 4.7 real Arp over Wi-Fi bridge proof.

Claims actual INET Arp module type, E/T/V real ARP packet-length signals
and wired Ethernet RFC826 request/reply bytes at independently captured
source-bound physical cable interfaces. Does not conflate distinct ARP
packets with a causal request/reply transaction or claim radio packet ID.
"""
from __future__ import annotations

import shlex
from decimal import Decimal, InvalidOperation

from .sca import MAX_SCA_BYTES, MAX_VEC_LINE_LENGTH, parse_scalars_bytes
from .observed_timeline import MAX_TIMELINE_VECTOR_BYTES

COUNTERS = (
    "arpResolutionInitiated:count",
    "arpResolutionCompleted:count",
    "arpResolutionFailed:count",
    "arpRequestSent:count",
    "arpReplySent:count",
)
PACKET_SIGNALS = {
    "arpRequestSent:vector(packetBytes)": "request",
    "arpReplySent:vector(packetBytes)": "reply",
}
MAX_NATIVE_ARP_SAMPLES = 512
MAX_ARP_VECTOR_IDS = 20000


def verify_wifi_real_arp(
    raw_sca: bytes, raw_vec: bytes, *, network_instance: str,
    station_name: str, wired_host_name: str, wrong_ssid: bool,
    udp_start_seconds: str = "5",
) -> dict:
    if (type(raw_sca) is not bytes or not raw_sca or len(raw_sca) > MAX_SCA_BYTES
            or type(raw_vec) is not bytes or not raw_vec
            or len(raw_vec) > MAX_TIMELINE_VECTOR_BYTES
            or not raw_vec or type(wrong_ssid) is not bool
            or not isinstance(network_instance, str)
            or not network_instance.startswith("SimNetwork_")
            or any(not isinstance(s, str) or not s.isidentifier()
                   for s in (station_name, wired_host_name))
            or station_name == wired_host_name):
        raise ValueError("invalid bounded real INET ARP source")
    try:
        start = Decimal(udp_start_seconds)
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError("invalid ARP application start time") from exc
    if not start.is_finite() or start <= 0:
        raise ValueError("ARP app start must be positive")

    modules = {
        "station": network_instance + "." + station_name + ".ipv4.arp",
        "wiredSink": network_instance + "." + wired_host_name + ".ipv4.arp",
    }
    # The actual original .sca contains runtime 'par' NED concrete
    # submodule types. A source-only ini claim "Arp" is NOT sufficient.
    types: dict[str, str] = {}
    seen_runtime_arp: set[str] = set()
    try:
        scalar_lines = raw_sca.decode("utf-8", errors="strict").splitlines()
    except UnicodeError as exc:
        raise ValueError("corrupt original ARP scalar encoding") from exc
    for line in scalar_lines:
        if not line.startswith("par "):
            continue
        if not (" typename " in line and ".ipv4.arp " in line):
            continue
        try:
            fields = shlex.split(line)
        except ValueError as exc:
            raise ValueError("malformed original ARP module type") from exc
        if len(fields) != 4 or fields[0] != "par" or fields[2] != "typename":
            raise ValueError("invalid original ARP module declaration")
        exact = next((role for role, name in modules.items()
                      if fields[1] == name), None)
        if exact is None:
            continue
        if exact in seen_runtime_arp:
            raise ValueError("ambiguous native ARP module type")
        seen_runtime_arp.add(exact)
        types[exact] = fields[3].strip('"')
    if set(types) != set(modules) or any(
        name != "inet.networklayer.arp.ipv4.Arp" for name in types.values()
    ):
        raise ValueError("actual native IPv4 ARP module is not ordinary inet::Arp")

    records = parse_scalars_bytes(raw_sca)
    scalar_values: dict[tuple[str, str], int] = {}
    for rec in records:
        role = next((key for key, name in modules.items()
                     if rec["module"] == name), None)
        if role is None or rec["name"] not in COUNTERS:
            continue
        key = (role, rec["name"])
        if key in scalar_values:
            raise ValueError("duplicate exact native ARP counter")
        raw = rec["rawValue"]
        if not raw.isascii() or not raw.isdecimal():
            raise ValueError("noninteger native INET ARP counter")
        value = int(raw)
        if value > MAX_NATIVE_ARP_SAMPLES:
            raise ValueError("unbounded native INET ARP counter")
        scalar_values[key] = value
    expected = {(role, counter) for role in modules for counter in COUNTERS}
    if set(scalar_values) != expected:
        raise ValueError("incomplete exact native ARP counter set")

    declarations: set[int] = set()
    recognized: dict[int, tuple[str, str]] = {}
    found: set[tuple[str, str]] = set()
    samples: dict[tuple[str, str], list[dict]] = {
        (role, kind): [] for role in modules for kind in PACKET_SIGNALS.values()
    }
    try:
        lines = raw_vec.decode("utf-8", errors="strict").splitlines()
    except UnicodeError as exc:
        raise ValueError("corrupt original ARP packet vector") from exc
    for line in lines:
        if len(line) > MAX_VEC_LINE_LENGTH:
            raise ValueError("oversized original ARP vector row")
        if line.startswith("vector "):
            try:
                fields = shlex.split(line)
            except ValueError as exc:
                raise ValueError("malformed native ARP vector declaration") from exc
            if len(fields) != 5 or not fields[1].isascii() or not fields[1].isdecimal():
                raise ValueError("invalid native ARP vector declaration")
            index = int(fields[1])
            if index in declarations or len(declarations) >= MAX_ARP_VECTOR_IDS:
                raise ValueError("duplicated or excessive native ARP vector IDs")
            declarations.add(index)
            role = next((key for key, name in modules.items()
                         if fields[2] == name), None)
            kind = PACKET_SIGNALS.get(fields[3])
            if role is not None and kind is not None:
                key = (role, kind)
                if key in found or fields[4] != "ETV":
                    raise ValueError("ambiguous native ARP vector at exact module")
                found.add(key)
                recognized[index] = key
            continue
        parts = line.split()
        if not parts or not parts[0].isascii() or not parts[0].isdecimal():
            continue
        number = int(parts[0])
        if number not in declarations:
            raise ValueError("original ARP vector sample has no declaration")
        key = recognized.get(number)
        if key is None:
            continue
        if len(parts) != 4 or not parts[1].isascii() or not parts[1].isdecimal():
            raise ValueError("original ARP packet sample is not E/T/V")
        try:
            time, size = Decimal(parts[2]), Decimal(parts[3])
        except (InvalidOperation, ValueError) as exc:
            raise ValueError("invalid native ARP vector timestamp/bytes") from exc
        if (not time.is_finite() or time < 0
                or size != 28 or not size.is_finite()):
            raise ValueError("not a native 28-octet ARP message")
        event = int(parts[1])
        seq = samples[key]
        if len(seq) >= MAX_NATIVE_ARP_SAMPLES:
            raise ValueError("excessive native ARP vector samples")
        if seq and (event <= seq[-1]["eventNumber"]
                    or time < Decimal(seq[-1]["simTimeSeconds"])):
            raise ValueError("noncausal native ARP vector ordering")
        seq.append({"eventNumber": event,
                    "simTimeSeconds": str(time), "packetBytes": int(size)})
    if found != set(samples):
        raise ValueError("missing exact native ARP request/reply E/T/V stream")
    for role in modules:
        for kind, scalar in (
            ("request", "arpRequestSent:count"),
            ("reply", "arpReplySent:count"),
        ):
            if len(samples[(role, kind)]) != scalar_values[(role, scalar)]:
                raise ValueError("ARP packet vector count contradicts native scalar")
    source_requests = samples[("station", "request")]
    sink_replies = samples[("wiredSink", "reply")]
    if (scalar_values[("wiredSink", "arpRequestSent:count")] != 0
            or scalar_values[("station", "arpReplySent:count")] != 0
            or any(Decimal(x["simTimeSeconds"]) < start
                   for x in source_requests)):
        raise ValueError("ARP station/recipient direction and start time differ")
    if wrong_ssid:
        # The real negative INET run has no native ARP initiation at all;
        # requests are not sent from a station without association.
        if (source_requests or sink_replies
                or scalar_values[("station", "arpResolutionInitiated:count")] != 0
                or scalar_values[("station", "arpResolutionCompleted:count")] != 0
                or scalar_values[("station", "arpResolutionFailed:count")] != 0
                or scalar_values[("wiredSink", "arpResolutionCompleted:count")] != 0):
            raise ValueError("wrong SSID initiated ARP or resolved an unreachable peer")
    else:
        if (len(source_requests) < 1
                or len(sink_replies) < 1
                or scalar_values[("station", "arpResolutionInitiated:count")] < 1
                or scalar_values[("station", "arpResolutionCompleted:count")] < 1
                or any(Decimal(x["simTimeSeconds"]) < start for x in sink_replies)):
            raise ValueError("no real INET ARP request/reply and completed resolution")
    return {
        "schemaVersion": 1,
        "claim": "REAL_INET_IPV4_ARP_SCALARS_AND_ORIGINAL_PACKET_VECTORS_ONLY",
        "sourceArpModules": types,
        "wrongSsid": wrong_ssid,
        "stationRequestCount": len(source_requests),
        "wiredHostReplyCount": len(sink_replies),
        "stationResolutionCompleted": scalar_values[("station", "arpResolutionCompleted:count")],
        "stationResolutionFailed": scalar_values[("station", "arpResolutionFailed:count")],
        "stationRequestSamples": source_requests[:20],
        "wiredHostReplySamples": sink_replies[:20],
        "arpRequestReplyCausallyPaired": False,
        "radioMacFrameIdentityVerified": False,
        "globalArpUsed": False,
    }
