"""INET 4.7.0 native 802.11 MAC upper/lower boundary vector proof.

Reads SHA-authenticated .sca and .vec bytes, not generated user claims.
Native packetSentToUpper proves an emission at the MAC upper interface;
it does *not* identify an individual frame across radio, MAC, and app.
A nonmatching SSID causes no data upcall, not necessarily a MAC drop.
"""
from __future__ import annotations

import shlex
from decimal import Decimal, InvalidOperation

from .sca import MAX_SCA_BYTES, MAX_VEC_LINE_LENGTH, parse_scalars_bytes
from .observed_timeline import MAX_TIMELINE_VECTOR_BYTES

MAC_SIGNALS = {
    "packetReceivedFromLower:count": "receivedFromLower",
    "packetSentToUpper:count": "sentToUpper",
    "packetDrop:count": "dropped",
}
VECTORS = {
    "packetReceivedFromLower:vector(packetBytes)": "receivedFromLower",
    "packetSentToUpper:vector(packetBytes)": "sentToUpper",
    "packetDrop:vector(packetBytes)": "dropped",
}
MAX_RECORDS_PER_SIGNAL = 2048
MAX_DECLARATIONS = 20_000


def verify_wifi_mac_boundary(
    scalar_raw: bytes, vector_raw: bytes, *,
    network_instance: str, station_name: str,
    access_point_name: str, wired_host_name: str,
    wrong_ssid: bool,
    udp_start_seconds: str = "5",
    udp_stop_seconds: str = "14",
) -> dict:
    """Check original upper-MAC forwarding, drops and UDP endpoint counters.

    On valid source-only research fixture names, match the exact generated
    INET module paths and native E/T/V samples, including empty vectors.
    """
    if (type(scalar_raw) is not bytes or not scalar_raw
            or len(scalar_raw) > MAX_SCA_BYTES
            or type(vector_raw) is not bytes or not vector_raw
            or len(vector_raw) > MAX_TIMELINE_VECTOR_BYTES
            or type(wrong_ssid) is not bool
            or not isinstance(network_instance, str)
            or not network_instance.startswith("SimNetwork_")
            or any(not isinstance(value, str) or not value.isidentifier()
                   for value in (station_name, access_point_name, wired_host_name))
            or len({station_name, access_point_name, wired_host_name}) != 3):
        raise ValueError("invalid bounded source-bound INET Wi-Fi MAC evidence")
    try:
        start, stop = Decimal(udp_start_seconds), Decimal(udp_stop_seconds)
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError("invalid source UDP time boundaries") from exc
    if not start.is_finite() or not stop.is_finite() or not 0 < start < stop:
        raise ValueError("invalid source UDP start and stop times")

    root = network_instance + "."
    module_by_role = {
        "station": root + station_name + ".wlan[0].mac",
        "accessPoint": root + access_point_name + ".wlan[0].mac",
    }
    source_app = root + station_name + ".app[0]"
    destination_app = root + wired_host_name + ".app[0]"
    scalars = parse_scalars_bytes(scalar_raw)
    exact = {}
    for entry in scalars:
        module, name = entry["module"], entry["name"]
        matching = next((role for role, full in module_by_role.items()
                         if full == module), None)
        if matching is not None and name in MAC_SIGNALS:
            key = (matching, MAC_SIGNALS[name])
        elif module == source_app and name == "packetSent:count":
            key = ("sourceApp", "sent")
        elif module == destination_app and name == "packetReceived:count":
            key = ("destinationApp", "received")
        else:
            continue
        if key in exact:
            raise ValueError("ambiguous duplicate native Wi-Fi MAC scalar")
        raw_value = entry["rawValue"]
        if not raw_value.isascii() or not raw_value.isdecimal():
            raise ValueError("invalid native Wi-Fi MAC scalar count")
        exact[key] = int(raw_value)

    expected_keys = {
        (role, label)
        for role in module_by_role for label in MAC_SIGNALS.values()
    } | {("sourceApp", "sent"), ("destinationApp", "received")}
    if set(exact) != expected_keys:
        raise ValueError("missing exact native Wi-Fi MAC or endpoint scalars")

    target_modules = {name: role for role, name in module_by_role.items()}
    decl: set[int] = set()
    target_ids: dict[int, tuple[str, str]] = {}
    signal_keys: set[tuple[str, str]] = set()
    samples: dict[tuple[str, str], list[dict]] = {
        (role, label): [] for role in module_by_role for label in VECTORS.values()
    }
    try:
        lines = vector_raw.decode("utf-8", errors="strict").splitlines()
    except UnicodeError as exc:
        raise ValueError("invalid native MAC vector encoding") from exc
    for line in lines:
        if len(line) > MAX_VEC_LINE_LENGTH:
            raise ValueError("oversized native MAC vector row")
        if line.startswith("vector "):
            try:
                fields = shlex.split(line)
            except ValueError as exc:
                raise ValueError("invalid native MAC vector declaration") from exc
            if len(fields) != 5 or not fields[1].isascii() or not fields[1].isdecimal():
                raise ValueError("invalid native MAC vector declaration")
            index = int(fields[1])
            if index in decl or len(decl) >= MAX_DECLARATIONS:
                raise ValueError("duplicate/excessive native MAC vector declaration")
            decl.add(index)
            role = target_modules.get(fields[2])
            label = VECTORS.get(fields[3])
            if role is not None and label is not None:
                key = (role, label)
                if key in signal_keys or fields[4] != "ETV":
                    raise ValueError("ambiguous or non-ETV native MAC vector")
                signal_keys.add(key)
                target_ids[index] = key
            continue
        parts = line.split()
        if not parts or not parts[0].isascii() or not parts[0].isdecimal():
            continue
        index = int(parts[0])
        if index not in decl:
            raise ValueError("native MAC vector sample lacks declaration")
        key = target_ids.get(index)
        if key is None:
            continue
        if len(parts) != 4 or not parts[1].isascii() or not parts[1].isdecimal():
            raise ValueError("malformed original MAC E/T/V sample")
        event_number = int(parts[1])
        try:
            event_time, packet_bytes = Decimal(parts[2]), Decimal(parts[3])
        except (InvalidOperation, ValueError) as exc:
            raise ValueError("invalid native MAC vector time or length") from exc
        if (not event_time.is_finite() or event_time < 0
                or not packet_bytes.is_finite() or packet_bytes <= 0
                or packet_bytes != packet_bytes.to_integral_value()):
            raise ValueError("invalid native MAC packet length or timestamp")
        rows = samples[key]
        if len(rows) >= MAX_RECORDS_PER_SIGNAL:
            raise ValueError("too many native MAC samples in bounded experiment")
        if (rows and (event_number <= rows[-1]["eventNumber"]
                      or event_time < Decimal(rows[-1]["simTimeSeconds"]))):
            raise ValueError("reordered native MAC event number or timestamp")
        rows.append({
            "eventNumber": event_number,
            "simTimeSeconds": str(event_time),
            "packetBytes": int(packet_bytes),
        })
    if signal_keys != set(samples):
        raise ValueError("incomplete exact native MAC vector declarations")
    for key in expected_keys:
        if key not in samples and key[0] not in {"sourceApp", "destinationApp"}:
            raise ValueError("internal MAC sample schema mismatch")
    for key, observed in samples.items():
        if len(observed) != exact[key]:
            raise ValueError("MAC scalar count does not equal original E/T/V sample count")

    ap_received = samples[("accessPoint", "receivedFromLower")]
    sta_received = samples[("station", "receivedFromLower")]
    forwarded = samples[("accessPoint", "sentToUpper")]
    if (len(ap_received) < 1 or len(sta_received) < 1
            or exact[("station", "sentToUpper")] != 0
            or exact[("station", "dropped")] != 0
            or exact[("accessPoint", "dropped")] != 0
            or exact[("sourceApp", "sent")] < 4):
        raise ValueError("native source MAC input/output/drop controls differ")
    if wrong_ssid:
        if (forwarded or exact[("destinationApp", "received")] != 0):
            raise ValueError("wrong SSID reached AP MAC upper output or wired sink")
    else:
        if (len(forwarded) < 4
                or len(forwarded) != exact[("destinationApp", "received")]
                or len(forwarded) > exact[("sourceApp", "sent")]
                or any(not start <= Decimal(row["simTimeSeconds"]) < stop
                       for row in forwarded)):
            raise ValueError("positive SSID lacks native AP MAC forwarding to upper layer")

    return {
        "schemaVersion": 1,
        "claim": "NATIVE_INET_WIFI_MAC_UPPER_BOUNDARY_VECTOR_AND_SCALAR_ONLY",
        "networkInstance": network_instance,
        "ssidMismatch": wrong_ssid,
        "macUpperBoundaryForwardingObserved": not wrong_ssid,
        "individualFrameAcceptedByMacVerified": False,
        "perFrameRadioToMacIdentityVerified": False,
        "perFrameMacToApplicationIdentityVerified": False,
        "malformedFrameDropBehaviorVerified": False,
        "reportedMacDropCount": {
            role: exact[(role, "dropped")] for role in module_by_role
        },
        "macCounts": {
            role: {
                name: exact[(role, name)] for name in MAC_SIGNALS.values()
            } for role in module_by_role
        },
        "sourceUdpPackets": exact[("sourceApp", "sent")],
        "wiredSinkUdpPackets": exact[("destinationApp", "received")],
        "apForwardToUpperSamples": forwarded[:64],
        "apReceiveFromLowerSamples": ap_received[:8],
        "staReceiveFromLowerSamples": sta_received[:8],
        "sampleDisplayTruncated": any(len(samples[key]) > limit
                                      for key, limit in (
                                          (("accessPoint", "sentToUpper"), 64),
                                          (("accessPoint", "receivedFromLower"), 8),
                                          (("station", "receivedFromLower"), 8),
                                      )),
    }
