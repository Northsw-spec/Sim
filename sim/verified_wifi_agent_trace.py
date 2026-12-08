"""Bounded INET 4.7.0 station-agent command proof from native .vec bytes.

Native commands/confirms are *not* captured 802.11 frame bytes, a MAC
packet path or a WLAN security handshake. The caller must independently
verify the complete run and the exact raw vector SHA-256 first.
"""
from __future__ import annotations

import shlex
from decimal import Decimal, InvalidOperation

from .sca import MAX_VEC_LINE_LENGTH
from .observed_timeline import MAX_TIMELINE_VECTOR_BYTES

SIGNALS = {
    "sentRequest:vector": "requests",
    "acceptConfirm:vector": "accepted",
    "dropConfirm:vector": "rejected",
}
SCAN, AUTHENTICATE, ASSOCIATE = 1, 2, 4
MAX_SAMPLES_PER_SIGNAL = 256
MAX_VECTOR_DECLARATIONS = 20000


def verify_wifi_agent_trace(
    raw: bytes, *, engine_module: str, ssid_mismatch: bool,
    app_start_seconds: str = "5",
) -> dict:
    """Verify an exact module's native E/T/V station-agent code sequence.

    Codes 1/2/4 are INET Ieee80211Primitives.msg command/confirm
    enum values, not serialized IEEE 802.11 management frame subtypes.
    """
    if (not isinstance(raw, bytes) or len(raw) > MAX_TIMELINE_VECTOR_BYTES
            or not raw or not isinstance(engine_module, str)
            or not engine_module.startswith("SimNetwork_")
            or not engine_module.endswith(".wlan[0].agent")
            or type(ssid_mismatch) is not bool):
        raise ValueError("invalid bounded Wi-Fi station-agent vector evidence")
    try:
        start = Decimal(app_start_seconds)
    except (InvalidOperation, TypeError) as error:
        raise ValueError("invalid source application start") from error
    if not start.is_finite() or start <= 0:
        raise ValueError("invalid source application start")

    declarations: set[int] = set()
    target_ids: dict[int, str] = {}
    seen_signals: set[str] = set()
    samples: dict[str, list[dict]] = {name: [] for name in SIGNALS.values()}
    try:
        lines = raw.decode("utf-8", errors="strict").splitlines()
    except UnicodeError as error:
        raise ValueError("native vectors are not UTF-8") from error
    for line_number, line in enumerate(lines, 1):
        if len(line) > MAX_VEC_LINE_LENGTH:
            raise ValueError("native vector line exceeds bounded parser")
        if line.startswith("vector "):
            try:
                fields = shlex.split(line)
            except ValueError as error:
                raise ValueError("invalid native vector declaration") from error
            if len(fields) != 5 or not fields[1].isdecimal():
                raise ValueError("invalid native vector declaration")
            index = int(fields[1])
            if index in declarations or len(declarations) >= MAX_VECTOR_DECLARATIONS:
                raise ValueError("duplicate or excessive native vector declaration")
            declarations.add(index)
            if fields[2] == engine_module and fields[3] in SIGNALS:
                if fields[3] in seen_signals or fields[4] != "ETV":
                    raise ValueError("ambiguous native Wi-Fi agent vector")
                seen_signals.add(fields[3])
                target_ids[index] = SIGNALS[fields[3]]
            continue
        parts = line.split()
        if not parts or not parts[0].isdecimal():
            continue
        index = int(parts[0])
        if index not in declarations:
            raise ValueError("native vector sample has no declaration")
        name = target_ids.get(index)
        if name is None:
            continue
        if len(parts) != 4 or not parts[1].isdecimal():
            raise ValueError("native Wi-Fi agent vector lacks exact E/T/V fields")
        try:
            timestamp, value = Decimal(parts[2]), Decimal(parts[3])
        except (InvalidOperation, ValueError) as error:
            raise ValueError("malformed station-agent sample") from error
        if (not timestamp.is_finite() or timestamp < 0
                or not value.is_finite() or value != value.to_integral_value()
                or value not in (SCAN, AUTHENTICATE, ASSOCIATE)):
            raise ValueError("invalid native station-agent timestamp or code")
        records = samples[name]
        if len(records) >= MAX_SAMPLES_PER_SIGNAL:
            raise ValueError("native station-agent sample limit exceeded")
        event = int(parts[1])
        if records and (event <= records[-1]["eventNumber"]
                        or timestamp < Decimal(records[-1]["simTimeSeconds"])):
            raise ValueError("nonincreasing native Wi-Fi agent signal events")
        records.append({"eventNumber": event,
                        "simTimeSeconds": str(timestamp), "code": int(value)})
    if seen_signals != set(SIGNALS):
        raise ValueError("missing exact Wi-Fi agent E/T/V signals")
    requests, accepted, rejected = (
        samples["requests"], samples["accepted"], samples["rejected"])
    if ssid_mismatch:
        if (len(requests) < 4 or any(s["code"] != SCAN for s in requests)
                or accepted or len(rejected) < 3
                or any(s["code"] != SCAN for s in rejected)
                or any(Decimal(s["simTimeSeconds"]) >= start for s in requests[:3])):
            raise ValueError("wrong-SSID case did not remain scan-only")
        if any((s["eventNumber"], Decimal(s["simTimeSeconds"])) <
               (requests[0]["eventNumber"], Decimal(requests[0]["simTimeSeconds"]))
               for s in rejected):
            raise ValueError("rejected station command predates scan request")
    else:
        expected = [SCAN, AUTHENTICATE, ASSOCIATE]
        if ([s["code"] for s in requests] != expected
                or [s["code"] for s in accepted] != expected or rejected):
            raise ValueError("matching-SSID scan/auth/associate sequence absent")
        for request, confirm in zip(requests, accepted):
            if ((request["eventNumber"], Decimal(request["simTimeSeconds"])) >
                    (confirm["eventNumber"], Decimal(confirm["simTimeSeconds"]))):
                raise ValueError("station management confirm predates request")
        if Decimal(accepted[-1]["simTimeSeconds"]) >= start:
            raise ValueError("association confirm occurs after application start")
    return {
        "schemaVersion": 1,
        "claim": "RAW_INET_STATION_AGENT_COMMAND_SEQUENCE_ONLY",
        "engineModule": engine_module,
        "stationAssociatedByNativeAgent": not ssid_mismatch,
        "managementFrameBytesVerified": False,
        "managementPacketPathVerified": False,
        "wpaAuthenticationVerified": False,
        "requests": requests,
        "accepted": accepted,
        "rejected": rejected,
    }
