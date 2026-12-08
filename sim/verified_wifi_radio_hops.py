"""Fail-closed native OMNeT++ 6.4 Wi-Fi sendDirect -> radio dispatch proof.

An authenticated .elog shows an INET WirelessSignal sent by one exact
source radio, routed through the opposite node's declared radioIn gate,
and actually dispatched by a later E event at the destination radio,
with the SAME message ID / causal event and the predicted arrival time.

This is *kernel receiver-module dispatch*, NOT proof that MAC accepted
the frame, that radio noise allowed correct decoding, physical-world
transmission, WPA authentication, or vendor-specific behavior.
"""
from __future__ import annotations

import shlex
from collections import Counter
from decimal import Decimal, InvalidOperation

from .kernel_cable_hops import (
    MAX_KERNEL_ELOG_BYTES, MAX_KERNEL_LINE_BYTES, MAX_KERNEL_LINES,
)

RADIO_SIGNAL_CLASS = "inet::physicallayer::WirelessSignal"
RADIO_TYPE = "inet.physicallayer.wireless.ieee80211.packetlevel.Ieee80211Radio"
AP_TYPE = "inet.node.wireless.AccessPoint"
STATION_TYPE = "inet.node.inet.WirelessHost"
MAX_RADIO_DISPATCHES = 4096
MAX_MODULES = 8192
MAX_GATES = 16384

_CONTROL_ROUTES = {
    "Auth": ("host-a", "access-point"),
    "Auth-OK": ("access-point", "host-a"),
    "Assoc": ("host-a", "access-point"),
    "AssocResp-OK": ("access-point", "host-a"),
}


def _entry(line: str) -> tuple[str, dict[str, str]]:
    try:
        parts = shlex.split(line, posix=True)
    except ValueError as exc:
        raise ValueError("unparsable native eventlog line") from exc
    if not parts or (len(parts) - 1) % 2:
        raise ValueError("malformed native eventlog entry")
    fields: dict[str, str] = {}
    for idx in range(1, len(parts), 2):
        if parts[idx] in fields:
            raise ValueError("duplicate native eventlog field")
        fields[parts[idx]] = parts[idx + 1]
    return parts[0], fields


def _id(value: str | None, *, positive: bool = True) -> int:
    if not isinstance(value, str) or not value.isascii() or not value.isdecimal():
        raise ValueError("invalid native radio module/event/message ID")
    number = int(value)
    if positive and number < 1:
        raise ValueError("native radio module ID must be positive")
    return number


def _time(value: str | None) -> Decimal:
    try:
        number = Decimal(value)
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError("invalid native radio simulation time") from exc
    if not number.is_finite() or number < 0:
        raise ValueError("nonfinite or negative native radio time")
    return number


def verify_native_wifi_radio_hops(
    raw: bytes, *, network_name: str, station_name: str,
    access_point_name: str, ssid_mismatch: bool,
    application_start_seconds: str = "5",
) -> dict:
    """Require source-bound radio TX and independent causal receiver E events.

    Interface and NED names originate from a separately validated,
    SHA-authenticated compiled source model, NEVER an .elog string search.
    """
    if (type(raw) is not bytes or not raw or len(raw) > MAX_KERNEL_ELOG_BYTES
            or type(ssid_mismatch) is not bool
            or not isinstance(network_name, str)
            or not network_name.startswith("SimNetwork_")
            or not isinstance(station_name, str) or not station_name
            or not isinstance(access_point_name, str) or not access_point_name
            or station_name == access_point_name):
        raise ValueError("invalid source-bound bounded radio proof request")
    limit = _time(application_start_seconds)
    if limit <= 0:
        raise ValueError("application start must be positive")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ValueError("invalid native eventlog encoding") from exc

    modules: dict[int, tuple[str, int | None, str]] = {}
    gates: dict[tuple[int, str, int | None], tuple[int, bool]] = {}
    current: tuple[int, Decimal, int] | None = None
    send: dict | None = None
    pending: dict[tuple[int, int], dict] = {}
    sent_ids: set[int] = set()
    observations: list[dict] = []
    saw_start = False
    saw_end = False
    event_count = 0

    def full_path(module_id: int) -> str:
        path: list[str] = []
        seen: set[int] = set()
        for _ in range(12):
            if module_id in seen or module_id not in modules:
                return ""
            seen.add(module_id)
            name, parent, _kind = modules[module_id]
            path.append(name)
            if parent is None:
                return ".".join(reversed(path))
            module_id = parent
        return ""

    def radio_modules() -> dict[str, tuple[int, int, int]]:
        expected = {
            "host-a": (station_name, STATION_TYPE),
            "access-point": (access_point_name, AP_TYPE),
        }
        found: dict[str, tuple[int, int, int]] = {}
        for module_id, (_name, parent, module_type) in modules.items():
            if module_type != RADIO_TYPE:
                continue
            path = full_path(module_id)
            for role, (node_name, node_type) in expected.items():
                if path == f"{network_name}.{node_name}.wlan[0].radio":
                    if role in found or parent is None or parent not in modules:
                        raise ValueError("ambiguous native WLAN radio identity")
                    wlan_id = parent
                    node_id = modules[wlan_id][1]
                    if (node_id is None or node_id not in modules
                            or modules[node_id][2] != node_type
                            or modules[wlan_id][0] != "wlan[0]"):
                        raise ValueError("radio module is not a bound INET wireless node")
                    found[role] = (module_id, wlan_id, node_id)
        return found

    def gate(module_id: int, name: str, index: int | None) -> int:
        rec = gates.get((module_id, name, index))
        if rec is None or rec[1]:
            raise ValueError("missing exact native radio input gate")
        return rec[0]

    for line_no, raw_line in enumerate(text.splitlines(), 1):
        if line_no > MAX_KERNEL_LINES or len(raw_line.encode("utf-8")) > MAX_KERNEL_LINE_BYTES:
            raise ValueError("native radio eventlog exceeds bounded limits")
        if not raw_line or raw_line.startswith("#") or raw_line.startswith("- "):
            continue
        kind = raw_line.split(" ", 1)[0]
        if saw_end:
            raise ValueError("radio eventlog has records after SimulationEnd")
        if not saw_start and kind != "SB":
            raise ValueError("radio eventlog must begin with SimulationBegin")
        if kind not in {"SB", "SE", "MC", "GC", "GD", "MD", "E", "BS", "SD", "SH", "ES"}:
            continue
        kind, fields = _entry(raw_line)
        if kind == "SB":
            if saw_start:
                raise ValueError("duplicate native radio SimulationBegin")
            saw_start = True
        elif kind == "SE":
            if send is not None:
                raise ValueError("native radio send missing EndSend")
            saw_end = True
        elif kind == "MC":
            mid = _id(fields.get("id"))
            parent = _id(fields["pid"]) if "pid" in fields else None
            name, model_type = fields.get("n"), fields.get("t")
            if (mid in modules or len(modules) >= MAX_MODULES
                    or not name or len(name) > 160 or not model_type):
                raise ValueError("duplicate/excessive/untyped native module")
            modules[mid] = (name, parent, model_type)
        elif kind in {"MD", "GD"}:
            # The pinned fixture is static: disappearance of a radio,
            # its WLAN interface, or its node invalidates path attribution.
            mid = _id(fields.get("id")) if kind == "MD" else _id(fields.get("m"))
            radios = radio_modules()
            if any(mid in identity for identity in radios.values()):
                raise ValueError("native radio, node or WLAN interface was removed")
        elif kind == "GC":
            mid, gid = _id(fields.get("m")), _id(fields.get("g"), positive=False)
            idx_text = fields.get("i")
            idx = _id(idx_text, positive=False) if idx_text is not None else None
            name = fields.get("n")
            if not name or len(name) > 160 or len(gates) >= MAX_GATES:
                raise ValueError("invalid native radio gate identity")
            key = (mid, name, idx)
            if key in gates:
                raise ValueError("duplicated native radio gate")
            if fields.get("o") not in {"0", "1"}:
                raise ValueError("native radio gate direction missing")
            gates[key] = (gid, fields["o"] == "1")
        elif kind == "E":
            if send is not None:
                raise ValueError("native radio send spans two kernel events")
            n, t, mid = (
                _id(fields.get("#"), positive=False), _time(fields.get("t")),
                _id(fields.get("m")))
            if current is not None and (n <= current[0] or t < current[1]):
                raise ValueError("nonmonotone native radio event time/number")
            cause, msg = fields.get("ce"), fields.get("msg")
            if (cause and cause.isascii() and cause.isdecimal()
                    and msg and msg.isascii() and msg.isdecimal()):
                key = (int(msg), int(cause))
                match = pending.pop(key, None)
                if match is not None:
                    if (n <= match["sendEventNumber"] or t != match["arrivalDecimal"]
                            or mid != match["receiverRadioModuleId"]):
                        raise ValueError("native radio receiver event does not match causal send")
                    match["receiverEventNumber"] = n
                    match["receiverTimeSeconds"] = str(t)
                    match["receiverModuleEventObserved"] = True
                    # Decimal is an internal exact comparison value only.
                    # Export original time as a string, never a JSON-incompatible
                    # Python Decimal that breaks the audited suite report.
                    del match["arrivalDecimal"]
            current = (n, t, mid)
            event_count += 1
        elif kind == "BS":
            if send is not None:
                raise ValueError("overlapping native WirelessSignal sends")
            if fields.get("c") != RADIO_SIGNAL_CLASS:
                continue
            if current is None or len(sent_ids) >= MAX_RADIO_DISPATCHES:
                raise ValueError("unbounded native WirelessSignal send")
            radios = radio_modules()
            if set(radios) != {"host-a", "access-point"}:
                raise ValueError("missing exact upstream INET radio modules")
            source_id = _id(fields.get("m"))
            if current[2] != source_id:
                raise ValueError("radio send not initiated by source radio's event")
            source_role = next((role for role, identity in radios.items()
                                if identity[0] == source_id), None)
            if source_role is None:
                raise ValueError("native WirelessSignal sent by unbound module")
            message_id = _id(fields.get("id"))
            if message_id in sent_ids or _id(fields.get("pe"), positive=False) != current[0]:
                raise ValueError("duplicate message ID or wrong causal send")
            sent_ids.add(message_id)
            name = fields.get("n")
            if not name or len(name) > 160 or _id(fields.get("l")) <= 0:
                raise ValueError("unnamed or empty radio signal")
            receiver_role = "access-point" if source_role == "host-a" else "host-a"
            send = {
                "messageId": message_id,
                "messageTreeId": _id(fields.get("tid")),
                "messageName": name,
                "messageClass": RADIO_SIGNAL_CLASS,
                "senderDocumentId": source_role,
                "receiverDocumentId": receiver_role,
                "senderRadioModuleId": source_id,
                "receiverRadioModuleId": radios[receiver_role][0],
                "sendEventNumber": current[0],
                "sendTimeSeconds": str(current[1]),
                "sd": None,
                "hops": [],
                "target": radios[receiver_role],
            }
        elif kind == "SD" and send is not None:
            receiver_radio, receiver_wlan, receiver_node = send["target"]
            expected_gate = gate(receiver_node, "radioIn", 0)
            if (send["sd"] is not None
                    or _id(fields.get("sm")) != send["senderRadioModuleId"]
                    or _id(fields.get("dm")) != receiver_node
                    or _id(fields.get("dg"), positive=False) != expected_gate):
                raise ValueError("radio SendDirect did not reach exact opposite node")
            delay = _time(fields.get("pd"))
            send["sd"] = (receiver_node, expected_gate, delay)
        elif kind == "SH" and send is not None:
            send["hops"].append((_id(fields.get("sm")),
                                 _id(fields.get("sg"), positive=False)))
        elif kind == "ES" and send is not None:
            _radio, wlan, node = send["target"]
            if send["sd"] is None:
                raise ValueError("radio EndSend has no real SendDirect")
            expected_hops = [(node, gate(node, "radioIn", 0)),
                             (wlan, gate(wlan, "radioIn", None))]
            receiver_gate = gate(send["receiverRadioModuleId"], "radioIn", None)
            if send["hops"] != expected_hops:
                raise ValueError("radio send did not cross source-bound radioIn NED gates")
            if (_id(fields.get("id")) != send["messageId"]
                    or _id(fields.get("tid")) != send["messageTreeId"]
                    or fields.get("c") != RADIO_SIGNAL_CLASS
                    or fields.get("n") != send["messageName"]
                    or _id(fields.get("sm")) != send["senderRadioModuleId"]
                    or _id(fields.get("am")) != send["receiverRadioModuleId"]
                    or _id(fields.get("ag"), positive=False) != receiver_gate
                    or _id(fields.get("pe"), positive=False) != send["sendEventNumber"]
                    or _time(fields.get("st")) != current[1]):
                raise ValueError("native radio EndSend contradicts original BeginSend")
            arrival = _time(fields.get("at"))
            if arrival != current[1] + send["sd"][2] or arrival < current[1]:
                raise ValueError("radio arrival time differs from native propagation delay")
            send["arrivalDecimal"] = arrival
            send["predictedArrivalTimeSeconds"] = str(arrival)
            send["receiverModuleEventObserved"] = False
            del send["sd"], send["hops"], send["target"]
            pending[(send["messageId"], send["sendEventNumber"])] = send
            observations.append(send)
            send = None

    if not saw_start or not saw_end or event_count == 0:
        raise ValueError("missing complete native SimulationBegin/SimulationEnd")
    if send is not None or pending:
        raise ValueError("native WirelessSignal has no independently executed radio receiver event")
    if not observations or any(not item["receiverModuleEventObserved"] for item in observations):
        raise ValueError("no causal native radio receiver dispatches")
    mandatory: dict[str, dict] = {}
    if ssid_mismatch:
        forbidden = set(_CONTROL_ROUTES)
        if any(item["messageName"] in forbidden for item in observations):
            raise ValueError("wrong-SSID case carried authentication/association radio signals")
        scan = [i for i in observations if i["messageName"] == "ProbeReq"
                and i["senderDocumentId"] == "host-a"
                and i["receiverDocumentId"] == "access-point"]
        if len(scan) < 3:
            raise ValueError("wrong-SSID case did not execute repeated radio scanning")
    else:
        for name, (source, destination) in _CONTROL_ROUTES.items():
            matching = [i for i in observations if i["messageName"] == name]
            if (len(matching) != 1
                    or matching[0]["senderDocumentId"] != source
                    or matching[0]["receiverDocumentId"] != destination):
                raise ValueError("missing exact native radio management direction: " + name)
            mandatory[name] = matching[0]
        sequence = [mandatory[name] for name in (
            "Auth", "Auth-OK", "Assoc", "AssocResp-OK")]
        for earlier, later in zip(sequence, sequence[1:]):
            if (Decimal(earlier["receiverTimeSeconds"]) >
                    Decimal(later["sendTimeSeconds"])
                    or earlier["receiverEventNumber"] >= later["sendEventNumber"]):
                raise ValueError("native radio management exchange violates causal ordering")
        if Decimal(sequence[-1]["receiverTimeSeconds"]) >= limit:
            raise ValueError("radio association response arrived after application start")
    names = Counter(item["messageName"] for item in observations)
    return {
        "schemaVersion": 1,
        "claim": "NATIVE_INET_RADIO_KERNEL_SENDDIRECT_AND_RECEIVER_EVENT_ONLY",
        "ssidMismatch": ssid_mismatch,
        "networkInstance": network_name,
        "stationName": station_name,
        "accessPointName": access_point_name,
        "wirelessSignalSends": len(sent_ids),
        "receiverModuleEventArrivals": len(observations),
        "signalNameCounts": dict(sorted(names.items())),
        "managementCausalChain": [mandatory[name] for name in (
            "Auth", "Auth-OK", "Assoc", "AssocResp-OK")] if not ssid_mismatch else [],
        "scanOnlyNegativeVerified": ssid_mismatch,
        "kernelRadioDispatchVerified": True,
        "macFrameDecodingVerified": False,
        "airPropagationInPhysicalWorldVerified": False,
        "wpaAuthenticationVerified": False,
        "observations": observations[:24] + [
            item for item in observations[24:] if item["messageName"] in _CONTROL_ROUTES
        ][:8],
        "observationDisplayTruncated": len(observations) > 32,
        "simulationEndedInLog": True,
        "recordedEventlogEvents": event_count,
    }
