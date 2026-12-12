"""Source-bound real INET PingApp echo reply counter, not a simulated ping.

Only an independently verified engine .sca file is eligible. This parser does
not infer a route, a request/reply packet pairing, TTL, RTT, or any missing data.
No scalar means NOT OBSERVABLE, not zero replies.
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

from .verified_isolated_probe import read_isolated_probe_scalars

_MAX_PINGS = 1_000_000_000


def _count(record: dict[str, Any], label: str) -> int:
    text = record.get("rawValue")
    try:
        value = Decimal(text)
    except (InvalidOperation, ValueError, TypeError) as error:
        raise ValueError(label + " is not a numeric INET scalar") from error
    if not value.is_finite() or value < 0 or value != value.to_integral_value() or value > _MAX_PINGS:
        raise ValueError(label + " is not a bounded nonnegative integer count")
    return int(value)


def summarize_verified_ping_app(
    candidate: dict[str, Any], inventory: Mapping[str, Any],
    binding: Mapping[str, Any], scalar_path: Path,
) -> dict[str, Any]:
    """Summarize exactly one real v3 PingApp and its two original scalar records."""
    context = read_isolated_probe_scalars(candidate, inventory, binding, scalar_path)
    records = context["records"]
    expected_module = context["app_module"]
    def unique_scalar(scalar: str) -> dict[str, Any]:
        matches = [entry for entry in records
                   if entry["module"] == expected_module
                   and entry["name"] == scalar]
        if len(matches) != 1:
            raise ValueError(
                "PingApp scalar " + scalar + " has " + str(len(matches)) +
                " matches for the exact compiled source host; result is unobservable"
            )
        return matches[0]
    sent_record = unique_scalar("Pings sent")
    reply_record = unique_scalar("pingRxSeq:count")
    sent = _count(sent_record, "Pings sent")
    received = _count(reply_record, "pingRxSeq:count")
    if received > sent:
        raise ValueError("received PingApp count exceeds observed source transmissions")
    return {
        "claim": "REAL_INET_PINGAPP_REPLY_COUNTS_ONLY",
        "sourceModuleId": context["source_id"],
        "sourceInterfaceId": context["port_id"],
        "sourceIPv4": context["source_ipv4"],
        "destinationIPv4": context["dest_ipv4"],
        "sourceAppModuleSuffix": context["app_suffix"],
        "sourceAppModule": expected_module,
        "pingRequestsSent": sent,
        "pingRepliesObserved": received,
                "somePingRepliesObserved": received > 0,
        "sourceScalarLines": {
            "Pings sent": sent_record["line"],
            "pingRxSeq:count": reply_record["line"],
        },
        "packetPathVerified": False,
        "allPacketsDelivered": False,
        "perRequestReplyMatched": False,
        "rttVerified": False,
        "ttlApplied": False,
    }
