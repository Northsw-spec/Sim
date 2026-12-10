"""Replay actual INET per-UDP-packet end-to-end delay; never infer cable transit.

In the pinned two-run AP/Wi-Fi -> Ethernet sink experiment, compare 36
received UdpSink packets by source send time and received sequence number.
The vectors are original native .vec records, not invented Python timings.
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
import re
from typing import Any

MAX_VEC_BYTES = 8 * 1024 * 1024
MAX_VEC_LINES = 150_000
MAX_LINE = 16_384
MAX_PACKETS = 1000
PACKETS_EXPECTED = 36
EPS = Decimal("0.0000000001")
EXPECTED_INCREMENT = Decimal("0.00499995")  # 5ms minus native EthernetLink's 50ns
SIGNALS = {
    "sent": ("hostA.app[0]", "packetSent:vector(packetBytes)"),
    "received": ("hostB.app[0]", "packetReceived:vector(packetBytes)"),
    "latency": ("hostB.app[0]", "endToEndDelay:vector"),
    "sequence": ("hostB.app[0]", "rcvdPkSeqNo:vector"),
}


def _decimal(value: str) -> Decimal:
    try:
        result = Decimal(value)
    except InvalidOperation as error:
        raise ValueError("native UDP vector contains invalid number") from error
    if not result.is_finite() or result < 0:
        raise ValueError("native UDP vector contains negative or nonfinite number")
    return result


def parse_udp_end_to_end_vector(
    raw: bytes, *, network: str, expected_received: int,
) -> list[tuple[int, Decimal, Decimal, Decimal]]:
    """Extract (seq, txTime, rxTime, rxLifetime) for the exact pinned apps.

    The native source emits a packetSent size vector. The native sink emits
    packetReceived, endToEndDelay, and rcvdPkSeqNo in the SAME kernel event.
    Pairing source send order with receiver seq is valid only for this pinned,
    loss-free 36-packet case. This is not a general-purpose forwarding trace.
    """
    if (len(raw) > MAX_VEC_BYTES
            or not re.fullmatch(r"SimNetwork_[A-Za-z0-9_]+", network)):
        raise ValueError("oversized UDP vectors or invalid native network identity")
    try:
        lines = raw.decode("utf-8", "strict").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("native UDP vector is not UTF-8") from error
    if len(lines) > MAX_VEC_LINES:
        raise ValueError("native UDP vector contains too many lines")

    wanted = {
        (network + "." + module, signal): key
        for key, (module, signal) in SIGNALS.items()
    }
    ids: dict[int, str] = {}
    declared: set[str] = set()
    observed: dict[str, list[tuple[int, Decimal, Decimal]]] = {
        key: [] for key in SIGNALS
    }
    for line in lines:
        if len(line) > MAX_LINE:
            raise ValueError("native UDP vector line is too long")
        if line.startswith("vector "):
            parts = line.split()
            if len(parts) == 5 and (parts[2], parts[3]) in wanted:
                key = wanted[(parts[2], parts[3])]
                if (not parts[1].isdigit() or parts[4] != "ETV"
                        or key in declared or int(parts[1]) in ids):
                    raise ValueError("duplicate or invalid native UDP signal declaration")
                declared.add(key)
                ids[int(parts[1])] = key
            continue
        parts = line.split()
        if not parts or not parts[0].isdigit() or int(parts[0]) not in ids:
            continue
        if len(parts) != 4 or not parts[1].isdigit():
            raise ValueError("malformed native UDP ETV sample")
        event = int(parts[1])
        time, value = _decimal(parts[2]), _decimal(parts[3])
        signals = observed[ids[int(parts[0])]]
        if event < 0 or len(signals) >= MAX_PACKETS:
            raise ValueError("native UDP event or packet count out of bounds")
        if signals and (event <= signals[-1][0] or time <= signals[-1][1]):
            raise ValueError("native UDP signal has non-monotone events")
        signals.append((event, time, value))
    if declared != set(SIGNALS):
        raise ValueError("native UDP application vectors missing or wrong owner")
    counts = {key: len(samples) for key, samples in observed.items()}
    if (len(set(counts.values())) != 1
            or counts["sent"] != PACKETS_EXPECTED
            or type(expected_received) is not int
            or expected_received != PACKETS_EXPECTED):
        raise ValueError("native UDP source/sink packet count or .sca receiver disagree")

    rows: list[tuple[int, Decimal, Decimal, Decimal]] = []
    for index, (sent, received, latency, sequence) in enumerate(zip(
            observed["sent"], observed["received"],
            observed["latency"], observed["sequence"])):
        if not (received[:2] == latency[:2] == sequence[:2]):
            raise ValueError("native UDP sink lifetime/sequence/signal event does not align")
        if (sequence[2] != index or sent[2] != 100 or received[2] != 100
                or received[0] <= sent[0] or received[1] <= sent[1]
                or latency[2] <= 0
                or abs((received[1] - sent[1]) - latency[2]) > EPS):
            raise ValueError("native UDP sequence, packet size, or end-to-end timing inconsistent")
        rows.append((index, sent[1], received[1], latency[2]))
    return rows


def compare_udp_end_to_end_vectors(
    baseline: list[tuple[int, Decimal, Decimal, Decimal]],
    controlled: list[tuple[int, Decimal, Decimal, Decimal]],
) -> dict[str, Any]:
    """Falsify per-sequence delta unless native sink reports +4.99995ms."""
    if len(baseline) != PACKETS_EXPECTED or len(controlled) != PACKETS_EXPECTED:
        raise ValueError("native UDP packet vector pair has wrong count")
    changes: list[Decimal] = []
    for original, altered in zip(baseline, controlled):
        if original[0] != altered[0] or original[1] != altered[1]:
            raise ValueError("same-sequence UDP source packet time changed between controls")
        increase = altered[3] - original[3]
        if (abs(increase - EXPECTED_INCREMENT) > EPS
                or abs((altered[2] - original[2]) - increase) > EPS):
            raise ValueError(
                "same-sequence UDP end-to-end delay difference disagrees with 5ms channel intervention"
            )
        changes.append(increase)

    def average(values: list[Decimal]) -> float:
        return float(sum(values, Decimal(0)) / len(values))

    return {
        "signal": "UdpSink.endToEndDelay:vector",
        "measurement": "NATIVE_APPLICATION_PACKET_END_TO_END_DELAY",
        "pairedSequenceCount": len(changes),
        "firstSequence": baseline[0][0],
        "lastSequence": baseline[-1][0],
        "baselineMeanSeconds": average([sample[3] for sample in baseline]),
        "controlledMeanSeconds": average([sample[3] for sample in controlled]),
        "minimumIncreaseSeconds": float(min(changes)),
        "maximumIncreaseSeconds": float(max(changes)),
        "meanIncreaseSeconds": average(changes),
        "samePacketSequenceAndSourceSendTimeVerified": True,
        "singleCableTransitTimeMeasured": False,
        "jitterIsolationProven": False,
    }
