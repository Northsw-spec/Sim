"""Evidence-bound OMNeT++ vector timeline. No hop, path, loss or RTT inference.

The verifier authenticates an engine run and its raw vector/index files before
this bounded, source-attributed display parser is called. Simulation timestamps
remain string values from the actual .vec output. Playback speed is UI-only.
"""
from __future__ import annotations

import heapq
import io
import re
import shlex
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from .sca import is_packet_vector_signal, MAX_VEC_LINE_LENGTH, MAX_VECTOR_RECORDS

MAX_TIMELINE_VECTOR_BYTES = 16 * 1024 * 1024
MAX_VISIBLE_SAMPLES = 250
_MAX_VECTOR_DEFINITIONS = MAX_VECTOR_RECORDS
_VECTOR_RE = re.compile(r"^[0-9]+$")


def observed_packet_vectors(vector_file: Path | bytes) -> dict[str, Any]:
    """Return bounded native E/T/V samples, never a reconstructed packet hop.

    A verified API supplies exactly the raw bytes whose SHA-256 was checked.
    Standalone file tooling may still pass a Path, but must not claim that
    separate pre-read digest and reopened path constitute immutable evidence.
    """
    if isinstance(vector_file, bytes):
        if len(vector_file) > MAX_TIMELINE_VECTOR_BYTES:
            raise ValueError("verified vector snapshot exceeds replay inspection size")
        stream = io.StringIO(vector_file.decode("utf-8", errors="strict"))
    elif isinstance(vector_file, Path):
        if (vector_file.is_symlink() or not vector_file.is_file()
                or vector_file.stat().st_size > MAX_TIMELINE_VECTOR_BYTES):
            raise ValueError("verified vector file is unavailable or exceeds replay inspection size")
        stream = vector_file.open("r", encoding="utf-8", errors="strict")
    else:
        raise TypeError("vector source must be a Path or immutable bytes")
    declarations: dict[int, tuple[str, str, str]] = {}
    # A bounded max-heap retains the earliest observed samples by genuine
    # simulator time, even when .vec groups signals by vector ID rather than
    # listing all vectors in globally chronological order.
    earliest: list[tuple[Decimal, int, int, int, dict[str, Any]]] = []
    observed_count = 0
    count = 0
    with stream as source:
        for line_number, raw in enumerate(source, 1):
            if len(raw) > MAX_VEC_LINE_LENGTH:
                raise ValueError("vector evidence line exceeds the bounded parser limit")
            line = raw.rstrip("\r\n")
            if line.startswith("vector "):
                values = shlex.split(line)
                if (len(values) != 5 or not _VECTOR_RE.fullmatch(values[1])):
                    raise ValueError("malformed vector declaration")
                index = int(values[1])
                columns = values[4]
                if (index in declarations or len(columns) != len(set(columns)) or
                        not columns or any(c not in "ETV" for c in columns)):
                    raise ValueError("unsupported vector declaration")
                declarations[index] = (values[2], values[3], columns)
                if len(declarations) > _MAX_VECTOR_DEFINITIONS:
                    raise ValueError("too many vector declarations for interactive replay")
                continue
            values = line.split()
            if not values or not _VECTOR_RE.fullmatch(values[0]):
                continue
            index = int(values[0])
            declaration = declarations.get(index)
            if declaration is None:
                raise ValueError("vector sample is missing a declaration")
            module, signal, columns = declaration
            if len(values) != 1 + len(columns):
                raise ValueError("vector sample column count differs from declaration")
            count += 1
            if not is_packet_vector_signal(signal) or "T" not in columns or "V" not in columns:
                continue
            raw_values = dict(zip(columns, values[1:]))
            try:
                timestamp = Decimal(raw_values["T"])
                magnitude = Decimal(raw_values["V"])
            except (InvalidOperation, ValueError) as error:
                raise ValueError("packet signal has a malformed numerical reading") from error
            if (not timestamp.is_finite() or timestamp < 0
                    or not magnitude.is_finite()):
                raise ValueError("packet signal has invalid simulation time or value")
            event = raw_values.get("E")
            if event is not None and (not _VECTOR_RE.fullmatch(event)
                                     or len(event) > 20):
                raise ValueError("packet vector event number is malformed")
            observed_count += 1
            event_number = int(event) if event is not None else None
            # Unary minus applies the ambient Decimal context and can
            # round distinct timestamps into ties. copy_negate is exact.
            order = (timestamp.copy_negate(), -(event_number if event_number is not None else -1),
                     -index, -line_number)
            if len(earliest) == MAX_VISIBLE_SAMPLES and order <= earliest[0][:4]:
                continue
            datum = {
                "engineModule": module[:300], "signal": signal[:300],
                "vectorId": index, "eventNumber": event_number,
                "simTimeSeconds": str(timestamp), "rawValue": str(magnitude),
                "sourceLine": line_number,
            }
            key = (*order, datum)
            if len(earliest) < MAX_VISIBLE_SAMPLES:
                heapq.heappush(earliest, key)
            elif key > earliest[0]:
                heapq.heapreplace(earliest, key)
    observations = [item[4] for item in earliest]
    observations.sort(key=lambda entry: (Decimal(entry["simTimeSeconds"]),
                       entry["eventNumber"] if entry["eventNumber"] is not None else -1,
                       entry["vectorId"], entry["sourceLine"]))
    return {
        "schemaVersion": 1,
        "claim": "ENGINE_VECTOR_OBSERVATION_ONLY",
        "packetHopObserved": False, "portToPortBinding": False,
        "packetDeliveryVerifiedByTimeline": False,
        "observations": observations, "matchingSamples": observed_count,
        "totalVectorSamples": count, "truncated": observed_count > len(observations),
        "playbackTimeIsSimulationTime": False,
    }
