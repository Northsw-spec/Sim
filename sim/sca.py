"""Lossless-enough scalar record reader for OMNeT++ .sca files.

Raw files remain the authority. This parser preserves each scalar's module,
name, raw value, and source line without assigning network meaning.
"""

from __future__ import annotations

import hashlib
import io
import math
import re
import shlex
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from .evidence_io import read_bounded_regular_bytes


# The scalar parser processes real engine output, not trusted application data.
# Bound physical file size, individual lines and resulting in-memory objects.
MAX_SCA_BYTES = 64 * 1024 * 1024
MAX_SCA_LINE_LENGTH = 65536
MAX_SCALAR_RECORDS = 200_000
MAX_VEC_BYTES = 256 * 1024 * 1024
MAX_VEC_LINE_LENGTH = 65536
MAX_VECTOR_RECORDS = 200_000
MAX_VECTOR_SAMPLES = 5_000_000

_PACKET_VECTOR_NAMES = {
    "encappk", "decappk", "packetsent", "packetreceived", "pingtxseq",
    "pingrxseq", "txpk", "rxpkok", "incomingpacketlengths",
    "outgoingpacketlengths", "droppedpacketlengths",
}
def is_packet_vector_signal(name: str) -> bool:
    """Identify *recorded packet-size signals*, not packet identity or delivery.

    INET 4.7.0 emits generic protocol-specific signals such as
    arpRequestSent:vector(packetBytes). The explicit vector(packetBytes)
    suffix is stronger than guessing a packet type from a protocol prefix:
    it is the engine's declared packet-length filter. The existing known
    packet names are retained for actual sent/received/drop telemetry.
    """
    base = name.split(":", 1)[0].lower()
    return (base in _PACKET_VECTOR_NAMES
            or base.startswith("packetdrop")
            or base.startswith("droppedpackets")
            or name.endswith(":vector(packetBytes)"))


_VEC_INDEX_HEADER = re.compile(r"^file ([0-9]+) ([0-9]+)\s*$")
_VEC_VERSION_HEADER = re.compile(r"^version ([0-9]+)\s*$")


def parse_scalars(path: Path) -> list[dict[str, Any]]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("scalar evidence must be a regular, non-symlink file")
    if path.stat().st_size > MAX_SCA_BYTES:
        raise ValueError("scalar evidence exceeds the configured file-size limit")
    with path.open("r", encoding="utf-8", errors="strict") as stream:
        return _parse_scalar_stream(stream, str(path))


def parse_archived_scalars(path: Path, expected_digest: str) -> list[dict[str, Any]]:
    """Parse exactly the scalar snapshot accounted for in the result archive."""
    raw = read_bounded_regular_bytes(path, MAX_SCA_BYTES)
    if hashlib.sha256(raw).hexdigest() != expected_digest:
        raise ValueError("scalar result changed after the archive was recorded")
    return parse_scalars_bytes(raw)


def parse_scalars_bytes(raw: bytes) -> list[dict[str, Any]]:
    """Read an immutable, previously SHA-256 verified raw-file snapshot.

    Never reopen the path after its hash has been checked; a local replacement
    between checksum and interpretation must not change the observed facts.
    """
    if not isinstance(raw, bytes):
        raise TypeError("verified scalar snapshot must be immutable bytes")
    if len(raw) > MAX_SCA_BYTES:
        raise ValueError("scalar snapshot exceeds the configured file-size limit")
    with io.StringIO(raw.decode("utf-8", errors="strict")) as stream:
        return _parse_scalar_stream(stream, "verified scalar snapshot")


def _parse_scalar_stream(stream, source_label: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    line_number = 0
    while True:
        line = stream.readline(MAX_SCA_LINE_LENGTH + 1)
        if not line:
            break
        line_number += 1
        if len(line) > MAX_SCA_LINE_LENGTH:
            raise ValueError(f"scalar evidence line is too long at {source_label}:{line_number}")
        # Native .sca scalar declarations start at column zero with a
        # literal "scalar " prefix. Never silently skip a shadow record
        # with indentation or a tab after the keyword: that could hide a
        # duplicate count from the exact PingApp observation filter.
        unindented = line.lstrip(" \t")
        if (unindented.startswith("scalar") and
                (len(unindented) == 6 or unindented[6].isspace()) and
                not line.startswith("scalar ")):
            raise ValueError(f"noncanonical scalar record at {source_label}:{line_number}")
        if not line.startswith("scalar "):
            continue
        fields = shlex.split(line, posix=True)
        if len(fields) != 4:
            raise ValueError(f"malformed scalar record at {source_label}:{line_number}")
        if len(records) >= MAX_SCALAR_RECORDS:
            raise ValueError("scalar evidence contains too many scalar records")
        records.append({
            "module": fields[1],
            "name": fields[2],
            "rawValue": fields[3],
            "line": line_number,
        })
    return records


def inspect_vector_results(vector_path: Path, index_path: Path) -> dict[str, Any]:
    """Validate an OMNeT++ vector/index pair and summarize packet activity.

    The vector file remains the raw source. This bounded scan checks native
    E/T/V records and reports positive packet-related samples; it does not
    infer a delivery result from vectors. The scenario rubric decides whether
    packet activity is required (for example, topology-only STP observations
    do not claim data-plane delivery).
    """
    if vector_path.stat().st_size > MAX_VEC_BYTES:
        raise ValueError("vector evidence exceeds the configured file-size limit")
    if index_path.stat().st_size > MAX_VEC_BYTES:
        raise ValueError("vector index exceeds the configured file-size limit")

    with index_path.open("r", encoding="utf-8", errors="strict") as stream:
        index_header = stream.readline(MAX_VEC_LINE_LENGTH + 1)
        index_version = stream.readline(MAX_VEC_LINE_LENGTH + 1)
    if len(index_header) > MAX_VEC_LINE_LENGTH or len(index_version) > MAX_VEC_LINE_LENGTH:
        raise ValueError("vector index header is too long")
    index_match = _VEC_INDEX_HEADER.fullmatch(index_header.rstrip("\r\n"))
    version_match = _VEC_VERSION_HEADER.fullmatch(index_version.rstrip("\r\n"))
    if index_match is None or version_match is None or int(index_match.group(1)) != vector_path.stat().st_size:
        raise ValueError("vector index is missing, malformed, or does not match the vector file")

    declarations: dict[int, tuple[str, str, str]] = {}
    index_declarations: dict[int, tuple[str, str, str]] = {}
    indexed_vector_ids: set[int] = set()
    index_aggregates: dict[int, dict[str, Any]] = {}
    index_record_count = 0
    index_vector_section = False
    vector_size = vector_path.stat().st_size
    with index_path.open("r", encoding="utf-8", errors="strict") as stream:
        stream.readline(MAX_VEC_LINE_LENGTH + 1)
        stream.readline(MAX_VEC_LINE_LENGTH + 1)
        line_number = 2
        while True:
            raw_line = stream.readline(MAX_VEC_LINE_LENGTH + 1)
            if not raw_line:
                break
            line_number += 1
            if len(raw_line) > MAX_VEC_LINE_LENGTH:
                raise ValueError(f"vector index line is too long at {index_path}:{line_number}")
            line = raw_line.rstrip("\r\n")
            if line.startswith("vector "):
                fields = shlex.split(line, posix=True)
                if len(fields) != 5 or not fields[1].isdigit():
                    raise ValueError(f"malformed vector index declaration at {index_path}:{line_number}")
                vector_id = int(fields[1])
                if vector_id in index_declarations:
                    raise ValueError(f"duplicate vector index declaration at {index_path}:{line_number}")
                index_declarations[vector_id] = (fields[2], fields[3], fields[4])
                index_vector_section = True
                if len(index_declarations) > MAX_VECTOR_RECORDS:
                    raise ValueError("vector index contains too many vector declarations")
                continue
            fields = line.split()
            if fields and fields[0].isdigit():
                if not index_vector_section or len(fields) != 12:
                    raise ValueError(f"malformed vector index record at {index_path}:{line_number}")
                try:
                    vector_id = int(fields[0])
                    offset = int(fields[1])
                    block_bytes = int(fields[2])
                    first_event = int(fields[3])
                    last_event = int(fields[4])
                    first_time = Decimal(fields[5])
                    last_time = Decimal(fields[6])
                    indexed_samples = int(fields[7])
                    aggregates = [float(value) for value in fields[8:12]]
                except (InvalidOperation, ValueError) as error:
                    raise ValueError(f"nonnumeric vector index record at {index_path}:{line_number}") from error
                if (
                    vector_id not in index_declarations
                    or offset < 0
                    or block_bytes < 1
                    or offset + block_bytes > vector_size
                    or first_event < 0
                    or last_event < first_event
                    or not first_time.is_finite()
                    or not last_time.is_finite()
                    or first_time < 0
                    or last_time < first_time
                    or indexed_samples < 1
                    or not all(math.isfinite(value) for value in aggregates)
                    or aggregates[0] > aggregates[1]
                    or aggregates[3] < 0
                ):
                    raise ValueError(f"invalid vector index record at {index_path}:{line_number}")
                indexed_vector_ids.add(vector_id)
                aggregate = index_aggregates.setdefault(vector_id, {
                    "count": 0, "firstEvent": first_event, "lastEvent": last_event,
                    "minTime": first_time, "maxTime": last_time,
                    "minValue": aggregates[0], "maxValue": aggregates[1],
                    "sum": 0.0, "sumSquares": 0.0,
                })
                aggregate["count"] += indexed_samples
                aggregate["firstEvent"] = min(aggregate["firstEvent"], first_event)
                aggregate["lastEvent"] = max(aggregate["lastEvent"], last_event)
                aggregate["minTime"] = min(aggregate["minTime"], first_time)
                aggregate["maxTime"] = max(aggregate["maxTime"], last_time)
                aggregate["minValue"] = min(aggregate["minValue"], aggregates[0])
                aggregate["maxValue"] = max(aggregate["maxValue"], aggregates[1])
                aggregate["sum"] += aggregates[2]
                aggregate["sumSquares"] += aggregates[3]
                if not math.isfinite(aggregate["sum"]) or not math.isfinite(aggregate["sumSquares"]):
                    raise ValueError(f"vector index aggregate overflows at {index_path}:{line_number}")
                index_record_count += 1
                if index_record_count > MAX_VECTOR_SAMPLES:
                    raise ValueError("vector index contains too many sample blocks")

    sample_count = 0
    positive_packet_samples = 0
    active_packet_vectors: set[str] = set()
    sampled_vector_ids: set[int] = set()
    vector_aggregates: dict[int, dict[str, Any]] = {}
    vector_version: str | None = None
    line_number = 0
    with vector_path.open("r", encoding="utf-8", errors="strict") as stream:
        while True:
            line = stream.readline(MAX_VEC_LINE_LENGTH + 1)
            if not line:
                break
            line_number += 1
            if len(line) > MAX_VEC_LINE_LENGTH:
                raise ValueError(f"vector evidence line is too long at {vector_path}:{line_number}")
            line = line.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("version "):
                match = _VEC_VERSION_HEADER.fullmatch(line)
                if match is None or vector_version is not None:
                    raise ValueError("vector evidence has a malformed or duplicate version header")
                vector_version = match.group(1)
                continue
            if line.startswith("vector "):
                fields = shlex.split(line, posix=True)
                if len(fields) != 5 or not fields[1].isdigit():
                    raise ValueError(f"malformed vector declaration at {vector_path}:{line_number}")
                vector_id = int(fields[1])
                columns = fields[4]
                if (vector_id in declarations or len(set(columns)) != len(columns)
                        or any(column not in "ETV" for column in columns) or "V" not in columns):
                    raise ValueError(f"invalid or duplicate vector declaration at {vector_path}:{line_number}")
                declarations[vector_id] = (fields[2], fields[3], columns)
                if len(declarations) > MAX_VECTOR_RECORDS:
                    raise ValueError("vector evidence contains too many vector declarations")
                continue
            fields = line.split()
            if fields and fields[0].isdigit():
                if len(fields) < 2:
                    raise ValueError(f"malformed vector sample at {vector_path}:{line_number}")
                vector_id = int(fields[0])
                declaration = declarations.get(vector_id)
                if declaration is None:
                    raise ValueError(f"vector sample references an undeclared vector at {vector_path}:{line_number}")
                columns = declaration[2]
                if len(fields) != len(columns) + 1:
                    raise ValueError(f"vector sample has the wrong column count at {vector_path}:{line_number}")
                values: dict[str, Any] = {}
                for column, raw_value in zip(columns, fields[1:]):
                    # Event numbers are integers, including beyond the 53-bit
                    # mantissa of a float. Keep simulator time in decimal too.
                    if column == "E":
                        if not raw_value.isascii() or not raw_value.isdecimal() or len(raw_value) > 20:
                            raise ValueError(f"vector event number is not an integer at {vector_path}:{line_number}")
                        values[column] = int(raw_value)
                        continue
                    try:
                        value = Decimal(raw_value) if column == "T" else float(raw_value)
                    except (ValueError, InvalidOperation) as error:
                        raise ValueError(f"vector sample is not numeric at {vector_path}:{line_number}") from error
                    finite = value.is_finite() if column == "T" else math.isfinite(value)
                    if not finite:
                        raise ValueError(f"vector sample is not finite at {vector_path}:{line_number}")
                    values[column] = value
                if "E" in values and values["E"] < 0:
                    raise ValueError(f"vector event number is negative at {vector_path}:{line_number}")
                if "T" in values and values["T"] < 0:
                    raise ValueError(f"vector simulation time is negative at {vector_path}:{line_number}")
                sample_count += 1
                sampled_vector_ids.add(vector_id)
                aggregate = vector_aggregates.setdefault(vector_id, {
                    "count": 0, "firstEvent": values.get("E"), "lastEvent": values.get("E"),
                    "minTime": values.get("T"), "maxTime": values.get("T"),
                    "minValue": values["V"], "maxValue": values["V"],
                    "sum": 0.0, "sumSquares": 0.0,
                })
                aggregate["count"] += 1
                event = values.get("E")
                if event is not None:
                    if event < aggregate["lastEvent"]:
                        raise ValueError(f"vector event moved backwards at {vector_path}:{line_number}")
                    aggregate["lastEvent"] = event
                sim_time = values.get("T")
                if sim_time is not None:
                    if sim_time < aggregate["maxTime"]:
                        raise ValueError(f"vector time moved backwards at {vector_path}:{line_number}")
                    aggregate["maxTime"] = sim_time
                aggregate["minValue"] = min(aggregate["minValue"], values["V"])
                aggregate["maxValue"] = max(aggregate["maxValue"], values["V"])
                aggregate["sum"] += values["V"]
                aggregate["sumSquares"] += values["V"] * values["V"]
                if not math.isfinite(aggregate["sum"]) or not math.isfinite(aggregate["sumSquares"]):
                    raise ValueError(f"vector aggregate overflows at {vector_path}:{line_number}")
                if sample_count > MAX_VECTOR_SAMPLES:
                    raise ValueError("vector evidence contains too many samples")
                if is_packet_vector_signal(declaration[1]) and values["V"] > 0:
                    positive_packet_samples += 1
                    active_packet_vectors.add(f"{declaration[0]} {declaration[1]}")

    if vector_version is None or vector_version != version_match.group(1) or not declarations:
        raise ValueError("vector file and index versions disagree or no vectors were recorded")
    if declarations != index_declarations or sampled_vector_ids != indexed_vector_ids or index_record_count == 0:
        raise ValueError("vector index declarations or sample blocks do not match the vector file")
    for vector_id, actual in vector_aggregates.items():
        indexed = index_aggregates[vector_id]
        if actual["count"] != indexed["count"]:
            raise ValueError("vector index sample count does not match the vector file")
        for field in ("minValue", "maxValue", "sum", "sumSquares", "minTime", "maxTime"):
            actual_value = actual[field]
            indexed_value = indexed[field]
            if field in {"minTime", "maxTime"}:
                if actual_value is not None and actual_value != indexed_value:
                    raise ValueError(f"vector index {field} does not match the vector file")
                continue
            if actual_value is not None and not math.isclose(actual_value, indexed_value, rel_tol=1e-9, abs_tol=1e-12):
                raise ValueError(f"vector index {field} does not match the vector file")
        if actual["firstEvent"] is not None and actual["firstEvent"] != indexed["firstEvent"]:
            raise ValueError("vector index first event does not match the vector file")
        if actual["lastEvent"] is not None and actual["lastEvent"] != indexed["lastEvent"]:
            raise ValueError("vector index last event does not match the vector file")
    if sample_count == 0:
        raise ValueError("vector file contains no samples")
    return {
        "vectorCount": len(declarations),
        "sampleCount": sample_count,
        "positivePacketSamples": positive_packet_samples,
        "activePacketVectors": sorted(active_packet_vectors),
    }


def inspect_result_set(results_dir: Path) -> tuple[Path, Path, Path, dict[str, Any]]:
    """Require the standard scalar/vector/index output and replay vector data."""
    if results_dir.is_symlink() or not results_dir.is_dir():
        raise ValueError("engine result directory is missing or is a symlink")
    files = {
        suffix: sorted(results_dir.glob(f"*{suffix}"))
        for suffix in (".sca", ".vec", ".vci")
    }
    if any(len(paths) != 1 for paths in files.values()):
        raise ValueError("engine results must contain exactly one .sca, .vec, and .vci file")
    scalar_path, vector_path, index_path = (files[suffix][0] for suffix in (".sca", ".vec", ".vci"))
    if any(path.is_symlink() or not path.is_file() for path in (scalar_path, vector_path, index_path)):
        raise ValueError("engine result files are missing, non-regular, or symlinked")
    vector_observation = inspect_vector_results(vector_path, index_path)
    return scalar_path, vector_path, index_path, vector_observation


def expectations_require_packet_activity(expectations: dict[str, Any]) -> bool:
    """Whether the committed rubric claims nonzero application/data traffic."""
    traffic_scalars = {
        "pings sent", "pingtxseq:count", "pingrxseq:count",
        "packetsent:count", "packetreceived:count", "echoedpk:count",
        "bytessent", "bytesrcvd", "droppedpackets:count",
        "packets:count",
    }
    for assertion in expectations.get("assertions", []):
        scalar = str(assertion.get("scalar", "")).lower()
        if scalar not in traffic_scalars and not (
            scalar.startswith("packetdrop") and scalar.endswith(":count")
        ):
            continue
        value = assertion.get("value")
        # A nonnegative counter needs activity only if zero cannot
        # satisfy the requested bound. Upper bounds permit an idle link.
        operator = assertion.get("operator", "=")
        if isinstance(value, bool):
            continue
        if isinstance(value, str) and operator in {"=", "!="}:
            continue  # equality against text compares the raw spelling
        try:
            threshold = Decimal(str(value))
        except InvalidOperation:
            continue
        if threshold.is_finite() and (
                (operator == ">" and threshold >= 0)
                or (operator in {"=", ">="} and threshold > 0)
                or (operator == "!=" and threshold == 0)):
            return True
    return False
