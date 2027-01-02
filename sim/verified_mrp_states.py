"""Replay the bounded MRP ring-state proof from hash-bound native vectors."""
from __future__ import annotations

import hashlib
import re
import shlex
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

from .duration_values import duration_seconds
from .evidence_io import read_bounded_regular_bytes
from .observed_timeline import MAX_TIMELINE_VECTOR_BYTES
from .sca import MAX_VEC_LINE_LENGTH

_NAMES = ("ringState:vector", "ringPort1State:vector", "ringPort2State:vector")
_MODULE = re.compile(r"SimNetwork_[0-9a-f]{12}\.SwitchA\.mrp\Z")


def _manager_vectors(raw: bytes) -> dict[str, list[tuple[Decimal, int]]]:
    """Extract only the manager's three state signals from a native vector file."""
    if len(raw) > MAX_TIMELINE_VECTOR_BYTES:
        raise ValueError("MRP vector exceeds the replay limit")
    declarations: dict[int, tuple[str, str]] = {}
    selected: dict[int, tuple[str, str]] = {}
    values: dict[str, list[tuple[Decimal, int]]] = {}
    manager_module = None
    for line in raw.decode("utf-8", errors="strict").splitlines():
        if len(line) > MAX_VEC_LINE_LENGTH:
            raise ValueError("MRP vector line exceeds the replay limit")
        if line.startswith("vector "):
            fields = shlex.split(line)
            if (len(fields) != 5 or not fields[1].isdigit()
                    or fields[4] not in {"TV", "ETV"}):
                raise ValueError("malformed MRP vector declaration")
            index, module, name, columns = int(fields[1]), fields[2], fields[3], fields[4]
            if index in declarations:
                raise ValueError("duplicate native vector id")
            declarations[index] = (module, name)
            if _MODULE.fullmatch(module) and name in _NAMES:
                if manager_module is not None and manager_module != module:
                    raise ValueError("ambiguous MRP manager module")
                manager_module = module
                if name in values:
                    raise ValueError("duplicate MRP manager state vector")
                values[name] = []
                selected[index] = (name, columns)
        else:
            fields = line.split()
            if not fields or not fields[0].isdigit() or int(fields[0]) not in selected:
                continue
            name, columns = selected[int(fields[0])]
            if len(fields) != len(columns) + 1:
                raise ValueError("malformed MRP vector sample")
            try:
                sample = dict(zip(columns, (Decimal(value) for value in fields[1:])))
            except InvalidOperation as error:
                raise ValueError("nonnumeric MRP vector sample") from error
            if (any(not value.is_finite() for value in sample.values())
                    or sample["T"] < 0 or sample["V"] not in (0, 1, 2, 3)
                    or ("E" in sample and (sample["E"] < 0 or sample["E"] % 1))):
                raise ValueError("invalid MRP vector state or timestamp")
            if values[name] and sample["T"] < values[name][-1][0]:
                raise ValueError("MRP state vector time moved backwards")
            values[name].append((sample["T"], int(sample["V"])))
            if len(values[name]) > 20000:
                raise ValueError("too many MRP state samples")
    if set(values) != set(_NAMES) or any(not v for v in values.values()):
        raise ValueError("missing native MRP manager state vectors")
    return values


def _ping_reply_times(raw: bytes) -> list[Decimal]:
    """Read genuine PingApp reply timestamps from the same native vector."""
    selected = None
    columns = ""
    ping_network = None
    manager_networks = set()
    times = []
    for line in raw.decode("utf-8", errors="strict").splitlines():
        if line.startswith("vector "):
            fields = shlex.split(line)
            if len(fields) == 5 and _MODULE.fullmatch(fields[2]) and fields[3] in _NAMES:
                manager_networks.add(fields[2].split(".", 1)[0])
            if (len(fields) == 5
                    and re.fullmatch(r"SimNetwork_[0-9a-f]{12}\.HHosta\.app\[0\]", fields[2])
                    and fields[3] == "pingRxSeq:vector"):
                if selected is not None or fields[4] not in {"TV", "ETV"}:
                    raise ValueError("ambiguous MRP ping reply vector")
                selected, columns = int(fields[1]), fields[4]
                ping_network = fields[2].split(".", 1)[0]
        else:
            fields = line.split()
            if selected is None or not fields or fields[0] != str(selected):
                continue
            if len(fields) != len(columns) + 1:
                raise ValueError("malformed MRP ping reply sample")
            try:
                sample = dict(zip(columns, (Decimal(value) for value in fields[1:])))
            except InvalidOperation as error:
                raise ValueError("nonnumeric MRP ping reply sample") from error
            if (any(not value.is_finite() for value in sample.values())
                    or sample["T"] < 0 or sample["V"] < 0 or sample["V"] % 1
                    or (times and sample["T"] < times[-1])):
                raise ValueError("invalid MRP ping reply sample")
            times.append(sample["T"])
            if len(times) > 20000:
                raise ValueError("too many MRP ping reply samples")
    if selected is None or not times or manager_networks != {ping_network}:
        raise ValueError("missing or mismatched native MRP ping reply vector")
    return times


def verify_mrp_states(root: Path, manifest: Mapping[str, Any],
                      document: Mapping[str, Any]) -> dict[str, Any]:
    identity = document.get("id")
    if document.get("schemaVersion") != 3 or identity not in {
            "typed-v3-mrp-ring-recovery", "typed-v3-mrp-ring-intact"}:
        raise ValueError("unexpected MRP proof source")
    broken = identity == "typed-v3-mrp-ring-recovery"
    instances = [f for f in document["facts"] if f["kind"] == "network.layer2.mrp"]
    if (len(instances) != 3 or {f["ownerId"] for f in instances} !=
            {"switch-a", "switch-b", "switch-c"}
            or [f["ownerId"] for f in instances if f["data"]["manager"] is True] != ["switch-a"]):
        raise ValueError("MRP proof requires the reviewed three-switch ring")
    events = [(f["kind"], f["ownerId"], duration_seconds(f["data"]["at"]))
              for f in document["facts"] if f["kind"].startswith("network.fault.link-")]
    expected = [("network.fault.link-down", "ring-b-c", Decimal(5)),
                ("network.fault.link-up", "ring-b-c", Decimal(10))] if broken else []
    if events != expected:
        raise ValueError("MRP proof has a different link intervention")
    files = sorted((root / "results").glob("*.vec"))
    if len(files) != 1:
        raise ValueError("MRP proof requires exactly one native vector file")
    raw = read_bounded_regular_bytes(files[0], MAX_TIMELINE_VECTOR_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if manifest.get("rawFilesSha256", {}).get(files[0].relative_to(root).as_posix()) != digest:
        raise ValueError("MRP vector differs from the native evidence manifest")
    vectors = _manager_vectors(raw)
    samples = {}
    for at in (Decimal(4), Decimal(9), Decimal(14)):
        if at >= duration_seconds(document["simulation"]["simTimeLimit"]):
            raise ValueError("MRP proof sample lies outside the simulation")
        states = {}
        for name, rows in vectors.items():
            previous = [value for time, value in rows if time <= at]
            if not previous:
                raise ValueError("MRP manager state was never observed before the sample")
            states[name.split(":")[0]] = previous[-1]
        is_open = broken and at == 9
        # INET Mrp::RingState OPEN=0, CLOSED=1 and
        # MrpInterfaceData::PortState BLOCKED=0, FORWARDING=1.
        ports = sorted((states["ringPort1State"], states["ringPort2State"]))
        if states["ringState"] != (0 if is_open else 1) or ports != ([1, 1] if is_open else [0, 1]):
            raise ValueError("native MRP manager did not reach the expected ring/port state")
        samples[str(at)] = states
    replies = _ping_reply_times(raw)
    phases = {"before": sum(Decimal(2) <= t < Decimal(5) for t in replies),
              "interruption": sum(Decimal(6) <= t < Decimal(10) for t in replies),
              "after": sum(Decimal(11) <= t < Decimal(15) for t in replies)}
    if not all(phases.values()):
        raise ValueError("native ping replies were missing in an MRP proof phase")
    return {"claim": "NATIVE_MRP_MANAGER_RING_AND_PORT_STATES_AT_SAMPLES",
            "expectedLinkBreak": broken, "samples": samples, "pingRepliesByPhase": phases,
            "vectorSha256": digest, "packetPathVerified": False}
