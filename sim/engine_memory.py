"""Read-only, bounded Linux memory diagnostics for native engine runs.

Sampling does not alter memory limits or engine/protocol evidence. Cgroup v2
stats may cover other processes and sampled RSS is never a guaranteed peak.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any


def _kb_fields(path: Path, fields: tuple[str, ...]) -> dict[str, int]:
    selected: dict[str, int] = {}
    try:
        for line in path.read_text(encoding="ascii").splitlines():
            key, _, value = line.partition(":")
            if key not in fields:
                continue
            parts = value.split()
            if parts and parts[0].isdigit():
                selected[key] = int(parts[0]) * (1024 if len(parts) > 1 and parts[1] == "kB" else 1)
    except (OSError, UnicodeError):
        return {}
    return selected


def _cgroup_memory(root: Path = Path("/sys/fs/cgroup")) -> dict[str, int | None]:
    """Best-effort cgroup v2 counters; scope may include unrelated processes."""
    output: dict[str, int | None] = {}
    for key in ("memory.max", "memory.current", "memory.peak"):
        try:
            raw = (root / key).read_text(encoding="ascii").strip()
            output[key] = int(raw) if raw.isdigit() else None
        except (OSError, ValueError, UnicodeError):
            output[key] = None
    events: dict[str, int] = {}
    try:
        event_file = root / "memory.events"
        # This is a fixed, tiny kernel control file. Reject unexpected
        # oversized data rather than parsing arbitrary unbounded input.
        if event_file.stat().st_size <= 4096:
            for line in event_file.read_text(encoding="ascii").splitlines():
                tokens = line.split()
                if len(tokens) == 2 and tokens[0] in ("oom", "oom_kill", "max", "high") and tokens[1].isdigit():
                    events[tokens[0]] = int(tokens[1])
    except (OSError, UnicodeError, ValueError):
        pass
    for name in ("oom", "oom_kill", "max", "high"):
        output["memory.events." + name] = events.get(name)
    return output


def sample_process_group(pgid: int) -> dict[str, Any]:
    """Collect aggregate live member VMS/RSS and host commit pressure."""
    proc = Path("/proc")
    process_count = 0
    vms = 0
    rss = 0
    largest_vms = 0
    largest_rss = 0
    if proc.is_dir() and type(pgid) is int and pgid > 1:
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                line = (entry / "stat").read_text(encoding="ascii")
                parts = line[line.rfind(")") + 1:].split()
                if len(parts) < 3 or int(parts[2]) != pgid or parts[0] in {"Z", "X", "x"}:
                    continue
                memory = _kb_fields(entry / "status", ("VmSize", "VmRSS"))
                process_count += 1
                member_vms = memory.get("VmSize", 0)
                member_rss = memory.get("VmRSS", 0)
                vms += member_vms
                rss += member_rss
                largest_vms = max(largest_vms, member_vms)
                largest_rss = max(largest_rss, member_rss)
            except (OSError, ValueError, IndexError):
                continue
    host = _kb_fields(Path("/proc/meminfo"), ("CommitLimit", "Committed_AS", "MemAvailable"))
    return {
        "liveGroupProcesses": process_count, "groupVirtualBytes": vms,
        "groupResidentBytes": rss, "largestProcessVirtualBytes": largest_vms,
        "largestProcessResidentBytes": largest_rss,
        "hostCommitLimitBytes": host.get("CommitLimit"),
        "hostCommittedBytes": host.get("Committed_AS"),
        "hostMemoryAvailableBytes": host.get("MemAvailable"),
        "cgroup": _cgroup_memory(),
    }


class MemorySeries:
    """Bounded OS sample maxima; never a source of protocol proof."""

    def __init__(self) -> None:
        self.samples = 0
        self.maxima: dict[str, int] = {}
        self.cgroup_maxima: dict[str, int] = {}
        self.first_events: dict[str, int] = {}
        self.last_events: dict[str, int] = {}
        self.last: dict[str, Any] | None = None

    def observe(self, pgid: int) -> None:
        current = sample_process_group(pgid)
        self.samples += 1
        self.last = current
        for key, value in current.items():
            if isinstance(value, int) and not isinstance(value, bool):
                self.maxima[key] = max(self.maxima.get(key, 0), value)
        cgroup = current.get("cgroup")
        if isinstance(cgroup, dict):
            for name in ("memory.current", "memory.peak"):
                value = cgroup.get(name)
                if type(value) is int and value >= 0:
                    self.cgroup_maxima[name] = max(self.cgroup_maxima.get(name, 0), value)
            for name in ("oom", "oom_kill", "max", "high"):
                key = "memory.events." + name
                value = cgroup.get(key)
                if type(value) is int and value >= 0:
                    if key not in self.first_events:
                        self.first_events[key] = value
                    self.last_events[key] = value

    def report(self) -> dict[str, Any]:
        return {
            "schemaVersion": 1, "source": "sampled-linux-procfs-cgroup",
            "samples": self.samples, "maximumObserved": dict(self.maxima),
            "cgroupMemoryMaximumObserved": dict(self.cgroup_maxima),
            "cgroupEventCounterDelta": {
                key: value - self.first_events[key]
                for key, value in self.last_events.items()
                if key in self.first_events and value >= self.first_events[key]
            },
            "lastObserved": self.last,
            "limitations": (
                "Process-group RSS/VMS is sampled, not a guaranteed peak. "
                "Cgroup memory.peak and event counters can predate the run or "
                "include unrelated processes; deltas do not prove causation "
                "or native packet correctness."
            ),
        }
