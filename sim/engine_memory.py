"""Read-only Linux memory observations for diagnosing engine allocation failures.

OS samples are diagnostics, not protocol evidence. These functions never tune
kernel overcommit, raise memory limits, or infer the cause of std::bad_alloc.
"""
from __future__ import annotations

import os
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


def _cgroup_memory() -> dict[str, int | None]:
    root = Path("/sys/fs/cgroup")
    output: dict[str, int | None] = {}
    for key in ("memory.max", "memory.current"):
        try:
            raw = (root / key).read_text(encoding="ascii").strip()
            output[key] = int(raw) if raw.isdigit() else None
        except (OSError, ValueError):
            output[key] = None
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
    """Bounded maxima across samples; never logs process command lines."""

    def __init__(self) -> None:
        self.samples = 0
        self.maxima: dict[str, int] = {}
        self.last: dict[str, Any] | None = None

    def observe(self, pgid: int) -> None:
        current = sample_process_group(pgid)
        self.samples += 1
        self.last = current
        for key, value in current.items():
            if isinstance(value, int) and not isinstance(value, bool):
                self.maxima[key] = max(self.maxima.get(key, 0), value)

    def report(self) -> dict[str, Any]:
        return {
            "schemaVersion": 1, "source": "sampled-linux-procfs-cgroup",
            "samples": self.samples, "maximumObserved": dict(self.maxima),
            "lastObserved": self.last,
            "limitations": "Sampled OS values; not an allocation stack trace, causal proof or guaranteed peak.",
        }
