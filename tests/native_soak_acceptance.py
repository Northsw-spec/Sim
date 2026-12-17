#!/usr/bin/env python3
"""Bounded stability soak through Sim's authenticated API and pinned INET."""
from __future__ import annotations

import argparse
import copy
import csv
import gc
import hashlib
import http.client
import json
import os
import platform
from pathlib import Path
import re
import resource
import signal
import subprocess
import sys
import threading
import time
import tracemalloc
from datetime import datetime, timezone
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sim.app import AppState, SimHTTPServer, SimRequestHandler
from sim.live_control import MAX_JOURNAL, parse_snapshot
from sim.runner_protocol import (
    RUN_STATUSES, SUCCESS_STATUSES, read_published_manifest,
    read_runner_control_file,
)
from sim.storage_quota import regular_tree_bytes
from tools.typed_v3_ppp_fixture import (
    ethernet_hub_document, ethernet_ppp_document, ppp_direct_document,
    ppp_expectations,
)
from tools.verify_evidence import EvidenceVerificationError, verify_evidence

def quiet_request_log(_handler, _format: str, *_args) -> None:
    """Keep the deliberately polled HTTP acceptance loop out of CI logs."""


SimRequestHandler.log_message = quiet_request_log

ENGINE_INVENTORY = ROOT / "capabilities/inet-4.7.0.json"
SUCCESS = "CUSTOM_ASSERTIONS_PASSED"
TERMINAL = RUN_STATUSES
PROFILES = {
    "ci": {"batch": 30, "live": 15, "concurrentGroups": 10,
           "simulatedSeconds": 300},
    "extended": {"batch": 120, "live": 60, "concurrentGroups": 30,
                  "simulatedSeconds": 600},
}
CONCURRENT_CONTROL_HORIZON_SECONDS = 3600


def extend_concurrent_fixture_horizon(
    document: dict[str, Any], *, seconds: int,
) -> dict[str, Any]:
    """Keep both the simulation and its native PingApp active for stop tests.

    The simulation limit alone does not keep the event queue alive: typed
    ICMP probes have their own stopTime. Require at least one executable ICMP
    fact, then extend both boundaries on a detached fixture copy.
    """
    if type(seconds) is not int or seconds <= 1:
        raise ValueError("concurrency horizon must be an integer number of seconds greater than one")
    probes = [fact for fact in document.get("facts", [])
              if fact.get("kind") == "network.traffic.icmp"
              and fact.get("kindVersion") == 2]
    if not probes:
        raise ValueError("concurrency fixture requires an executable typed ICMP probe")
    for probe in probes:
        data = probe.get("data")
        if not isinstance(data, dict) or "startTime" not in data:
            raise ValueError("concurrency fixture contains an invalid typed ICMP probe")

    fixture = copy.deepcopy(document)
    horizon = f"{seconds}s"
    fixture["simulation"]["simTimeLimit"] = horizon
    for fact in fixture["facts"]:
        if fact.get("kind") == "network.traffic.icmp" and fact.get("kindVersion") == 2:
            fact["data"]["stopTime"] = horizon
    return fixture


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_proc_status(pid: int) -> dict[str, int]:
    result: dict[str, int] = {}
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith(("VmRSS:", "VmHWM:")):
                key, value, *_ = line.split()
                result[key.rstrip(":")] = int(value) * 1024
    except (OSError, ValueError):
        pass
    return result


def process_groups(state: AppState) -> set[int]:
    groups: set[int] = set()
    with state.lock:
        active_run_roots = [Path(run["runDirectory"]) for run in state.runs.values()
                            if run.get("status") in state.ACTIVE_RUN_STATUSES]
    for run_root in active_run_roots:
        try:
            groups.add(native_process_group(run_root))
        except (OSError, ValueError, UnicodeError):
            pass
    return groups


def native_process_group(run_root: Path) -> int:
    raw = (run_root / "engine-process-group").read_text(encoding="ascii").strip()
    if not raw.isdigit() or int(raw) <= 1:
        raise ValueError("native engine process group is missing or invalid")
    return int(raw)


def deep_container_size(value, seen: set[int] | None = None) -> int:
    """Approximate retained Python container bytes without following native objects."""
    if seen is None:
        seen = set()
    identity = id(value)
    if identity in seen:
        return 0
    seen.add(identity)
    size = sys.getsizeof(value)
    if isinstance(value, dict):
        size += sum(deep_container_size(key, seen) + deep_container_size(item, seen)
                    for key, item in value.items())
    elif isinstance(value, (list, tuple, set, frozenset)):
        size += sum(deep_container_size(item, seen) for item in value)
    return size


def sample_run_state(state: AppState, *, detailed: bool) -> dict:
    """Capture run counters, then size the detached top-level snapshot.

    Deep graph traversal can take long enough to block API calls if it is done
    while holding the product's global run lock. Copy each run record under
    the lock, and do the approximate measurement after releasing it. Nested
    containers are stable for terminal records; if an active nested value is
    changing during traversal, omit this one approximate size sample instead
    of failing the soak or blocking product requests.
    """
    with state.lock:
        runs = {run_id: dict(run) for run_id, run in state.runs.items()}
        workers = tuple(state.workers.values())
        extension_count = len(state.extensions)

    statuses: dict[str, int] = {}
    for run in runs.values():
        status = str(run.get("status", "UNKNOWN"))
        statuses[status] = statuses.get(status, 0) + 1
    try:
        metadata_graph_bytes = deep_container_size(runs) if detailed else None
    except RuntimeError:
        # A nested active-run mapping may change while the detached snapshot
        # is traversed. This approximate telemetry is optional per sample.
        metadata_graph_bytes = None
    return {
        "runHistoryCount": len(runs),
        "runStatuses": statuses,
        "runMetadataGraphBytes": metadata_graph_bytes,
        "runWorkerRegistryCount": len(workers),
        "aliveRunWorkerThreads": sum(worker.is_alive() for worker in workers),
        "extensionCacheCount": extension_count,
        "activeRuns": sum(
            run.get("status") in state.ACTIVE_RUN_STATUSES
            for run in runs.values()
        ),
    }


def smaps_rollup(pid: int) -> dict[str, int]:
    fields = {"Rss", "Pss", "Shared_Clean", "Shared_Dirty", "Private_Clean",
              "Private_Dirty", "Anonymous", "Swap"}
    result: dict[str, int] = {}
    try:
        for line in Path(f"/proc/{pid}/smaps_rollup").read_text(encoding="ascii").splitlines():
            key, separator, value = line.partition(":")
            if separator and key in fields:
                result[key + "Bytes"] = int(value.strip().split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return result


def _python_gc_diagnostics() -> dict[str, Any]:
    """Return GC counters without enumerating and retaining live objects.

    ``gc.get_objects()`` temporarily increments the references of every
    tracked object. The soak runs this sampler beside compiler and replay
    threads; observing a tuple while CPython is still growing it from an
    iterator can make ``_PyTuple_Resize`` reject the now-shared tuple. Keep
    the non-invasive generation counters and mark object census fields
    unavailable instead of perturbing the application under measurement.
    """
    return {
        "pythonGcObjects": None,
        "pythonGcDictObjects": None,
        "pythonGcListObjects": None,
        "pythonGcTupleObjects": None,
        "pythonGcSetObjects": None,
        "pythonGcCounts": list(gc.get_count()),
    }


def sample_processes(state: AppState, output_root: Path, *, measure_disk: bool,
                     detailed: bool) -> dict:
    groups = process_groups(state)
    active_pids: list[tuple[int, int, str]] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat_text = (entry / "stat").read_text(encoding="ascii")
            fields = stat_text[stat_text.rfind(")") + 1:].split()
            if len(fields) < 22 or int(fields[2]) not in groups:
                continue
            command = (entry / "cmdline").read_bytes()[:64 * 1024].replace(b"\0", b" ").decode(
                "utf-8", errors="replace"
            )
            active_pids.append((int(entry.name), int(fields[2]), command))
        except (OSError, ValueError, UnicodeError):
            continue
    engine = [row for row in active_pids if "opp_run" in row[2]]
    engine_rss = sum(read_proc_status(pid).get("VmRSS", 0) for pid, _, _ in active_pids)
    engine_fds = 0
    for pid, _, _ in active_pids:
        try:
            engine_fds += len(list(Path(f"/proc/{pid}/fd").iterdir()))
        except OSError:
            pass
    try:
        app_fds = len(list(Path("/proc/self/fd").iterdir()))
    except OSError:
        app_fds = -1
    usage_self = resource.getrusage(resource.RUSAGE_SELF)
    usage_children = resource.getrusage(resource.RUSAGE_CHILDREN)
    run_metrics = sample_run_state(state, detailed=detailed)
    with state._run_operation_lock_guard:
        operation_lock_count = len(state._run_operation_locks)
    threads = threading.enumerate()
    result = {
        "appRssBytes": read_proc_status(os.getpid()).get("VmRSS", 0),
        "appHighWaterRssBytes": read_proc_status(os.getpid()).get("VmHWM", 0),
        "appOpenFileDescriptors": app_fds,
        **run_metrics,
        "runOperationLockCount": operation_lock_count,
        "threadCount": len(threads),
        "httpRequestThreadCount": sum("process_request_thread" in thread.name for thread in threads),
        "activeNativeProcessGroups": len({pgid for _, pgid, _ in active_pids}),
        "activeNativeProcesses": len(engine),
        "activeNativeProcessMembers": len(active_pids),
        "activeNativeRssBytes": engine_rss,
        "activeNativeOpenFileDescriptors": engine_fds,
        "cpuUserSeconds": round(usage_self.ru_utime + usage_children.ru_utime, 6),
        "cpuSystemSeconds": round(usage_self.ru_stime + usage_children.ru_stime, 6),
    }
    if detailed:
        result.update(_python_gc_diagnostics())
        result["processSmapsRollup"] = smaps_rollup(os.getpid())
        if tracemalloc.is_tracing():
            traced_current, traced_peak = tracemalloc.get_traced_memory()
            result["tracemallocCurrentBytes"] = traced_current
            result["tracemallocPeakBytes"] = traced_peak
    if measure_disk:
        result["retainedSoakOutputBytes"] = regular_tree_bytes(
            output_root, limit=state.MAX_TOTAL_RUN_BYTES
        )
        result["retainedRunEvidenceBytes"] = regular_tree_bytes(
            state.runs_root, limit=state.MAX_TOTAL_RUN_BYTES
        )
        result["retainedExtensionBytes"] = regular_tree_bytes(
            state.extensions_root, limit=state.MAX_TOTAL_RUN_BYTES
        )
    return result


class ResourceSampler:
    def __init__(self, state_box: list[AppState], output_root: Path,
                 run_reports: list[dict], report_lock: threading.RLock,
                 interval: float = 2.0):
        self.state_box = state_box
        self.output_root = output_root
        self.run_reports = run_reports
        self.report_lock = report_lock
        self.interval = interval
        self.started = time.monotonic()
        self.samples: list[dict] = []
        self.stop_event = threading.Event()
        self.capture_lock = threading.Lock()
        self.closed = False
        self.last_disk_bytes: int | None = None
        self.last_disk_elapsed: float | None = None
        self.last_detailed_elapsed: float | None = None
        self.current_phase = "initialization"
        self.completed_run_reports = 0
        self.phase_markers: list[dict] = []
        self.thread = threading.Thread(target=self._run, name="native-soak-resource-sampler")

    def capture(self, *, force_disk: bool = False, detailed: bool = False,
                phase_mark: str | None = None) -> dict:
        with self.capture_lock:
            return self._capture(force_disk=force_disk, detailed=detailed, phase_mark=phase_mark)

    def _capture(self, *, force_disk: bool, detailed: bool,
                 phase_mark: str | None) -> dict:
        elapsed = time.monotonic() - self.started
        measure_disk = (force_disk or self.last_disk_bytes is None
                        or self.last_disk_elapsed is None
                        or elapsed - self.last_disk_elapsed >= 10)
        detailed = (detailed or force_disk or self.last_detailed_elapsed is None
                    or elapsed - self.last_detailed_elapsed >= 10)
        sample = {"elapsedSeconds": round(time.monotonic() - self.started, 3),
                  "timestampUtc": utc_now(),
                  "phase": self.current_phase,
                  "completedRunReports": self.completed_run_reports,
                  **sample_processes(self.state_box[0], self.output_root,
                                     measure_disk=measure_disk, detailed=detailed)}
        if detailed:
            with self.report_lock:
                sample["soakHarnessRunReportCount"] = len(self.run_reports)
                sample["soakHarnessRunReportGraphBytes"] = deep_container_size(self.run_reports)
        if phase_mark:
            sample["phaseMark"] = phase_mark
            self.phase_markers.append({
                "name": phase_mark, "elapsedSeconds": sample["elapsedSeconds"],
                "timestampUtc": sample["timestampUtc"],
                "appRssBytes": sample["appRssBytes"],
                "appOpenFileDescriptors": sample["appOpenFileDescriptors"],
                "runHistoryCount": sample["runHistoryCount"],
                "runMetadataGraphBytes": sample.get("runMetadataGraphBytes"),
                "retainedSoakOutputBytes": sample.get("retainedSoakOutputBytes"),
                "retainedRunEvidenceBytes": sample.get("retainedRunEvidenceBytes"),
                "retainedExtensionBytes": sample.get("retainedExtensionBytes"),
                "completedRunReports": sample["completedRunReports"],
                "pythonGcObjects": sample.get("pythonGcObjects"),
                "tracemallocCurrentBytes": sample.get("tracemallocCurrentBytes"),
                "activeNativeProcessGroups": sample["activeNativeProcessGroups"],
                "activeNativeProcesses": sample["activeNativeProcesses"],
                "aliveRunWorkerThreads": sample["aliveRunWorkerThreads"],
            })
        if measure_disk:
            self.last_disk_bytes = sample["retainedSoakOutputBytes"]
            self.last_disk_elapsed = elapsed
        else:
            sample["retainedSoakOutputBytes"] = self.last_disk_bytes
            sample["diskMeasurementAgeSeconds"] = round(elapsed - self.last_disk_elapsed, 3)
        self.samples.append(sample)
        if detailed:
            self.last_detailed_elapsed = elapsed
        return sample

    def set_phase(self, phase: str, *, mark: str | None = None) -> dict:
        self.current_phase = phase
        return self.capture(force_disk=True, detailed=True, phase_mark=mark or phase + "-start")

    def checkpoint(self, mark: str, *, force_disk: bool = False) -> dict:
        return self.capture(force_disk=force_disk, detailed=True, phase_mark=mark)

    def _run(self) -> None:
        while not self.stop_event.wait(self.interval):
            try:
                self.capture()
            except (OSError, RuntimeError, ValueError):
                continue

    def start(self) -> None:
        self.capture(force_disk=True)
        self.thread.start()

    def close(self, *, phase_mark: str = "sampler-stop") -> None:
        if self.closed:
            return
        self.stop_event.set()
        if self.thread.ident is not None:
            self.thread.join(5)
        self.capture(force_disk=True, detailed=True, phase_mark=phase_mark)
        self.closed = True

    def phase_summary(self) -> dict[str, dict]:
        phases = sorted({sample.get("phase", "unknown") for sample in self.samples})
        result = {}
        for phase in phases:
            rows = [sample for sample in self.samples if sample.get("phase") == phase]
            if not rows:
                continue
            first, last = rows[0], rows[-1]
            completed = last["completedRunReports"] - first["completedRunReports"]
            rss_delta = last["appRssBytes"] - first["appRssBytes"]
            result[phase] = {
                "sampleCount": len(rows),
                "startedElapsedSeconds": first["elapsedSeconds"],
                "endedElapsedSeconds": last["elapsedSeconds"],
                "runReportsAtStart": first["completedRunReports"],
                "runReportsAtEnd": last["completedRunReports"],
                "appRssStartBytes": first["appRssBytes"],
                "appRssEndBytes": last["appRssBytes"],
                "appRssPeakBytes": max(sample["appRssBytes"] for sample in rows),
                "appRssDeltaBytes": rss_delta,
                "rssDeltaBytesPer10RunReports": round(rss_delta * 10 / completed, 1)
                if completed else None,
                "appFdStart": first["appOpenFileDescriptors"],
                "appFdEnd": last["appOpenFileDescriptors"],
                "appFdPeak": max(sample["appOpenFileDescriptors"] for sample in rows),
                "runHistoryStart": first["runHistoryCount"],
                "runHistoryEnd": last["runHistoryCount"],
                "runMetadataGraphStartBytes": first.get("runMetadataGraphBytes"),
                "runMetadataGraphEndBytes": last.get("runMetadataGraphBytes"),
                "soakHarnessReportGraphStartBytes": first.get("soakHarnessRunReportGraphBytes"),
                "soakHarnessReportGraphEndBytes": last.get("soakHarnessRunReportGraphBytes"),
                "evidenceBytesStart": first.get("retainedRunEvidenceBytes"),
                "evidenceBytesEnd": last.get("retainedRunEvidenceBytes"),
                "aliveRunWorkerThreadsPeak": max(sample["aliveRunWorkerThreads"] for sample in rows),
                "activeNativeGroupsPeak": max(sample["activeNativeProcessGroups"] for sample in rows),
                "activeNativeProcessesPeak": max(sample["activeNativeProcesses"] for sample in rows),
                "pythonGcObjectsStart": first.get("pythonGcObjects"),
                "pythonGcObjectsEnd": last.get("pythonGcObjects"),
                "tracemallocCurrentStartBytes": first.get("tracemallocCurrentBytes"),
                "tracemallocCurrentEndBytes": last.get("tracemallocCurrentBytes"),
            }
        return result

    def run_window_growth(self) -> list[dict]:
        marks = [sample for sample in self.samples
                 if re.fullmatch(
                     r"(?:batch|cleanup)-after-\d+-runs|live-after-\d+-sessions|"
                     r"concurrency-after-\d+-groups", sample.get("phaseMark", "")
                 )]
        result = []
        grouped: dict[str, list[dict]] = {}
        for sample in marks:
            prefix = sample["phaseMark"].split("-after-", 1)[0]
            grouped.setdefault(prefix, []).append(sample)
        for category, rows in grouped.items():
            previous = None
            for sample in rows:
                if previous is None:
                    previous = sample
                    continue
                completed = sample["completedRunReports"] - previous["completedRunReports"]
                result.append({
                    "category": category,
                    "fromMark": previous["phaseMark"], "toMark": sample["phaseMark"],
                    "completedRunReports": completed,
                    "appRssStartBytes": previous["appRssBytes"],
                    "appRssEndBytes": sample["appRssBytes"],
                    "appRssDeltaBytes": sample["appRssBytes"] - previous["appRssBytes"],
                    "appRssDeltaBytesPer10RunReports": round(
                        (sample["appRssBytes"] - previous["appRssBytes"]) * 10 / completed, 1
                    ) if completed else None,
                    "runHistoryStart": previous["runHistoryCount"],
                    "runHistoryEnd": sample["runHistoryCount"],
                    "runMetadataGraphDeltaBytes": (
                        sample.get("runMetadataGraphBytes") or 0
                    ) - (previous.get("runMetadataGraphBytes") or 0),
                    "evidenceBytesStart": previous.get("retainedRunEvidenceBytes"),
                    "evidenceBytesEnd": sample.get("retainedRunEvidenceBytes"),
                })
                previous = sample
        return result

    def idle_summary(self) -> dict | None:
        rows = [sample for sample in self.samples if sample.get("phase") == "idle"]
        if len(rows) < 2:
            return None
        first, last = rows[0], rows[-1]
        xs = [sample["elapsedSeconds"] for sample in rows]
        ys = [sample["appRssBytes"] for sample in rows]
        xmean, ymean = sum(xs) / len(xs), sum(ys) / len(ys)
        denominator = sum((x - xmean) ** 2 for x in xs)
        slope = (sum((x - xmean) * (y - ymean) for x, y in zip(xs, ys)) / denominator
                 if denominator else 0.0)
        return {
            "samples": len(rows), "durationSeconds": round(last["elapsedSeconds"] - first["elapsedSeconds"], 3),
            "appRssStartBytes": first["appRssBytes"], "appRssEndBytes": last["appRssBytes"],
            "appRssMinBytes": min(ys), "appRssMaxBytes": max(ys),
            "linearRssSlopeBytesPerMinute": round(slope * 60, 1),
            "appFdStart": first["appOpenFileDescriptors"], "appFdEnd": last["appOpenFileDescriptors"],
            "runHistoryStart": first["runHistoryCount"], "runHistoryEnd": last["runHistoryCount"],
            "nativeGroupsPeak": max(sample["activeNativeProcessGroups"] for sample in rows),
            "aliveRunWorkersPeak": max(sample["aliveRunWorkerThreads"] for sample in rows),
        }

    def summary(self) -> dict:
        if not self.samples:
            return {"samples": 0}
        first, last = self.samples[0], self.samples[-1]
        numeric = [key for key, value in first.items()
                   if isinstance(value, (int, float)) and key != "elapsedSeconds"]
        elapsed = max(0.001, last["elapsedSeconds"] - first["elapsedSeconds"])
        peak = {}
        deltas = {}
        for key in numeric:
            values = [row.get(key) for row in self.samples
                      if isinstance(row.get(key), (int, float))]
            peak[key] = max(values, default=0)
            start_value, end_value = first.get(key), last.get(key)
            deltas[key] = end_value - start_value \
                if isinstance(start_value, (int, float)) and isinstance(end_value, (int, float)) else None
        cpu = (deltas.get("cpuUserSeconds") or 0) + (deltas.get("cpuSystemSeconds") or 0)
        sampled_growth = {}
        for key in ("appRssBytes", "appOpenFileDescriptors", "activeNativeRssBytes",
                    "activeNativeOpenFileDescriptors", "retainedSoakOutputBytes"):
            values = [sample[key] for sample in self.samples
                      if isinstance(sample.get(key), (int, float))]
            steps = [right - left for left, right in zip(values, values[1:])]
            sampled_growth[key] = {
                "sampleCount": len(values),
                "increasingSteps": sum(step > 0 for step in steps),
                "unchangedSteps": sum(step == 0 for step in steps),
                "decreasingSteps": sum(step < 0 for step in steps),
                "largestIncrease": max(steps, default=0),
                "largestDecrease": min(steps, default=0),
            }
        return {
            "samples": len(self.samples), "begin": first, "end": last,
            "peak": peak, "delta": deltas, "sampledGrowth": sampled_growth,
            "meanCoreUtilizationPercent": round(cpu / elapsed * 100, 2),
            "retainedEvidenceGrowthBytes": deltas.get("retainedSoakOutputBytes") or 0,
            "fdTrendPerMinute": round((deltas.get("appOpenFileDescriptors") or 0) * 60 / elapsed, 3),
            "rssTrendBytesPerMinute": round((deltas.get("appRssBytes") or 0) * 60 / elapsed),
            "samplesExplainDiskGrowth": "Run evidence and built extensions are deliberately retained.",
        }


def resource_bytes_for_run(run_root: Path) -> int:
    return regular_tree_bytes(run_root, limit=1024 * 1024 * 1024)


RESOURCE_CSV_FIELDS = (
    "elapsedSeconds", "timestampUtc", "phase", "phaseMark", "completedRunReports",
    "appRssBytes", "appHighWaterRssBytes", "appOpenFileDescriptors", "threadCount",
    "httpRequestThreadCount", "runHistoryCount", "runMetadataGraphBytes",
    "soakHarnessRunReportCount", "soakHarnessRunReportGraphBytes", "runWorkerRegistryCount",
    "aliveRunWorkerThreads", "runOperationLockCount", "extensionCacheCount",
    "activeRuns", "activeNativeProcessGroups", "activeNativeProcesses",
    "activeNativeProcessMembers", "activeNativeRssBytes", "activeNativeOpenFileDescriptors",
    "retainedSoakOutputBytes", "retainedRunEvidenceBytes", "retainedExtensionBytes",
    "pythonGcObjects", "pythonGcDictObjects", "pythonGcListObjects", "pythonGcTupleObjects",
    "pythonGcSetObjects", "pythonGcCounts", "tracemallocCurrentBytes", "tracemallocPeakBytes",
    "processSmapsRollup", "cpuUserSeconds", "cpuSystemSeconds",
)


def write_soak_report(report: dict, report_path: Path) -> dict:
    csv_path = report_path.with_name("resource-samples.csv")
    with csv_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=RESOURCE_CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for sample in report.get("resourceSamples", []):
            row = {key: json.dumps(sample.get(key), sort_keys=True)
                   if isinstance(sample.get(key), (dict, list)) else sample.get(key)
                   for key in RESOURCE_CSV_FIELDS}
            writer.writerow(row)
    report["resourceSamplesCsv"] = {
        "file": csv_path.name, "sha256": hashlib.sha256(csv_path.read_bytes()).hexdigest(),
        "sampleCount": len(report.get("resourceSamples", [])),
    }
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report_hash = hashlib.sha256(report_path.read_bytes()).hexdigest()
    hash_path = report_path.with_name("evidence-hashes.sha256")
    hash_path.write_text(
        f"{report_hash}  {report_path.name}\n{report['resourceSamplesCsv']['sha256']}  {csv_path.name}\n",
        encoding="ascii",
    )
    return {"reportSha256": report_hash, "resourceSamplesSha256": report["resourceSamplesCsv"]["sha256"],
            "hashIndex": str(hash_path)}


class Soak:
    def __init__(self, engine: Path, output: Path, profile_name: str, *, idle_seconds: int = 0):
        self.engine = engine.resolve(strict=True)
        self.output = output.resolve()
        self.output.mkdir(parents=True, exist_ok=True)
        self.profile_name = profile_name
        self.plan = PROFILES[profile_name]
        self.idle_seconds = idle_seconds
        self.data_root = self.output / "application-data"
        self.state = AppState(self.engine, self.data_root, "native-soak-key", "native-soak-csrf")
        self.state_box = [self.state]
        self.server = SimHTTPServer(("127.0.0.1", 0), self.state)
        self.server_thread = threading.Thread(target=self.server.serve_forever,
                                              name="native-soak-http-server")
        self.server_thread.start()
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        self.runs: list[dict] = []
        self.run_report_lock = threading.RLock()
        self.sampler = ResourceSampler(self.state_box, self.output, self.runs,
                                       self.run_report_lock)
        self.trace_start_snapshot = tracemalloc.take_snapshot() if tracemalloc.is_tracing() else None
        self.trace_start_current = tracemalloc.get_traced_memory()[0] if tracemalloc.is_tracing() else None
        self.negative: list[dict] = []
        self.deleted_runs: list[dict] = []
        self.document_ids: dict[str, str] = {}
        self.run_started: dict[str, float] = {}
        self.run_kinds: dict[str, str] = {}
        self.phase_counts = {"batch": 0, "live": 0, "concurrentGroups": 0}
        self.started_at = utc_now()
        self.started = time.monotonic()
        self.head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        if subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip():
            raise RuntimeError("soak requires a clean source checkout for commit-bound evidence")

    def call(self, path: str, body: dict | None = None, *, status: int = 200,
             timeout: float = 10, origin: str | None = None):
        base = origin or self.origin
        headers = {"Content-Type": "application/json", "Origin": base,
                   "X-Sim-CSRF": "native-soak-csrf", "X-Sim-Access-Key": "native-soak-key"}
        request = Request(base + path, headers=headers,
                          data=json.dumps(body).encode() if body is not None else None)
        try:
            response = urlopen(request, timeout=timeout)
        except HTTPError as error:
            response = error
        with response:
            payload = json.load(response)
            if response.status != status:
                raise AssertionError((path, response.status, payload, status))
            return payload

    def wait_live(self, path: str, predicate, timeout: float = 100) -> dict:
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            last = self.call(path)
            if predicate(last):
                return last
            if last.get("state") in {"FAILED", "CANCELLED", "COMPLETED"}:
                return last
            time.sleep(0.03)
        raise TimeoutError(f"live state did not converge: {last}")

    def wait_run(self, run_id: str, timeout: float = 120) -> dict:
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            last = self.call(f"/api/runs/{run_id}")
            if last.get("status") in TERMINAL:
                return last
            time.sleep(0.05)
        raise TimeoutError(f"run {run_id} did not finish: {last}")

    def submit(self, document: dict, expectations: dict, *, interactive: bool = False,
               origin: str | None = None) -> tuple[dict, str | None]:
        request = {"document": document, "expectations": expectations}
        if interactive:
            request["interactive"] = True
        accepted = self.call("/api/runs", request, status=202, origin=origin)
        run_id = accepted["id"]
        if not re.fullmatch(r"[a-f0-9]{32}", run_id):
            raise AssertionError(f"invalid run identity: {run_id}")
        self.document_ids[run_id] = document["id"]
        self.run_started[run_id] = time.monotonic()
        self.run_kinds[run_id] = "live" if interactive else "batch"
        return accepted, f"/api/runs/{run_id}/live" if interactive else None

    def record_run(self, run_id: str, *, expected_status: str = SUCCESS,
                   replay: bool = True, live: dict | None = None) -> dict:
        terminal = self.wait_run(run_id)
        if terminal["status"] != expected_status:
            raise AssertionError({"runId": run_id, "expected": expected_status,
                                  "actual": terminal["status"], "error": terminal.get("error"),
                                  "stdoutTail": terminal.get("stdoutTail")})
        run = self.state.runs[run_id]
        run_root = Path(run["runDirectory"])
        run_journal = json.loads((run_root / "run.json").read_bytes())
        if run_journal.get("id") != run_id or run_journal.get("runDirectory") != str(run_root):
            raise AssertionError("run ID is not isolated in its persisted application journal")
        if run_journal.get("status") != terminal["status"]:
            raise AssertionError("HTTP status and persisted run journal disagree")
        manifest_path = Path(terminal.get("manifestPath") or run.get("manifestPath", ""))
        quota_withheld = False
        if not manifest_path.is_file():
            # A native run can finish successfully just before the app-level
            # evidence quota is crossed. The runner's private control response
            # may name a valid manifest, while the app must return
            # RESOURCE_LIMIT and withhold that manifest from run APIs.
            if (expected_status != "RESOURCE_LIMIT"
                    or run_journal.get("error") != "storage quota exceeded"
                    or terminal.get("manifestPath") or run.get("manifestPath")):
                raise AssertionError(f"run {run_id} did not publish its manifest")
            control = read_runner_control_file(run_root / "runner-output.log")
            if control["status"] not in SUCCESS_STATUSES or control["runnerExitCode"] != 0:
                raise AssertionError("quota case did not reach a successful native control response")
            manifest_path, manifest = read_published_manifest(
                run_root / "engine-evidence", control["runDirectory"], control["manifestSha256"]
            )
            if manifest.get("status") != control["status"]:
                raise AssertionError("private native manifest and runner control response disagree")
            quota_withheld = True
        manifest_bytes = manifest_path.read_bytes()
        if not quota_withheld:
            manifest = json.loads(manifest_bytes)
        if manifest.get("commitSha") != self.head or manifest.get("seed") is None:
            raise AssertionError("native result lost its source revision or seed")
        if expected_status == SUCCESS:
            if not manifest.get("rawFilesSha256") or not all(
                result.get("passed") is True for result in manifest.get("assertions", [])
            ):
                raise AssertionError("completed native result lacks raw hashes or passing assertions")
            verified = verify_evidence(manifest_path, ENGINE_INVENTORY, self.engine) if replay else None
            if replay and (not verified.get("verified") or verified.get("status") != SUCCESS
                           or verified.get("commitSha") != self.head):
                raise AssertionError(f"independent replay failed for {run_id}: {verified}")
        elif quota_withheld:
            verified = verify_evidence(manifest_path, ENGINE_INVENTORY, self.engine)
            if (manifest.get("status") not in SUCCESS_STATUSES or not verified.get("verified")
                    or verified.get("status") != manifest.get("status")
                    or verified.get("commitSha") != self.head):
                raise AssertionError("quota rejection did not bind the successful native run to replay")
            self.call(f"/api/runs/{run_id}/observations", status=409)
        else:
            verified = None
            if manifest.get("status") in {SUCCESS, "ENGINE_TESTED", "SCENARIO_VERIFIED"}:
                raise AssertionError("native manifest falsely reports success after a failed run")
            if expected_status == "CANCELLED" and manifest.get("status") != "CANCELLED":
                raise AssertionError("cancelled API status and native manifest disagree")
            if expected_status in {"CANCELLED", "ENGINE_ERROR", "TIMEOUT", "RESOURCE_LIMIT"}:
                hashes = manifest.get("rawFilesSha256", {})
                for name, digest in hashes.items():
                    path = manifest_path.parent / name
                    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                        raise AssertionError(f"negative run raw evidence hash mismatch: {name}")
        wait_deadline = time.monotonic() + 10
        while time.monotonic() < wait_deadline and run_id in self.state.workers:
            time.sleep(0.03)
        if run_id in self.state.workers:
            raise AssertionError(f"worker leaked after terminal run {run_id}")
        pgid_file = run_root / "engine-process-group"
        if pgid_file.exists():
            raise AssertionError(f"engine process group record leaked after run {run_id}")
        file_bytes = resource_bytes_for_run(run_root)
        if expected_status in {SUCCESS, "ENGINE_TESTED", "SCENARIO_VERIFIED"} \
                and file_bytes > self.state.MAX_RUN_BYTES:
            raise AssertionError(f"run {run_id} exceeded the configured per-run storage limit")
        final_time = None
        events = None
        if live:
            observation = live.get("observation") or {}
            try:
                final_time = float(observation.get("simTimeSeconds"))
                events = int(observation.get("executedEvents"))
            except (TypeError, ValueError):
                final_time = events = None
        else:
            run_log = manifest_path.parent / "run.log"
            log = run_log.read_text(encoding="utf-8", errors="replace") if run_log.is_file() else ""
            matches = re.findall(r"Simulation time limit reached -- at t=([^,\s]+), event #(\d+)", log)
            if matches:
                final_time = float(matches[-1][0].removesuffix("s"))
                events = int(matches[-1][1])
        assertions = manifest.get("assertions", [])
        report = {
            "runId": run_id, "status": terminal["status"],
            "runKind": self.run_kinds[run_id],
            "nativeManifestStatus": manifest.get("status"),
            "documentId": self.document_ids.get(run_id),
            "seed": manifest.get("seed"), "commitSha": manifest.get("commitSha"),
            "manifestSha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "manifestPublishedByApi": bool(terminal.get("manifestPath") or run.get("manifestPath")),
            "quotaWithheldNativeManifest": quota_withheld,
            "rawFileCount": len(manifest.get("rawFilesSha256", {})),
            "rawEvidenceBytes": sum((manifest_path.parent / name).stat().st_size
                                    for name in manifest.get("rawFilesSha256", {})
                                    if (manifest_path.parent / name).is_file()),
            "assertionCount": len(assertions),
            "passedAssertionCount": sum(result.get("passed") is True for result in assertions),
            "positivePacketSamples": (manifest.get("vectorObservation") or {}).get("positivePacketSamples", 0),
            "simulatedTimeSeconds": final_time, "executedEvents": events,
            "runDirectoryBytes": file_bytes,
            "wallClockSeconds": round(time.monotonic() - self.run_started[run_id], 3),
            "replay": verified,
            "snapshotSha256": live.get("observation", {}).get("snapshotSha256") if live else None,
        }
        report["phase"] = self.sampler.current_phase
        with self.run_report_lock:
            self.runs.append(report)
            self.sampler.completed_run_reports += 1
        self.sampler.capture()
        return report

    def delete_completed_run_via_api(self, run_id: str) -> dict:
        """Use the authenticated product deletion route; never mutate AppState directly."""
        report = next((row for row in reversed(self.runs) if row.get("runId") == run_id), None)
        if report is None or report.get("status") != SUCCESS \
                or report.get("replay", {}).get("verified") is not True:
            raise AssertionError("only a completed independently replayed run may enter cleanup comparison")
        run_root = Path(self.state.runs[run_id]["runDirectory"])
        response = self.call(f"/api/runs/{run_id}/delete", {})
        if response != {"id": run_id, "deleted": True}:
            raise AssertionError(f"product deletion API returned an unexpected response: {response}")
        if run_id in self.state.runs or run_root.exists():
            raise AssertionError("product deletion acknowledged before removing the run and its evidence")
        row = {
            "runId": run_id, "statusBeforeDelete": report["status"],
            "manifestSha256BeforeDelete": report["manifestSha256"],
            "replayVerifiedBeforeDelete": report["replay"]["verified"],
            "runDirectoryBytesBeforeDelete": report["runDirectoryBytes"],
            "deletedViaAuthenticatedProductApi": True,
            "runHistoryCountAfterDelete": len(self.state.runs),
        }
        self.deleted_runs.append(row)
        self.sampler.checkpoint("after-product-api-delete-" + str(len(self.deleted_runs)),
                                force_disk=(len(self.deleted_runs) % 10 == 0))
        return row

    def verify_cancelled_journal(self, run_id: str) -> dict:
        run = self.state.runs[run_id]
        manifest_path = Path(run["manifestPath"])
        manifest = json.loads(manifest_path.read_bytes())
        journal = manifest_path.parent / "native-control.tsv"
        raw = journal.read_bytes()
        if (len(raw) > MAX_JOURNAL or not raw.endswith(b"\n")
                or hashlib.sha256(raw).hexdigest() !=
                manifest.get("rawFilesSha256", {}).get(journal.name)):
            raise AssertionError("cancelled native live journal is incomplete or unbound by its hash")
        profile = run["liveProfile"]
        rows = [parse_snapshot(line + b"\n", profile) for line in raw.splitlines()]
        if (not rows or rows[-1]["state"] != "CANCELLED"
                or any(row["sequence"] > 256 for row in rows)):
            raise AssertionError("cancelled live journal has invalid run identity or final state")
        return {"sha256": hashlib.sha256(raw).hexdigest(),
                "observations": len(rows), "lastSequence": rows[-1]["sequence"]}

    def new_live(self, document: dict | None = None) -> tuple[dict, str, dict]:
        accepted, path = self.submit(document or ppp_direct_document(), ppp_expectations(), interactive=True)
        assert path
        live = self.wait_live(path, lambda row: row["state"] == "PAUSED")
        if live.get("runId") != accepted["id"] or live.get("networkInspection") != "OBSERVED":
            raise AssertionError(f"initial live snapshot mismatch: {live}")
        binding = self.state.runs[accepted["id"]]["liveProfile"]["binding"]
        if not binding.startswith("v1:" + accepted["id"] + ":"):
            raise AssertionError("snapshot binding was reused across run IDs")
        return accepted, path, live

    def command(self, accepted: dict, path: str, live: dict, verb: str,
                *, token: str | None = None, expected: int = 202) -> int:
        result = self.call(path, {"command": verb, "sequence": live["observation"]["sequence"],
                                  "controlToken": token or accepted["controlToken"]}, status=expected)
        return result.get("acceptedSequence", -1)

    def acknowledged(self, accepted: dict, path: str, live: dict, verb: str,
                     *, token: str | None = None) -> dict:
        sequence = self.command(accepted, path, live, verb, token=token)
        updated = self.wait_live(path, lambda row: not row.get("pending") and row.get("observation", {}).get("sequence") == sequence)
        if updated.get("observation", {}).get("sequence") != sequence:
            raise AssertionError(f"command {verb} was not acknowledged: {updated}")
        return updated

    def disconnecting_stop(self, path: str, accepted: dict, live: dict) -> None:
        body = json.dumps({"command": "stop", "sequence": live["observation"]["sequence"],
                           "controlToken": accepted["controlToken"]}).encode()
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        connection.putrequest("POST", path)
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Origin", self.origin)
        connection.putheader("X-Sim-CSRF", "native-soak-csrf")
        connection.putheader("X-Sim-Access-Key", "native-soak-key")
        connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        connection.close()
        self.negative.append({"case": "client-disconnected-after-stop-submit",
                              "runId": accepted["id"], "requestBytesSent": len(body)})

    def batch_cases(self, amount: int, *, delete_after_replay: bool = False,
                    window_prefix: str = "batch-after") -> None:
        builders = (ppp_direct_document, ethernet_ppp_document, ethernet_hub_document)
        for index in range(amount):
            document = builders[index % len(builders)]()
            document["simulation"]["seed"] = index + 1
            accepted, _ = self.submit(document, ppp_expectations())
            self.record_run(accepted["id"])
            self.phase_counts["batch"] += 1
            if delete_after_replay:
                self.delete_completed_run_via_api(accepted["id"])
            if (index + 1) % 10 == 0:
                self.sampler.checkpoint(f"{window_prefix}-{index + 1}-runs", force_disk=True)

    def long_scenario(self, sim_seconds: int) -> dict:
        document = ethernet_ppp_document()
        document["id"] = "native-soak-long-ethernet-ppp"
        document["simulation"]["simTimeLimit"] = f"{sim_seconds}s"
        probe = next(fact for fact in document["facts"] if fact["kind"] == "network.traffic.icmp")
        probe["data"]["stopTime"] = f"{sim_seconds - 1}s"
        expectations = ppp_expectations()
        expectations["assertions"] = [
            item for item in expectations["assertions"]
            if item["scalar"] != "ping loss rate (%)"
        ]
        for item in expectations["assertions"]:
            item["operator"], item["value"] = ">=", 200
        accepted, _ = self.submit(document, expectations)
        report = self.record_run(accepted["id"])
        if (report["simulatedTimeSeconds"] != sim_seconds or report["executedEvents"] is None
                or report["executedEvents"] < 1000 or report["passedAssertionCount"] < 2):
            raise AssertionError(f"long run did not meet event and traffic evidence: {report}")
        self.negative.append({"case": "long-native-simulation",
                              "runId": report["runId"],
                              "simulatedSeconds": report["simulatedTimeSeconds"],
                              "wallClockSeconds": report["wallClockSeconds"],
                              "executedEvents": report["executedEvents"],
                              "passedTrafficAssertions": report["passedAssertionCount"]})
        return report

    def repeated_live(self, amount: int) -> None:
        for index in range(amount):
            doc = ppp_direct_document() if index % 2 == 0 else ethernet_ppp_document()
            doc["simulation"]["seed"] = 1001 + index
            accepted, path, initial = self.new_live(doc)
            before = initial["observation"]
            stepped = self.acknowledged(accepted, path, initial, "step")
            if int(stepped["observation"]["executedEvents"]) != int(before["executedEvents"]) + 1:
                raise AssertionError("native step did not execute exactly one event")
            inspected = self.acknowledged(accepted, path, stepped, "inspect")
            if inspected["observation"]["executedEvents"] != stepped["observation"]["executedEvents"]:
                raise AssertionError("inspect advanced the native event queue")
            time.sleep(0.06)
            stable = self.call(path)
            if stable["observation"] != inspected["observation"]:
                raise AssertionError("native events advanced during confirmed pause")
            if index % 5 == 1:
                # Exercise a stop at the confirmed pause boundary as well as
                # the active stop and disconnected-client cases below.
                self.command(accepted, path, inspected, "stop")
                ended = self.wait_live(path, lambda row: row["state"] == "CANCELLED")
                self.record_run(accepted["id"], expected_status="CANCELLED",
                                replay=False, live=ended)
                journal = self.verify_cancelled_journal(accepted["id"])
                self.negative.append({"case": "paused-session-stop", "runId": accepted["id"],
                                      **journal})
            elif index % 5 == 0:
                resumed = self.acknowledged(accepted, path, inspected, "resume")
                if resumed["state"] != "RUNNING":
                    raise AssertionError("resume did not continue the original engine instance")
                self.disconnecting_stop(path, accepted, resumed)
                ended = self.wait_live(path, lambda row: row["state"] == "CANCELLED")
                self.record_run(accepted["id"], expected_status="CANCELLED", replay=False, live=ended)
                journal = self.verify_cancelled_journal(accepted["id"])
                if ended["runId"] != accepted["id"]:
                    raise AssertionError("disconnected client run lost its run identity")
                self.negative.append({"case": "disconnected-client-journal", "runId": accepted["id"],
                                      **journal})
            else:
                resumed = self.acknowledged(accepted, path, inspected, "resume")
                if resumed["state"] != "RUNNING":
                    raise AssertionError("resume did not continue the original engine instance")
                ended = self.wait_live(path, lambda row: row["state"] == "COMPLETED")
                self.record_run(accepted["id"], live=ended)
            self.negative.append({"case": "live-session", "runId": accepted["id"],
                                  "outcome": ended["state"],
                                  "startSnapshotSha256": initial["observation"]["snapshotSha256"],
                                  "runBinding": self.state.runs[accepted["id"]]["liveProfile"]["binding"]})
            self.phase_counts["live"] += 1
            if (index + 1) % 10 == 0:
                self.sampler.checkpoint(f"live-after-{index + 1}-sessions", force_disk=True)

    def concurrent_groups(self, amount: int) -> None:
        for group in range(amount):
            pair = []
            for offset in range(2):
                document = ethernet_ppp_document() if offset else ppp_direct_document()
                # The ICMP adapter schedules PingApp events only until its
                # typed stopTime; raising simTimeLimit alone still lets the
                # native event queue drain at the fixture's original 5s
                # stopTime. Keep both horizons aligned so this tests live
                # concurrency and stop isolation, not natural completion.
                document = extend_concurrent_fixture_horizon(
                    document, seconds=CONCURRENT_CONTROL_HORIZON_SECONDS)
                document["simulation"]["seed"] = 2000 + group * 2 + offset
                accepted, path, initial = self.new_live(document)
                pair.append((accepted, path, initial))
            left, right = pair
            a, b = left[0], right[0]
            if (a["id"] == b["id"] or a["runDirectory"] == b["runDirectory"]
                    or a["controlToken"] == b["controlToken"]):
                raise AssertionError("concurrent run isolation identities collided")
            first_group = native_process_group(Path(a["runDirectory"]))
            second_group = native_process_group(Path(b["runDirectory"]))
            if first_group == second_group:
                raise AssertionError("concurrent native engine process groups were shared")
            if self.state._active_run_count() != 2:
                raise AssertionError("the pair did not overlap at the product's active-run limit")
            self.command(left[0], left[1], left[2], "step", token=right[0]["controlToken"], expected=404)
            stepped_left = self.acknowledged(*left, "step")
            stepped_right = self.acknowledged(*right, "step")
            inspected_left = self.acknowledged(left[0], left[1], stepped_left, "inspect")
            inspected_right = self.acknowledged(right[0], right[1], stepped_right, "inspect")
            if inspected_left["observation"]["snapshotSha256"] == inspected_right["observation"]["snapshotSha256"]:
                raise AssertionError("concurrent runs reused a native snapshot")
            resumed_left = self.acknowledged(left[0], left[1], inspected_left, "resume")
            resumed_right = self.acknowledged(right[0], right[1], inspected_right, "resume")
            self.command(left[0], left[1], resumed_left, "stop")
            self.command(right[0], right[1], resumed_right, "stop")
            ended_left = self.wait_live(left[1], lambda row: row["state"] == "CANCELLED")
            ended_right = self.wait_live(right[1], lambda row: row["state"] == "CANCELLED")
            if ended_left["runId"] != a["id"] or ended_right["runId"] != b["id"]:
                raise AssertionError("run status crossed a concurrent run ID")
            self.record_run(a["id"], expected_status="CANCELLED", replay=False, live=ended_left)
            self.record_run(b["id"], expected_status="CANCELLED", replay=False, live=ended_right)
            journal_left = self.verify_cancelled_journal(a["id"])
            journal_right = self.verify_cancelled_journal(b["id"])
            start_hashes = [left[2]["observation"]["snapshotSha256"],
                            right[2]["observation"]["snapshotSha256"]]
            if start_hashes[0] == start_hashes[1]:
                raise AssertionError("concurrent runs shared their starting native snapshot")
            self.negative.append({"case": "concurrent-group", "group": group + 1,
                                  "runIds": [a["id"], b["id"]],
                                  "snapshotSha256": start_hashes,
                                  "journalSha256": [journal_left["sha256"], journal_right["sha256"]],
                                  "runDirectories": [a["runDirectory"], b["runDirectory"]],
                                  "nativeProcessGroups": [first_group, second_group],
                                  "workDirectoriesDistinct": True, "tokensDistinct": True})
            self.phase_counts["concurrentGroups"] += 1
            if (group + 1) % 5 == 0:
                self.sampler.checkpoint(f"concurrency-after-{group + 1}-groups",
                                        force_disk=True)

    def quota_test(self) -> None:
        normal_limit = self.state.MAX_RUN_BYTES
        baseline_document = ppp_direct_document()
        # Derive a rejecting test cap from a completed native run's measured
        # retained bytes, so it remains meaningful as logs evolve.
        sample_run = next(row for row in self.runs if row["documentId"] == baseline_document["id"])
        cap = max(1, sample_run["runDirectoryBytes"] // 2)
        self.state.MAX_RUN_BYTES = cap
        try:
            accepted, _ = self.submit(baseline_document, ppp_expectations())
            result = self.record_run(accepted["id"], expected_status="RESOURCE_LIMIT", replay=False)
            self.negative.append({"case": "native-storage-quota", "runId": accepted["id"],
                                  "derivedTestCapBytes": cap,
                                  "measuredSuccessfulRunBytes": sample_run["runDirectoryBytes"],
                                  "status": result["status"]})
        finally:
            self.state.MAX_RUN_BYTES = normal_limit
        accepted, _ = self.submit(ppp_direct_document(), ppp_expectations())
        self.record_run(accepted["id"])

    def corrupt_manifest_test(self) -> None:
        source_run = next(row for row in reversed(self.runs) if row["status"] == SUCCESS)
        run_id = source_run["runId"]
        record = self.state.runs[run_id]
        manifest_path = Path(record["manifestPath"])
        original = manifest_path.read_bytes()
        try:
            manifest_path.write_bytes(original[:max(1, len(original) // 3)])
            rejected = self.call(f"/api/runs/{run_id}/observations", status=409)
            if rejected.get("error", {}).get("code") != "EVIDENCE_UNAVAILABLE":
                raise AssertionError("corrupt manifest rejection did not fail closed as unavailable evidence")
            try:
                verify_evidence(manifest_path, ENGINE_INVENTORY, self.engine)
            except (EvidenceVerificationError, OSError, ValueError):
                pass
            else:
                raise AssertionError("independent replay accepted an incomplete manifest")
        finally:
            manifest_path.write_bytes(original)
        verify_evidence(manifest_path, ENGINE_INVENTORY, self.engine)
        self.negative.append({"case": "truncated-manifest-rejected-and-restored",
                              "runId": run_id,
                              "httpStatus": 409,
                              "apiErrorCode": "EVIDENCE_UNAVAILABLE",
                              "originalManifestSha256": hashlib.sha256(original).hexdigest()})

    def terminated_engine_test(self) -> None:
        accepted, path, _ = self.new_live()
        run_root = Path(accepted["runDirectory"])
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not (run_root / "engine-process-group").is_file():
            time.sleep(0.02)
        try:
            pgid = int((run_root / "engine-process-group").read_text().strip())
        except (OSError, ValueError) as error:
            raise AssertionError("native process group was not recorded") from error
        os.killpg(pgid, signal.SIGKILL)
        terminal = self.wait_run(accepted["id"])
        if terminal["status"] in {SUCCESS, "ENGINE_TESTED", "SCENARIO_VERIFIED"}:
            raise AssertionError("killed native process was reported as successful")
        last_snapshot = self.call(path)
        result = self.record_run(accepted["id"], expected_status=terminal["status"],
                                 replay=False, live=last_snapshot)
        self.negative.append({"case": "native-process-killed", "runId": accepted["id"],
                              "status": result["status"]})
        accepted, _ = self.submit(ppp_direct_document(), ppp_expectations())
        self.record_run(accepted["id"])

    def timeout_test(self) -> None:
        original = self.state.LIVE_TIMEOUT_SECONDS
        self.state.LIVE_TIMEOUT_SECONDS = 3
        try:
            accepted, path, _ = self.new_live()
            terminal = self.wait_run(accepted["id"], timeout=15)
            if terminal["status"] != "TIMEOUT":
                raise AssertionError(f"paused live timeout was not enforced: {terminal}")
            last_snapshot = self.call(path)
            self.record_run(accepted["id"], expected_status="TIMEOUT", replay=False,
                            live=last_snapshot)
            self.negative.append({"case": "paused-live-timeout", "runId": accepted["id"],
                                  "status": terminal["status"], "timeoutSeconds": 3})
        finally:
            self.state.LIVE_TIMEOUT_SECONDS = original
        accepted, _ = self.submit(ppp_direct_document(), ppp_expectations())
        self.record_run(accepted["id"])

    def lost_channel_test(self) -> None:
        accepted, path, _ = self.new_live()
        live_dir = Path(accepted["runDirectory"]) / "live"
        live_dir.rename(live_dir.with_name("lost-live"))
        terminal = self.wait_run(accepted["id"], timeout=30)
        if terminal["status"] != "ENGINE_ERROR":
            raise AssertionError(f"lost native control channel was misreported: {terminal}")
        report = self.record_run(accepted["id"], expected_status="ENGINE_ERROR", replay=False)
        self.negative.append({"case": "lost-live-control-channel", "runId": accepted["id"],
                              "status": report["status"]})
        accepted, _ = self.submit(ppp_direct_document(), ppp_expectations())
        self.record_run(accepted["id"])

    def restart_test(self) -> dict:
        data_root = self.output / "restart-recovery" / "data"
        ready = self.output / "restart-recovery" / "ready.json"
        worker_log = self.output / "restart-recovery" / "worker.log"
        data_root.parent.mkdir(parents=True, exist_ok=True)
        with worker_log.open("wb") as stream:
            child = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()), "--server-worker",
                 "--engine-root", str(self.engine), "--data-root", str(data_root),
                 "--ready-file", str(ready),
                 "--output", str(ready.parent / "worker-output")],
                cwd=ROOT, stdin=subprocess.DEVNULL, stdout=stream,
                stderr=subprocess.STDOUT, start_new_session=True,
            )
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and not ready.is_file():
                if child.poll() is not None:
                    raise AssertionError(f"restart fixture server died: {worker_log.read_text(errors='replace')}")
                time.sleep(0.05)
            if not ready.is_file():
                raise TimeoutError("restart fixture server did not start")
            server_info = json.loads(ready.read_bytes())
            origin = f"http://127.0.0.1:{server_info['port']}"
            accepted, path = self.submit(ppp_direct_document(), ppp_expectations(),
                                         interactive=True, origin=origin)
            assert path
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                live = self.call(path, origin=origin)
                if live["state"] == "PAUSED":
                    break
                time.sleep(0.05)
            else:
                raise TimeoutError("restart fixture run did not pause")
            child.send_signal(signal.SIGKILL)
            child.wait(timeout=10)
            recovered = AppState(self.engine, data_root, "native-soak-key", "native-soak-csrf")
            try:
                record = recovered.get_run(accepted["id"])
                if record["status"] != "INTERRUPTED":
                    raise AssertionError(f"startup recovery misreported interrupted run: {record}")
                run_root = Path(record["runDirectory"])
                group_path = run_root / "engine-process-group"
                if group_path.exists():
                    try:
                        old_group = int(group_path.read_text(encoding="ascii").strip())
                    except (OSError, ValueError):
                        old_group = -1
                    if old_group > 1 and recovered._owned_sim_process_group(old_group, run_root=run_root):
                        raise AssertionError("restart recovery left an owned native process running")
                self.runs.append({
                    "runId": accepted["id"], "status": "INTERRUPTED", "runKind": "live",
                    "nativeManifestStatus": None, "documentId": self.document_ids[accepted["id"]],
                    "seed": ppp_direct_document()["simulation"]["seed"],
                    "commitSha": self.head, "manifestSha256": None,
                    "rawFileCount": 0, "rawEvidenceBytes": 0,
                    "assertionCount": 0, "passedAssertionCount": 0,
                    "positivePacketSamples": 0,
                    "simulatedTimeSeconds": float(live["observation"]["simTimeSeconds"]),
                    "executedEvents": int(live["observation"]["executedEvents"]),
                    "snapshotSha256": live["observation"]["snapshotSha256"],
                    "runDirectoryBytes": resource_bytes_for_run(run_root),
                    "wallClockSeconds": round(time.monotonic() - self.run_started[accepted["id"]], 3),
                    "replay": None,
                })
                recovered_server = SimHTTPServer(("127.0.0.1", 0), recovered)
                recovered_thread = threading.Thread(target=recovered_server.serve_forever)
                recovered_thread.start()
                origin2 = f"http://127.0.0.1:{recovered_server.server_port}"
                # Resume normal work on the recovered app instance.
                self.state_box[0] = recovered
                prior_state = self.state
                self.server.shutdown()
                self.server.server_close()
                self.server_thread.join()
                prior_state.shutdown()
                self.state = recovered
                self.server = recovered_server
                self.server_thread = recovered_thread
                self.origin = origin2
                accepted2, _ = self.submit(ppp_direct_document(), ppp_expectations())
                good = self.record_run(accepted2["id"])
                result = {"case": "service-killed-and-restarted", "interruptedRunId": accepted["id"],
                          "recoveredStatus": record["status"],
                          "newRunId": accepted2["id"], "newRunStatus": good["status"],
                          "engineGroupReaped": True}
                self.negative.append(result)
                return result
            finally:
                recovered.shutdown()
                if 'recovered_server' in locals():
                    recovered_server.shutdown()
                    recovered_server.server_close()
                    recovered_thread.join()
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)

    def runtime_environment(self) -> dict:
        def read_limit(path: str) -> str | None:
            try:
                return Path(path).read_text(encoding="ascii").strip()
            except OSError:
                return None

        return {
            "platform": platform.platform(), "system": platform.system(),
            "release": platform.release(), "machine": platform.machine(),
            "pythonVersion": platform.python_version(), "pythonImplementation": platform.python_implementation(),
            "cpuCount": os.cpu_count(), "pageSizeBytes": os.sysconf("SC_PAGE_SIZE"),
            "cgroupMemoryMaxBytes": read_limit("/sys/fs/cgroup/memory.max"),
            "cgroupMemoryCurrentBytes": read_limit("/sys/fs/cgroup/memory.current"),
        }

    def memory_trace_summary(self) -> dict:
        if not tracemalloc.is_tracing():
            return {"enabled": False, "interpretation": "tracemalloc was not enabled"}
        current, peak = tracemalloc.get_traced_memory()
        final_snapshot = tracemalloc.take_snapshot()
        baseline = self.trace_start_snapshot
        top = []
        if baseline is not None:
            for stat in final_snapshot.compare_to(baseline, "lineno")[:30]:
                frame = stat.traceback[0]
                top.append({"file": frame.filename, "line": frame.lineno,
                            "sizeDeltaBytes": stat.size_diff, "countDelta": stat.count_diff})
        result = {
            "enabled": True, "currentTracedBytes": current, "peakTracedBytes": peak,
            "tracedBytesAtApplicationConstruction": self.trace_start_current,
            "currentDeltaBytes": current - (self.trace_start_current or 0),
            "topRetainedAllocationSiteDeltas": top,
            "interpretation": (
                "Python allocations only; tracemalloc does not account for native allocations, "
                "allocator fragmentation, or all process RSS."
            ),
        }
        del final_snapshot
        self.trace_start_snapshot = None
        return result

    def run_cleanup_control(self, amount: int = 30) -> dict:
        """Matched batch workload that deletes each completed run through the product API."""
        self.sampler.start()
        self.sampler.set_phase("cleanup", mark="cleanup-start")
        started = time.monotonic()
        self.batch_cases(amount, delete_after_replay=True, window_prefix="cleanup-after")
        elapsed = time.monotonic() - started
        self.sampler.checkpoint("cleanup-workload-end", force_disk=True)
        if self.idle_seconds:
            self.sampler.set_phase("idle", mark="idle-start")
            time.sleep(self.idle_seconds)
            self.sampler.checkpoint("idle-end", force_disk=True)
        self.sampler.close(phase_mark="final")
        trace = self.memory_trace_summary()
        final_resources = self.sampler.samples[-1]
        if self.state.runs or any(self.state.runs_root.iterdir()):
            raise AssertionError("cleanup comparison retained product run history or evidence")
        if self.state.workers or final_resources["activeNativeProcessGroups"] \
                or final_resources["activeNativeProcesses"] or final_resources["activeRuns"]:
            raise AssertionError(f"cleanup comparison left active resources: {final_resources}")
        replayed = sum(row["status"] == SUCCESS and row.get("replay", {}).get("verified") is True
                       for row in self.runs)
        if (self.phase_counts["batch"] != amount or len(self.deleted_runs) != amount
                or replayed != amount):
            raise AssertionError("cleanup comparison did not replay and delete every matched run")
        return {
            "schemaVersion": 1, "control": "retained-history-vs-authenticated-delete",
            "profile": "cleanup-comparison", "status": "PASS", "commitSha": self.head,
            "sourceTreeClean": True, "engine": self.state.engine_info(),
            "runtimeEnvironment": self.runtime_environment(),
            "startedAt": self.started_at, "finishedAt": utc_now(),
            "wallClockSeconds": round(time.monotonic() - self.started, 3),
            "requestedCounts": {"matchedBatchRuns": amount, "idleSeconds": self.idle_seconds},
            "actualCounts": {"batchRuns": self.phase_counts["batch"],
                             "uniqueRunIds": len({row["runId"] for row in self.runs}),
                             "successfullyReplayedRuns": replayed,
                             "deletedViaProductApi": len(self.deleted_runs),
                             "runHistoryRemaining": len(self.state.runs),
                             "runEvidenceBytesRemaining": final_resources.get("retainedRunEvidenceBytes")},
            "phaseWallClockSeconds": {"batchCleanupComparison": round(elapsed, 3)},
            "resources": self.sampler.summary(), "phaseMetrics": self.sampler.phase_summary(),
            "phaseMarkers": self.sampler.phase_markers,
            "runWindowGrowth": self.sampler.run_window_growth(),
            "idleMetrics": self.sampler.idle_summary(),
            "memoryTrace": trace, "resourceSamples": self.sampler.samples,
            "deletedRuns": self.deleted_runs, "runs": self.runs,
        }

    def run(self) -> dict:
        self.sampler.start()
        self.sampler.set_phase("batch", mark="batch-start")
        batch_started = time.monotonic()
        self.batch_cases(self.plan["batch"])
        batch_wall = time.monotonic() - batch_started
        self.sampler.checkpoint("batch-end", force_disk=True)
        self.sampler.set_phase("long-simulation", mark="long-simulation-start")
        long_report = self.long_scenario(self.plan["simulatedSeconds"])
        self.sampler.checkpoint("long-simulation-end", force_disk=True)
        self.sampler.set_phase("live", mark="live-start")
        live_started = time.monotonic()
        self.repeated_live(self.plan["live"])
        live_wall = time.monotonic() - live_started
        self.sampler.checkpoint("live-end", force_disk=True)
        self.sampler.set_phase("concurrency", mark="concurrency-start")
        concurrent_started = time.monotonic()
        self.concurrent_groups(self.plan["concurrentGroups"])
        concurrent_wall = time.monotonic() - concurrent_started
        self.sampler.checkpoint("concurrency-end", force_disk=True)
        self.sampler.set_phase("negative-recovery", mark="negative-recovery-start")
        recovery_started = time.monotonic()
        self.quota_test()
        self.corrupt_manifest_test()
        self.terminated_engine_test()
        self.timeout_test()
        self.lost_channel_test()
        self.restart_test()
        recovery_wall = time.monotonic() - recovery_started
        self.sampler.checkpoint("negative-recovery-end", force_disk=True)
        if self.idle_seconds:
            self.sampler.set_phase("idle", mark="idle-start")
            time.sleep(self.idle_seconds)
            self.sampler.checkpoint("idle-end", force_disk=True)
        self.sampler.close(phase_mark="final")
        trace = self.memory_trace_summary()
        final_resources = self.sampler.samples[-1]
        if final_resources["activeRuns"] or final_resources["activeNativeProcessGroups"] \
                or final_resources["activeNativeProcesses"]:
            raise AssertionError(f"native processes remained after soak: {final_resources}")
        if self.state.workers:
            raise AssertionError(f"application workers remained after soak: {list(self.state.workers)}")
        unique_ids = [row["runId"] for row in self.runs]
        if len(unique_ids) != len(set(unique_ids)):
            raise AssertionError("run IDs were reused during soak")
        snapshots = [item.get("startSnapshotSha256") for item in self.negative
                     if item.get("case") == "live-session"]
        snapshots.extend(value for item in self.negative if item.get("case") == "concurrent-group"
                         for value in item.get("snapshotSha256", []))
        if len(snapshots) != len(set(snapshots)):
            raise AssertionError("live snapshots were reused across sessions")
        events = [row["executedEvents"] for row in self.runs if row.get("executedEvents") is not None]
        simulated_times = [row["simulatedTimeSeconds"] for row in self.runs
                           if row.get("simulatedTimeSeconds") is not None]
        report = {
            "schemaVersion": 1, "profile": self.profile_name, "status": "PASS",
            "commitSha": self.head, "sourceTreeClean": True,
            "engine": self.state.engine_info(), "startedAt": self.started_at,
            "runtimeEnvironment": self.runtime_environment(),
            "finishedAt": utc_now(), "wallClockSeconds": round(time.monotonic() - self.started, 3),
            "requestedCounts": self.plan,
            "actualCounts": {
                "batchRuns": self.phase_counts["batch"], "liveSessions": self.phase_counts["live"],
                "concurrentGroups": self.phase_counts["concurrentGroups"],
                "concurrentRuns": self.phase_counts["concurrentGroups"] * 2,
                "totalRunRecords": len(self.runs), "uniqueRunIds": len(set(unique_ids)),
                "successfullyReplayedRuns": sum(
                    row["status"] == SUCCESS and row.get("replay", {}).get("verified") is True
                    for row in self.runs
                ),
                "trafficAssertions": sum(row["assertionCount"] for row in self.runs),
                "passingTrafficAssertions": sum(row["passedAssertionCount"] for row in self.runs),
                "positivePacketSamples": sum(row["positivePacketSamples"] for row in self.runs),
                "observedNativeEvents": sum(events),
                "observedSimulatedSecondsAcrossRuns": round(sum(simulated_times), 6),
                "longScenarioEvents": long_report["executedEvents"],
                "longScenarioSimulatedSeconds": long_report["simulatedTimeSeconds"],
            },
            "phaseWallClockSeconds": {"batchRuns": round(batch_wall, 3),
                                       "liveSessions": round(live_wall, 3),
                                       "concurrency": round(concurrent_wall, 3),
                                       "negativeRecovery": round(recovery_wall, 3)},
            "resources": self.sampler.summary(),
            "phaseMetrics": self.sampler.phase_summary(),
            "phaseMarkers": self.sampler.phase_markers,
            "runWindowGrowth": self.sampler.run_window_growth(),
            "idleMetrics": self.sampler.idle_summary(),
            "memoryTrace": trace,
            "cleanupControl": {"status": "NOT_RUN",
                               "reason": "Matched cleanup control is a separate run using the product delete API."},
            "resourceSamples": self.sampler.samples,
            "negativeAndRecoveryTests": [row for row in self.negative
                                         if row.get("case") not in {
                                             "live-session", "concurrent-group",
                                             "long-native-simulation",
                                         }],
            "stabilityChecks": [row for row in self.negative
                                if row.get("case") in {
                                    "live-session", "concurrent-group",
                                    "long-native-simulation",
                                }],
            "runs": self.runs,
        }
        return report

    def close(self) -> None:
        self.sampler.close()
        self.state.shutdown()
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join()


def worker_server(engine: Path, data_root: Path, ready: Path) -> None:
    state = AppState(engine.resolve(), data_root.resolve(), "native-soak-key", "native-soak-csrf")
    server = SimHTTPServer(("127.0.0.1", 0), state)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    temporary = ready.with_suffix(".tmp")
    temporary.write_text(json.dumps({"port": server.server_port}), encoding="utf-8")
    os.replace(temporary, ready)
    thread.join()
    state.shutdown()
    server.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", choices=sorted(PROFILES), default="ci")
    parser.add_argument("--control", choices=("cleanup",),
                        help="run matched batch workload, replay, then delete each run via product API")
    parser.add_argument("--idle-seconds", type=int,
                        help="measure idle RSS/FD slope after workload (defaults to 60 for extended and cleanup)")
    parser.add_argument("--trace-memory", action="store_true",
                        help="trace Python allocation peaks and retained allocation sites")
    parser.add_argument("--server-worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--data-root", type=Path)
    parser.add_argument("--ready-file", type=Path)
    args = parser.parse_args()
    if args.server_worker:
        if args.data_root is None or args.ready_file is None:
            parser.error("restart server worker requires its data and ready paths")
        worker_server(args.engine_root, args.data_root, args.ready_file)
        return 0
    if args.idle_seconds is not None and args.idle_seconds < 0:
        parser.error("--idle-seconds must be non-negative")
    idle_seconds = args.idle_seconds
    if idle_seconds is None:
        idle_seconds = 60 if args.profile == "extended" or args.control else 0
    if args.trace_memory or args.profile == "extended" or args.control:
        tracemalloc.start(5)
    soak = Soak(args.engine_root, args.output, args.profile, idle_seconds=idle_seconds)
    report_path = soak.output / "soak-report.json"
    try:
        report = (soak.run_cleanup_control()
                  if args.control == "cleanup" else soak.run())
        hashes = write_soak_report(report, report_path)
        print(json.dumps({"status": report["status"], "commitSha": report["commitSha"],
                          "wallClockSeconds": report["wallClockSeconds"],
                          "engine": report["engine"], "actualCounts": report["actualCounts"],
                          "phaseWallClockSeconds": report["phaseWallClockSeconds"],
                          "resources": report["resources"], "phaseMetrics": report["phaseMetrics"],
                          "idleMetrics": report["idleMetrics"], "memoryTrace": report["memoryTrace"],
                          "hashes": hashes, "report": str(report_path)}))
        return 0
    except BaseException as error:
        soak.sampler.close(phase_mark="partial")
        partial = {"schemaVersion": 1, "profile": soak.profile_name, "status": "FAIL",
                   "commitSha": soak.head, "error": repr(error),
                   "runs": soak.runs, "negativeAndRecoveryTests": soak.negative,
                   "resources": soak.sampler.summary(),
                   "runtimeEnvironment": soak.runtime_environment(),
                   "phaseMetrics": soak.sampler.phase_summary(),
                   "phaseMarkers": soak.sampler.phase_markers,
                   "runWindowGrowth": soak.sampler.run_window_growth(),
                   "idleMetrics": soak.sampler.idle_summary(),
                   "memoryTrace": soak.memory_trace_summary(),
                   "resourceSamples": soak.sampler.samples}
        write_soak_report(partial, report_path)
        raise
    finally:
        soak.close()


if __name__ == "__main__":
    raise SystemExit(main())
