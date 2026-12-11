"""Local Chrome application service for Sim.

The web process owns projects, validation, imports and OMNeT++ process control.
It has no network protocol simulator: every run is delegated to the real
version-pinned OMNeT++/INET runner.
"""

from __future__ import annotations

import argparse
import base64
import copy
import errno
import fcntl
import hashlib
import html
import json
import math
import os
import re
import resource
import shutil
import secrets
import shlex
import signal
import stat
import subprocess
import tarfile
import tempfile
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from contextlib import contextmanager
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .compiler import compile_document
from .projects import ProjectStoreMixin, ID_RE, _project_layout, _document_device_ids
from .import_service import apply_import
from .icmp_probes import prepare_icmp_probe
from .kernel_cable_hops import parse_declared_kernel_hops, MAX_KERNEL_ELOG_BYTES
from .pcap_icmp import unique_echo_header_candidates, compare_declared_cable_icmp_echo_capture_bytes
from .pcap_arp import unique_arp_header_candidates
from .dhcp_capture_analysis import decode_dhcp_pcap_upload, analyze_dhcp_pcap
from .verified_isolated_probe import validate_isolated_probe_source
from .pcap import (verify_pcap_capture_set, compare_two_ethernet_arp_capture_points,
                   compare_declared_cable_arp_capture_bytes, select_exact_pcap_probe_source)
from .evidence_io import read_bounded_regular_bytes
from .sca import MAX_SCA_BYTES
from .link_fault_probes import prepare_link_fault_probe
from .observed_timeline import observed_packet_vectors, MAX_TIMELINE_VECTOR_BYTES
from .verified_icmp_reply import summarize_verified_ping_app
from .verified_arp_observation import summarize_verified_arp_counters
from .semantic import migrate_v1_to_v2, engine_binding_readiness
from .semantic_v3 import migrate_v1_to_v3, migrate_v2_to_v3
from .model_binding import executable_ned_types_for_document
from .domain import DocumentError, validate_document
from .importers import ImportError as DocumentImportError, decode_upload, inspect_document
from .assess import validate_expectations
from tools.verify_evidence import EvidenceVerificationError, verify_evidence
from .processes import terminate_group_id, terminate_process_group
from .ui_lifecycle import BrowserTabLeases
from .repair import validate_repair_candidate
from .binding_registry import describe_binding_contracts, describe_graph_capabilities
from .json_contract import loads_strict
from .runner_protocol import (
    ASSERTION_FAILURE_STATUSES,
    MAX_CONTROL_BYTES,
    RUN_STATUSES,
    SUCCESS_STATUSES,
    parse_runner_control,
    read_published_manifest,
)
from .engine_artifacts import engine_hash_is_pinned


ROOT = Path(__file__).resolve().parents[1]
INVENTORY_PATH = ROOT / "capabilities" / "inet-4.7.0.json"
SCENARIOS_PATH = ROOT / "capabilities" / "scenarios.json"
SCENARIO_INDEX = json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))
# The import API carries files as base64 within one JSON request. Allow the
# encoded form of its 16 MiB combined raw-file limit plus normal JSON overhead.
MAX_JSON_BYTES = 24 * 1024 * 1024

DEVICE_PROFILES = json.loads((ROOT / "capabilities/device_profiles.json").read_text(encoding="utf-8"))["profiles"]
MODEL_PROFILES = {
    name: {"title": profile["title"], "gateSizes": profile["gates"], "parameters": profile["parameters"]}
    for name, profile in DEVICE_PROFILES.items()
}


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AppState(ProjectStoreMixin):
    ACTIVE_RUN_STATUSES = {"QUEUED", "PREPARING", "RUNNING"}
    TERMINAL_RUN_STATUSES = RUN_STATUSES
    MAX_ACTIVE_RUNS = 2
    MAX_TOTAL_RUNS = 500
    MAX_RUN_BYTES = 256 * 1024 * 1024
    MAX_RUN_METADATA_BYTES = 128 * 1024
    MAX_TOTAL_RUN_BYTES = 4 * 1024 * 1024 * 1024
    MAX_RUNNER_OUTPUT_BYTES = MAX_CONTROL_BYTES

    def __init__(self, engine_root: Path, data_root: Path, access_key: str, csrf_token: str):
        self.engine_root = engine_root.resolve()
        self.data_root = data_root.resolve()
        self.projects_root = self.data_root / "projects"
        self.runs_root = self.data_root / "runs"
        self.extensions_root = self.data_root / "extensions"
        self.data_root.mkdir(parents=True, exist_ok=True)
        for storage_root in (self.projects_root, self.runs_root, self.extensions_root):
            if storage_root.is_symlink():
                raise RuntimeError(f"application storage directory must not be a symlink: {storage_root.name}")
            storage_root.mkdir(parents=True, exist_ok=True)
        self.access_key = access_key
        self.csrf_token = csrf_token
        self.inventory = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
        self.scenarios = SCENARIO_INDEX["scenarios"]
        self.runs: dict[str, dict[str, Any]] = {}
        self.workers: dict[str, threading.Thread] = {}
        self.extensions: dict[str, Path] = {}
        self.lock = threading.RLock()
        self._run_operation_lock_guard = threading.Lock()
        self._run_operation_locks: dict[str, dict[str, Any]] = {}
        self.extension_lock = threading.Lock()
        self._shutting_down = threading.Event()
        self._recover_runs()

    def _persist_run(self, run: dict[str, Any]) -> None:
        run_root = Path(run["runDirectory"])
        if run_root.is_symlink() or not run_root.is_dir():
            raise RuntimeError("run directory is unavailable")
        record = {key: value for key, value in run.items() if key not in {"process"}}
        rendered = json.dumps(record, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        if len(rendered.encode("utf-8")) > self.MAX_RUN_METADATA_BYTES:
            raise RuntimeError("run metadata exceeds its storage limit")
        temporary = run_root / f".run.{secrets.token_hex(8)}.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                stream.write(rendered)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, run_root / "run.json")
            directory = os.open(run_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)

    def _update_run(self, run_id: str, **updates: Any) -> dict[str, Any]:
        with self.lock:
            run = self.runs[run_id]
            candidate = {**run, **updates, "updatedAt": now_utc()}
            self._persist_run(candidate)
            run.clear()
            run.update(candidate)
            return {key: value for key, value in run.items() if key != "process"}

    def _recover_runs(self) -> None:
        for run_root in sorted(self.runs_root.iterdir()):
            if run_root.is_symlink() or not run_root.is_dir() or not ID_RE.fullmatch(run_root.name):
                continue
            record_path = run_root / "run.json"
            try:
                if record_path.is_symlink() or not record_path.is_file() or record_path.stat().st_size > 2 * 1024 * 1024:
                    record = {"id": run_root.name, "status": "INTERRUPTED", "runDirectory": str(run_root), "createdAt": now_utc()}
                else:
                    record = json.loads(record_path.read_text(encoding="utf-8"))
                    if not isinstance(record, dict):
                        record = {"id": run_root.name, "status": "INTERRUPTED", "runDirectory": str(run_root), "createdAt": now_utc()}
                    if record.get("id") != run_root.name or record.get("runDirectory") != str(run_root):
                        continue
                if record.get("status") in self.ACTIVE_RUN_STATUSES:
                    process_group = record.get("processGroupId")
                    if isinstance(process_group, int) and self._owned_sim_process_group(process_group):
                        self._terminate_group_id(process_group, grace=1.0)
                    try:
                        engine_group = int((run_root / "engine-process-group").read_text(encoding="ascii").strip())
                    except (OSError, ValueError):
                        engine_group = 0
                    if engine_group > 1 and self._owned_sim_process_group(engine_group):
                        self._terminate_group_id(engine_group, grace=1.0)
                    record.update({"status": "INTERRUPTED", "finishedAt": now_utc(), "error": "service restarted while the run was active", "processGroupId": None, "processKind": None})
                record.pop("process", None)
                self.runs[run_root.name] = record
                self._persist_run(record)
            except (OSError, ValueError, json.JSONDecodeError, RuntimeError):
                continue

    @staticmethod
    def _owned_sim_process_group(pgid: int) -> bool:
        proc_root = Path("/proc")
        if not proc_root.is_dir():
            return False
        markers = ("run_scenario.py", "build_product_extension.py", "opp_env", "/opp_run")
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                stat_text = (entry / "stat").read_text(encoding="ascii")
                fields = stat_text[stat_text.rfind(")") + 1:].split()
                if len(fields) < 3 or int(fields[2]) != pgid:
                    continue
                command = (entry / "cmdline").read_bytes().decode("utf-8", errors="replace")
                if any(marker in command for marker in markers):
                    return True
            except (OSError, ValueError):
                continue
        return False

    def _run_storage_bytes(self, run_root: Path) -> int:
        total = 0
        for path in run_root.rglob("*"):
            try:
                if path.is_file() and not path.is_symlink():
                    total += path.stat().st_size
            except OSError:
                continue
        return total

    def _total_run_storage_bytes(self) -> int:
        run_bytes = sum(self._run_storage_bytes(path) for path in self.runs_root.iterdir() if path.is_dir() and not path.is_symlink())
        return run_bytes + self._run_storage_bytes(self.extensions_root)

    def _active_run_count(self) -> int:
        return sum(run.get("status") in self.ACTIVE_RUN_STATUSES for run in self.runs.values())

    @contextmanager
    def _run_operation(self, run_id: str):
        """Serialize export/delete for one run without holding the manager lock.

        The guarded reference count lets completed locks be reclaimed without a
        race where a waiter and a new caller end up using different locks.
        """
        with self._run_operation_lock_guard:
            entry = self._run_operation_locks.get(run_id)
            if entry is None:
                entry = {"lock": threading.RLock(), "users": 0}
                self._run_operation_locks[run_id] = entry
            entry["users"] += 1
        operation_lock = entry["lock"]
        acquired = False
        try:
            operation_lock.acquire()
            acquired = True
            yield
        finally:
            try:
                if acquired:
                    operation_lock.release()
            finally:
                with self._run_operation_lock_guard:
                    entry["users"] -= 1
                    if entry["users"] == 0 and self._run_operation_locks.get(run_id) is entry:
                        del self._run_operation_locks[run_id]

    # Retain this API for existing callers while keeping exactly one process
    # shutdown algorithm shared by preparation, engine and service recovery.
    _terminate_process_group = staticmethod(terminate_process_group)

    @staticmethod
    def _set_preparation_process_resources() -> None:
        resource.setrlimit(resource.RLIMIT_CPU, (185, 186))
        resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024, 256 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_AS, (4 * 1024 * 1024 * 1024, 4 * 1024 * 1024 * 1024))

    _terminate_group_id = staticmethod(terminate_group_id)

    def shutdown(self, grace: float = 4.0) -> None:
        if self._shutting_down.is_set():
            return
        self._shutting_down.set()
        with self.lock:
            active = [dict(run) for run in self.runs.values() if run.get("status") in self.ACTIVE_RUN_STATUSES]
        for run in active:
            run_root = Path(run["runDirectory"])
            try:
                (run_root / "cancel.request").touch(exist_ok=True)
            except OSError:
                pass
            process = run.get("process")
            if isinstance(process, subprocess.Popen) and run.get("processKind") == "preparation":
                self._terminate_process_group(process, grace=1.0)
        deadline = time.monotonic() + grace
        for worker in list(self.workers.values()):
            if worker is not threading.current_thread():
                worker.join(max(0.0, deadline - time.monotonic()))
        for run in active:
            run_root = Path(run["runDirectory"])
            process = run.get("process")
            if isinstance(process, subprocess.Popen) and process.poll() is None:
                self._terminate_process_group(process, grace=1.0)
            group_file = run_root / "engine-process-group"
            try:
                pgid = int(group_file.read_text(encoding="ascii").strip())
            except (OSError, ValueError):
                pgid = 0
            if pgid > 1:
                self._terminate_group_id(pgid, grace=1.0)
            with self.lock:
                current = self.runs.get(run["id"])
                if current and current.get("status") in self.ACTIVE_RUN_STATUSES:
                    current.update({"status": "INTERRUPTED", "finishedAt": now_utc(), "error": "service shutdown stopped the active run", "process": None})
                    self._persist_run(current)

    def engine_info(self) -> dict[str, Any]:
        inet_root = self.engine_root / "inet-4.7.0"
        library = inet_root / self.inventory["inet"]["sharedLibrary"]["path"]
        pin = self.inventory.get("engineArtifacts", {})
        opp_run = self.engine_root / pin.get("oppRunPath", "omnetpp-6.4.0/bin/opp_run")
        opp_env = self.engine_root / pin.get("oppEnvPath", "opp-env-venv/bin/opp_env")
        activation = self.engine_root / "activate.sh"
        import hashlib

        artifact_specs = {
            "libINET.so": (library, "inetLibrarySha256"),
            "opp_run": (opp_run, "oppRunSha256"),
            "opp_env": (opp_env, "oppEnvSha256"),
            "activate.sh": (activation, "activateScriptSha256"),
        }
        artifact_hashes: dict[str, str | None] = {}
        for name, (path, _) in artifact_specs.items():
            actual_hash = None
            if path.is_file():
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(block)
                actual_hash = digest.hexdigest()
            artifact_hashes[name] = actual_hash
        actual = artifact_hashes["libINET.so"]
        artifacts_match = bool(pin) and all(
            isinstance(artifact_hashes[name], str)
            and engine_hash_is_pinned(pin, key, artifact_hashes[name])
            for name, (_, key) in artifact_specs.items()
        )
        library_inventory_hash = self.inventory.get("inet", {}).get("sharedLibrary", {}).get("sha256")
        available = all(path.is_file() for path, _ in artifact_specs.values()) and os.access(opp_run, os.X_OK)
        return {
            "available": available,
            "verifiedLibraryHash": actual == library_inventory_hash,
            "engineArtifactsMatchInventory": artifacts_match and actual == library_inventory_hash,
            "engineArtifactHashes": artifact_hashes,
            "engineRoot": str(self.engine_root),
            "omnetpp": "6.4.0",
            "inet": self.inventory.get("inet", {}).get("version"),
            "inetVersionMetadata": self.inventory.get("inet", {}).get("versionFile"),
            "inetLibrary": str(library),
            "inetLibrarySha256": actual,
            "libraryHashMatchesInventory": actual == library_inventory_hash,
        }

    def capability_summary(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.inventory["schemaVersion"],
            "inet": self.inventory["inet"],
            "discoveredDeclarationCount": self.inventory["inet"]["declarationCount"],
            "profiles": DEVICE_PROFILES,
            "discoveredDeclarations": len(self.inventory["declarations"]),
            "productModules": self.inventory.get("productModules", []),
            "typedBindingContracts": describe_binding_contracts(),
            # Engine support is declared per versioned fact family. An INET
            # model being discovered upstream does not make its protocol
            # executable, and source registration is not native evidence.
            "graphBindingContracts": describe_graph_capabilities(),
            "statusNote": "Upstream NED discovery, implemented source bindings and real-engine verification are different claims. Historical evidence does not certify this HEAD.",
        }

    def scenarios_list(self) -> list[dict[str, Any]]:
        return [{key: value for key, value in item.items() if key not in {"document", "expectations"}} for item in self.scenarios]

    def model_list(self, query: str = "", offset: int = 0, limit: int = 100) -> dict[str, Any]:
        records = []
        for item in self.inventory["declarations"]:
            records.append({**item, "profile": MODEL_PROFILES.get(item["type"])})
        for item in self.inventory.get("productModules", []):
            records.append({**item, "profile": None})
        if query:
            needle = query.casefold()
            records = [item for item in records if needle in item["type"].casefold() or needle in item.get("kind", "").casefold()]
        records.sort(key=lambda item: item["type"])
        return {"total": len(records), "offset": offset, "items": records[offset:offset + limit]}

    def _ensure_extension(self, extension_name: str, run_id: str, cancel_file: Path) -> Path:
        with self.lock:
            existing = self.extensions.get(extension_name)
        if existing and existing.is_file():
            return existing
        if extension_name not in {"SimStpObserver", "SimCheckedDhcp"}:
            raise RuntimeError(f"no builder is registered for product extension {extension_name!r}")
        while not self.extension_lock.acquire(timeout=0.1):
            if cancel_file.exists() or self._shutting_down.is_set():
                raise InterruptedError("run cancelled while waiting to prepare the product extension")
        try:
            with self.lock:
                existing = self.extensions.get(extension_name)
            if existing and existing.is_file():
                return existing
            command = [sys.executable, str(ROOT / "tools" / "build_product_extension.py"),
                       "--extension", extension_name,
                       "--engine-root", str(self.engine_root),
                       "--output", str(self.extensions_root)]
            run_root = Path(self.runs[run_id]["runDirectory"])
            stdout_path = run_root / "extension-builder.stdout"
            stderr_path = run_root / "extension-builder.stderr"
            started = time.monotonic()
            with stdout_path.open("wb") as stdout_stream, stderr_path.open("wb") as stderr_stream:
                process = subprocess.Popen(command, cwd=ROOT, stdout=stdout_stream, stderr=stderr_stream, start_new_session=True, preexec_fn=self._set_preparation_process_resources)
                with self.lock:
                    self.runs[run_id].update({"process": process, "processKind": "preparation", "processGroupId": process.pid})
                    self._persist_run(self.runs[run_id])
                while process.poll() is None:
                    if cancel_file.exists() or self._shutting_down.is_set():
                        self._terminate_process_group(process, grace=1.0)
                        raise InterruptedError("run cancelled while preparing the product extension")
                    if time.monotonic() - started > 180:
                        self._terminate_process_group(process, grace=1.0)
                        raise RuntimeError("product extension build timed out")
                    if stdout_path.stat().st_size > self.MAX_RUNNER_OUTPUT_BYTES or stderr_path.stat().st_size > self.MAX_RUNNER_OUTPUT_BYTES:
                        self._terminate_process_group(process, grace=1.0)
                        raise RuntimeError("product extension builder output exceeded its limit")
                    if self._run_storage_bytes(run_root) + self._run_storage_bytes(self.extensions_root) > self.MAX_RUN_BYTES:
                        self._terminate_process_group(process, grace=1.0)
                        raise RuntimeError("run storage quota exceeded during extension preparation")
                    time.sleep(0.1)
                with self.lock:
                    self.runs[run_id].update({"process": None, "processKind": None, "processGroupId": None})
                    self._persist_run(self.runs[run_id])
            if cancel_file.exists() or self._shutting_down.is_set():
                raise InterruptedError("run cancelled while preparing the product extension")
            if process.returncode != 0:
                error = stderr_path.read_bytes()[-3000:].decode("utf-8", errors="replace")
                raise RuntimeError("product extension build failed: " + error)
            if stdout_path.stat().st_size > self.MAX_RUNNER_OUTPUT_BYTES:
                raise RuntimeError("product extension builder output exceeded its limit")
            try:
                data = json.loads(stdout_path.read_text(encoding="utf-8"))
                path = Path(data["manifest"]).resolve()
            except (json.JSONDecodeError, KeyError, TypeError) as error:
                raise RuntimeError("product extension builder did not return a valid manifest") from error
            if not path.is_file() or path.parent.parent.resolve() != self.extensions_root.resolve():
                raise RuntimeError("product extension manifest is outside the configured application work directory")
            with self.lock:
                self.extensions[extension_name] = path
            return path
        finally:
            self.extension_lock.release()

    def _extension_manifest_for(self, document: dict[str, Any], run_id: str, cancel_file: Path) -> Path | None:
        used = executable_ned_types_for_document(document)
        products = {item["type"]: item for item in self.inventory.get("productModules", [])}
        extensions = {products[model].get("extension") for model in used if model in products}
        if not extensions:
            return None
        if len(extensions) != 1:
            raise RuntimeError("one run cannot combine product extensions until their compatibility is explicitly verified")
        return self._ensure_extension(next(iter(extensions)), run_id, cancel_file)

    @staticmethod
    def _tail_text(path: Path, limit: int = 4000) -> str:
        try:
            with path.open("rb") as stream:
                stream.seek(0, os.SEEK_END)
                size = stream.tell()
                stream.seek(max(0, size - limit))
                return stream.read(limit).decode("utf-8", errors="replace")
        except OSError:
            return ""

    def _materialize_run_inputs(self, request: dict[str, Any], run_root: Path) -> tuple[dict[str, Any], Path, Path]:
        """Snapshot the *actual* workspace and trusted rubric before launching the engine.

        Reference runs use the immutable catalogue fixture. Student runs compile
        their modified document and compare against a separate repair rubric.
        """
        scenario_id = request.get("scenarioId")
        if scenario_id:
            scenario = next((entry for entry in self.scenarios if entry["id"] == scenario_id), None)
            if scenario is None:
                raise ValueError("unknown training scenario")
            repair = "document" in request
            if repair and not scenario.get("repairExpectations"):
                raise ValueError("this scenario does not have a supported repair rubric")
            expected_name = scenario["repairExpectations"] if repair else scenario["expectations"]
            expectations = json.loads((ROOT / expected_name).read_text(encoding="utf-8"))
            source_document = request["document"] if repair else json.loads((ROOT / scenario["document"]).read_text(encoding="utf-8"))
        else:
            source_document = request["document"]
            expectations = request.get("expectations", {"schemaVersion": 1, "assertions": []})
        document = validate_document(source_document, self.inventory)
        if scenario_id and repair:
            validate_repair_candidate(scenario, document, root=ROOT, inventory=self.inventory)
        validate_expectations(expectations)
        document_path = run_root / "document.json"
        expectations_path = run_root / "expectations.json"
        with document_path.open("x", encoding="utf-8") as output:
            json.dump(document, output, ensure_ascii=False, indent=2)
            output.write("\n")
        with expectations_path.open("x", encoding="utf-8") as output:
            json.dump(expectations, output, ensure_ascii=False, indent=2)
            output.write("\n")
        return document, document_path, expectations_path

    def _run_worker(self, run_id: str, request: dict[str, Any], run_root: Path,
                    record_eventlog: bool = False, record_pcap: bool = False) -> None:
        cancel_file = run_root / "cancel.request"
        process: subprocess.Popen[Any] | None = None
        final_status: str | None = None
        final_error: str | None = None
        exit_code: int | None = None
        runner_output = run_root / "runner-output.log"
        try:
            self._update_run(run_id, status="PREPARING", process=None, processKind=None, startedAt=now_utc())
            if cancel_file.exists() or self._shutting_down.is_set():
                raise InterruptedError("run cancelled while preparing")
            document, document_path, expectations_path = self._materialize_run_inputs(request, run_root)
            compile_document(document, self.inventory, record_pcap=record_pcap)
            if cancel_file.exists() or self._shutting_down.is_set():
                raise InterruptedError("run cancelled while preparing")
            extension_manifest = self._extension_manifest_for(document, run_id, cancel_file)
            if cancel_file.exists() or self._shutting_down.is_set():
                raise InterruptedError("run cancelled while preparing")
            run_args = [
                sys.executable, str(ROOT / "tools" / "run_scenario.py"), str(document_path), str(expectations_path),
                "--engine-root", str(self.engine_root), "--inventory", str(INVENTORY_PATH),
                "--output", str(run_root / "engine-evidence"), "--timeout", "180", "--cancel-file", str(cancel_file),
                "--process-pgid-file", str(run_root / "engine-process-group"),
            ]
            if extension_manifest:
                run_args.extend(["--extensions", str(extension_manifest)])
            if record_eventlog:
                run_args.append("--record-eventlog")
            if record_pcap:
                run_args.append("--record-pcap")
            runner_output.parent.mkdir(parents=True, exist_ok=True)
            reason: str | None = None
            started = time.monotonic()
            with runner_output.open("wb") as output_stream:
                process = subprocess.Popen(run_args, cwd=ROOT, stdout=output_stream, stderr=subprocess.STDOUT, start_new_session=True)
                self._update_run(run_id, status="RUNNING", updatedAt=now_utc(), process=process, processKind="runner", processGroupId=process.pid, extensionManifest=str(extension_manifest) if extension_manifest else None)
                cancel_started: float | None = None
                while process.poll() is None:
                    if cancel_file.exists() or self._shutting_down.is_set():
                        reason = "cancelled"
                        cancel_started = cancel_started or time.monotonic()
                    elif self._run_storage_bytes(run_root) > self.MAX_RUN_BYTES:
                        reason = "storage quota exceeded"
                        cancel_file.touch(exist_ok=True)
                        cancel_started = cancel_started or time.monotonic()
                    elif runner_output.stat().st_size > self.MAX_RUNNER_OUTPUT_BYTES:
                        reason = "runner output limit exceeded"
                        cancel_file.touch(exist_ok=True)
                        cancel_started = cancel_started or time.monotonic()
                    elif time.monotonic() - started > 210:
                        reason = "run exceeded its total time limit"
                        cancel_file.touch(exist_ok=True)
                        cancel_started = cancel_started or time.monotonic()
                    if cancel_started is not None and time.monotonic() - cancel_started > 3:
                        engine_group = run_root / "engine-process-group"
                        try:
                            self._terminate_group_id(int(engine_group.read_text(encoding="ascii").strip()), grace=0.5)
                        except (OSError, ValueError):
                            pass
                        self._terminate_process_group(process, grace=0.5)
                        break
                    time.sleep(0.1)
                if process.poll() is None:
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        self._terminate_process_group(process, grace=0.5)
                exit_code = process.wait()
            tail = self._tail_text(runner_output)
            if reason == "cancelled":
                final_status = "CANCELLED"
            elif reason in {"storage quota exceeded", "runner output limit exceeded"}:
                final_status = "RESOURCE_LIMIT"
                final_error = reason
            elif reason:
                final_status = "TIMEOUT"
                final_error = reason
            else:
                try:
                    control = parse_runner_control(runner_output.read_bytes())
                except (OSError, ValueError) as error:
                    final_status = "NOT_OBSERVABLE"
                    final_error = "runner did not return a valid versioned control response: " + str(error)
                else:
                    try:
                        manifest_path, manifest = read_published_manifest(
                            run_root / "engine-evidence",
                            control["runDirectory"],
                            control["manifestSha256"],
                        )
                    except (OSError, ValueError) as error:
                        final_status = "NOT_OBSERVABLE"
                        final_error = "runner manifest could not be opened and matched to its control response: " + str(error)
                    else:
                        claimed_status = control["status"]
                        if control["runnerExitCode"] != process.returncode:
                            final_status = "NOT_OBSERVABLE"
                            final_error = "runner process exit code differs from its control response"
                        elif manifest.get("status") != claimed_status:
                            final_status = "NOT_OBSERVABLE"
                            final_error = "runner control status differs from the published manifest"
                        elif manifest.get("runStatus") != claimed_status:
                            final_status = "NOT_OBSERVABLE"
                            final_error = "manifest status aliases disagree"
                        else:
                            source_hashes_match = (
                                manifest.get("sourceDocumentSha256") == hashlib.sha256(document_path.read_bytes()).hexdigest()
                                and manifest.get("sourceExpectationsSha256") == hashlib.sha256(expectations_path.read_bytes()).hexdigest()
                            )
                            if not source_hashes_match:
                                final_status = "NOT_OBSERVABLE"
                                final_error = "runner inputs do not match the immutable run snapshots"
                            elif claimed_status in SUCCESS_STATUSES:
                                if process.returncode != 0 or manifest.get("exitCode") != 0:
                                    final_status = "ENGINE_ERROR"
                                    final_error = "runner reported success despite a failed process"
                                else:
                                    try:
                                        verified = verify_evidence(manifest_path, INVENTORY_PATH, self.engine_root)
                                    except (EvidenceVerificationError, ValueError, OSError, KeyError, TypeError) as error:
                                        final_status = "NOT_OBSERVABLE"
                                        final_error = "independent raw-evidence verification failed: " + str(error)
                                    else:
                                        final_status = verified["status"]
                            elif claimed_status in ASSERTION_FAILURE_STATUSES | {"ENGINE_ERROR", "TIMEOUT", "NOT_OBSERVABLE", "CANCELLED", "RESOURCE_LIMIT", "INVALID_MODEL", "INTERRUPTED"}:
                                if claimed_status in ASSERTION_FAILURE_STATUSES:
                                    if process.returncode != 1 or manifest.get("exitCode") != 0:
                                        final_status = "NOT_OBSERVABLE"
                                        final_error = "assertion failure lacks a successful, complete engine run"
                                    else:
                                        try:
                                            verified = verify_evidence(manifest_path, INVENTORY_PATH, self.engine_root)
                                        except (EvidenceVerificationError, ValueError, OSError, KeyError, TypeError) as error:
                                            final_status = "NOT_OBSERVABLE"
                                            final_error = "failed assertions could not be independently replayed: " + str(error)
                                        else:
                                            if verified["status"] != claimed_status:
                                                final_status = "NOT_OBSERVABLE"
                                                final_error = "independent assertion replay disagrees with runner status"
                                            else:
                                                final_status = verified["status"]
                                else:
                                    final_status = claimed_status
                            else:
                                final_status = "NOT_OBSERVABLE"
                                final_error = "runner supplied an unknown terminal status"
                        summary = {key: manifest[key] for key in ("schemaVersion", "verifierVersion", "status", "omnetppVersion", "omnetppBuild", "inetVersionMetadata", "inetLibrary", "loadedInetLibrary", "loadedInetLibrarySha256", "productExtensions", "exitCode", "documentSha256", "expectationsSha256", "commitSha", "seed") if key in manifest}
                        summary["assertions"] = manifest.get("assertions", [])[:200]
                        summary["assertionCount"] = len(manifest.get("assertions", []))
                        summary["scalars"] = manifest.get("scalars", [])[:200]
                        summary["scalarCount"] = len(manifest.get("scalars", []))
                        summary["runDirectory"] = str(manifest_path.parent)
                        self._update_run(run_id, manifest=summary, manifestPath=str(manifest_path), exitCode=process.returncode, stdoutTail=tail)
            self._update_run(run_id, status=final_status, finishedAt=now_utc(), exitCode=exit_code, stdoutTail=tail, error=final_error, process=None, processKind=None)
        except InterruptedError as error:
            final_status = "CANCELLED" if cancel_file.exists() or self._shutting_down.is_set() else "INTERRUPTED"
            final_error = str(error)
        except (ValueError, KeyError, DocumentError, DocumentImportError, OSError, subprocess.SubprocessError, RuntimeError) as error:
            final_status = "ENGINE_ERROR" if isinstance(error, RuntimeError) else "INVALID_MODEL"
            final_error = str(error)
        except Exception as error:
            final_status = "ENGINE_ERROR"
            final_error = f"unexpected run failure: {type(error).__name__}: {error}"
        finally:
            if final_status is not None:
                try:
                    current = self.runs.get(run_id, {})
                    if current.get("status") in self.ACTIVE_RUN_STATUSES:
                        self._update_run(run_id, status=final_status, finishedAt=now_utc(), exitCode=exit_code, error=final_error, process=None, processKind=None)
                    elif current.get("process") is not None:
                        self._update_run(run_id, process=None, processKind=None)
                except (KeyError, OSError, RuntimeError):
                    pass
            with self.lock:
                self.workers.pop(run_id, None)

    def start_link_fault_probe(self, payload: dict[str, Any]) -> dict[str, Any]:
        candidate, metadata = prepare_link_fault_probe(payload, self.inventory)
        # Reuse the one existing preflight compiler and INET worker; never a
        # legacy/Python transport emulator. An accepted run is not evidence.
        binding = {key: metadata[key] for key in (
            "sourceDocumentId", "sourceRevision", "sourceDocumentSha256",
            "linkId", "sourcePortId", "targetPortId", "downAt", "restoreAt", "claim")}
        run = self.start_run({"document": candidate},
                             source_binding={"kind": "LINK_FAULT", **binding},
                             record_eventlog=True)
        return {**run, **metadata}

    def start_icmp_probe(self, payload: dict[str, Any]) -> dict[str, Any]:
        candidate, metadata = prepare_icmp_probe(payload, self.inventory)
        # Existing source-only compile and runner resource limits apply.
        binding = {key: metadata[key] for key in (
            "sourceDocumentId", "sourceRevision", "sourceDocumentSha256",
            "probeSourceId", "probeSourceInterfaceId", "probeSourceIPv4",
            "probeDestinationIPv4", "claim")}
        run = self.start_run({"document": candidate},
                             source_binding={"kind": "ICMP", **binding},
                             record_eventlog=True,
                             record_pcap=metadata["captureEthernetPcapRequested"])
        return {**run, **metadata}

    def start_run(self, request: dict[str, Any],
                  *, source_binding: dict[str, Any] | None = None,
                  record_eventlog: bool = False,
                  record_pcap: bool = False) -> dict[str, Any]:
        if type(record_eventlog) is not bool:
            raise ValueError("only a private explicit probe can request kernel event logging")
        if type(record_pcap) is not bool:
            raise ValueError("PCAP capture request must be a boolean")
        if record_pcap and (not record_eventlog or source_binding is None
                            or source_binding.get("kind") != "ICMP"):
            raise ValueError("PCAP capture reserved for explicit source-bound ICMP probes")
        if record_eventlog and (source_binding is None or
            source_binding.get("kind") not in {"ICMP", "LINK_FAULT"}):
            raise ValueError("kernel eventlog reserved for source-bound isolated probes")
        if not isinstance(request, dict) or set(request) - {"scenarioId", "document", "expectations"}:
            raise ValueError("unsupported simulation request fields")
        has_scenario, has_document = "scenarioId" in request, "document" in request
        if not (has_scenario or has_document):
            raise ValueError("provide scenarioId, a document, or both for a repair")
        if has_scenario:
            if not isinstance(request["scenarioId"], str):
                raise ValueError("scenarioId must be a string")
            scenario = next((item for item in self.scenarios if item["id"] == request["scenarioId"]), None)
            if scenario is None:
                raise ValueError("unknown training scenario")
            if "expectations" in request:
                raise ValueError("catalogue rubrics cannot be supplied by a client")
            if has_document and not scenario.get("repairExpectations"):
                raise ValueError("scenario lacks a validated repair rubric")
        # Reject malformed models and unbound v2 protocol facts BEFORE allocating
        # run storage, starting a worker, or launching an expensive external engine.
        # This source-only compilation is not evidence that the protocol works.
        if has_document:
            requested_document = validate_document(request["document"], self.inventory)
        elif "expectations" in request:
            raise ValueError("custom expectations require a document")
        else:
            requested_document = validate_document(
                json.loads((ROOT / scenario["document"]).read_text(encoding="utf-8")), self.inventory
            )
        generated = compile_document(requested_document, self.inventory,
                                     record_pcap=record_pcap)
        if has_scenario and has_document:
            validate_repair_candidate(scenario, requested_document, root=ROOT, inventory=self.inventory)
        if has_scenario:
            rubric = scenario["repairExpectations"] if has_document else scenario["expectations"]
            expected = json.loads((ROOT / rubric).read_text(encoding="utf-8"))
        else:
            expected = request.get("expectations", {"schemaVersion": 1, "assertions": []})
        validate_expectations(expected)
        unknown = {item["moduleId"] for item in expected["assertions"]} - set(generated.module_names)
        if unknown:
            raise DocumentError("INVALID_ASSERTION_TARGET",
                                f"rubric references absent device IDs: {sorted(unknown)}")
        evaluation_mode = "REPAIR" if has_scenario and has_document else "REFERENCE" if has_scenario else "CUSTOM_RUN"
        with self.lock:
            if self._shutting_down.is_set():
                raise RuntimeError("run manager is shutting down")
            active_count = self._active_run_count()
            if active_count >= self.MAX_ACTIVE_RUNS:
                raise RuntimeError("run capacity reached; wait for an active run to finish")
            if len(self.runs) >= self.MAX_TOTAL_RUNS:
                raise RuntimeError("run count capacity reached; remove unreferenced evidence before starting another run")
            if self._total_run_storage_bytes() + (active_count + 1) * self.MAX_RUN_BYTES + self.MAX_RUN_METADATA_BYTES > self.MAX_TOTAL_RUN_BYTES:
                raise RuntimeError("run storage capacity reached; remove unreferenced evidence before starting another run")
            run_id = uuid.uuid4().hex
            run_root = self.runs_root / run_id
            run_root.mkdir(mode=0o700)
            record = {"id": run_id, "status": "QUEUED", "evaluationMode": evaluation_mode, "scenarioId": request.get("scenarioId"), "createdAt": now_utc(), "updatedAt": now_utc(), "runDirectory": str(run_root)}
            if source_binding is not None:
                # The UI cannot submit a run sourceBinding directly. Only
                # internally generated, validated probe receipts are recorded.
                record["sourceBinding"] = copy.deepcopy(source_binding)
                record["sourceBinding"]["kernelEventlogRequested"] = record_eventlog
                record["sourceBinding"]["pcapCaptureRequested"] = record_pcap
            self.runs[run_id] = record
            self._persist_run(record)
            # Preserve the three-argument worker contract for ordinary
            # runs; only explicit, source-bound probes need the opt-in flag.
            worker_args = (run_id, copy.deepcopy(request), run_root)
            if record_eventlog:
                worker_args += (True,)
            if record_pcap:
                worker_args += (True,)
            worker = threading.Thread(target=self._run_worker, args=worker_args,
                                      name=f"sim-run-{run_id[:8]}", daemon=False)
            self.workers[run_id] = worker
            accepted_response = {key: value for key, value in record.items() if key != "process"}
        try:
            worker.start()
        except RuntimeError as error:
            self._update_run(run_id, status="ENGINE_ERROR", finishedAt=now_utc(), error=f"worker could not start: {error}")
            with self.lock:
                self.workers.pop(run_id, None)
            raise
        return accepted_response


    def list_runs(self) -> list[dict[str, Any]]:
        """Return bounded, non-secret summary of retained local evidence."""
        with self.lock:
            values = list(self.runs.values())
        safe_fields = ("id", "status", "scenarioId", "evaluationMode",
                       "createdAt", "updatedAt", "finishedAt", "error", "exitCode",
                       "sourceBinding")
        return sorted(
            [{key: run[key] for key in safe_fields if key in run} for run in values],
            key=lambda item: (item.get("createdAt", ""), item.get("id", "")), reverse=True,
        )[:self.MAX_TOTAL_RUNS]

    def delete_completed_run(self, run_id: str) -> dict[str, Any]:
        """Explicit deletion only. Never garbage-collect evidence implicitly.

        Reject active/finishing workers. Python's fd-based safe rmtree protects
        against symlink-substitution attacks on supported Linux platforms.
        """
        if not isinstance(run_id, str) or not ID_RE.fullmatch(run_id):
            raise KeyError("run was not found")
        if not shutil.rmtree.avoids_symlink_attacks:
            raise RuntimeError("secure evidence deletion is not supported on this platform")
        with self._run_operation(run_id):
            with self.lock:
                run = self.runs.get(run_id)
                if run is None:
                    raise KeyError("run was not found")
                if run["status"] not in self.TERMINAL_RUN_STATUSES or run_id in self.workers:
                    raise RuntimeError("active or finalizing runs cannot be deleted")
                root = self.runs_root / run_id
                mode = os.lstat(root).st_mode
                if not stat.S_ISDIR(mode):
                    raise RuntimeError("run path is not a trusted directory")
            # Deletion can touch many files. The per-run lock excludes export;
            # unrelated run polling and workers use the global lock freely.
            shutil.rmtree(root)
            with self.lock:
                if self.runs.get(run_id) is not None:
                    del self.runs[run_id]
        return {"id": run_id, "deleted": True}


    def archive_run_evidence(self, run_id: str):
        """Create a bounded, authenticated raw-evidence export in a temporary file.

        Files are copied verbatim; tar paths are relative and never contain
        filesystem links. Exporting does not certify that a simulator ran.
        """
        if not isinstance(run_id, str) or not ID_RE.fullmatch(run_id):
            raise KeyError("run was not found")
        with self._run_operation(run_id):
            with self.lock:
                run = self.runs.get(run_id)
                if run is None:
                    raise KeyError("run was not found")
                if run["status"] not in self.TERMINAL_RUN_STATUSES or run_id in self.workers:
                    raise RuntimeError("active or finalizing runs cannot be exported")
                root = self.runs_root / run_id
                if root.is_symlink() or not root.is_dir():
                    raise RuntimeError("run archive root is not a trusted directory")
            # The worker is terminal and deletion uses the same run lock, so
            # the evidence tree is an immutable snapshot for this operation.
            output = tempfile.TemporaryFile(mode="w+b")
            try:
                total_bytes = 0
                file_count = 0
                with tarfile.open(fileobj=output, mode="w:gz", compresslevel=1) as archive:
                    for candidate in sorted(root.rglob("*")):
                        info = candidate.lstat()
                        if stat.S_ISLNK(info.st_mode):
                            raise RuntimeError("run archive contains a symlink")
                        if stat.S_ISDIR(info.st_mode):
                            continue
                        if not stat.S_ISREG(info.st_mode):
                            raise RuntimeError("run archive contains a nonregular file")
                        file_count += 1
                        total_bytes += info.st_size
                        if file_count > 5000 or total_bytes > self.MAX_RUN_BYTES:
                            raise RuntimeError("run archive exceeds export limits")
                        relative = candidate.relative_to(root)
                        with os.fdopen(os.open(candidate, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb") as stream:
                            fd_info = os.fstat(stream.fileno())
                            if not stat.S_ISREG(fd_info.st_mode) or fd_info.st_size != info.st_size:
                                raise RuntimeError("run evidence changed while being archived")
                            item = tarfile.TarInfo(name=f"sim-evidence/{run_id}/{relative.as_posix()}")
                            item.size = fd_info.st_size
                            item.mode = 0o600
                            item.mtime = 0
                            archive.addfile(item, fileobj=stream)
                output.seek(0)
                return output
            except BaseException:
                output.close()
                raise

    def _verified_manifest_snapshot(
        self, manifest_path: Path, expected_status: str,
    ) -> tuple[dict[str, Any], bytes, dict[str, Any]]:
        """One protocol-neutral verified read gate for every observation API.

        The exact manifest bytes must match the independent verifier's
        recorded digest. Callers still separately bind their run identity,
        document, and chosen raw scalar/vector/kernel evidence.
        """
        verified = verify_evidence(manifest_path, INVENTORY_PATH, self.engine_root)
        if not verified.get("verified") or verified.get("status") != expected_status:
            raise ValueError("the independent verifier rejected this engine run")
        raw = read_bounded_regular_bytes(manifest_path, 32 * 1024 * 1024)
        if hashlib.sha256(raw).hexdigest() != verified.get("manifestSha256"):
            raise ValueError("evidence manifest changed after independent verification")
        manifest = loads_strict(raw, validate_complexity=False)
        if not isinstance(manifest, dict):
            raise ValueError("verified evidence manifest is not a JSON object")
        return verified, raw, manifest

    def observed_run_cable_hops(self, run_id: str) -> dict[str, Any]:
        """Only independently verified, SHA-bound kernel sends on exact v3 cables."""
        if not isinstance(run_id, str) or not re.fullmatch(r"[a-f0-9]{32}", run_id):
            raise KeyError("run was not found")
        with self._run_operation(run_id):
            with self.lock:
                record = self.runs.get(run_id)
                if record is None:
                    raise KeyError("run was not found")
                binding = record.get("sourceBinding")
                if (record.get("status") not in SUCCESS_STATUSES | ASSERTION_FAILURE_STATUSES
                        or run_id in self.workers
                        or not isinstance(binding, dict)
                        or binding.get("kind") not in {"ICMP", "LINK_FAULT"}
                        or binding.get("kernelEventlogRequested") is not True):
                    raise RuntimeError("no finished isolated probe with verified kernel eventlog")
                manifest_value = record.get("manifestPath")
                status = record["status"]
                source_sha256 = binding.get("sourceDocumentSha256")
            if not isinstance(source_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", source_sha256):
                raise RuntimeError("isolated probe has no verified source content SHA-256")
            if not isinstance(manifest_value, str):
                raise RuntimeError("verified kernel evidence manifest is missing")
            run_root = self.runs_root / run_id
            evidence_root = run_root / "engine-evidence"
            manifest_path = Path(manifest_value)
            if (run_root.is_symlink() or evidence_root.is_symlink()
                    or manifest_path.parent.is_symlink() or manifest_path.is_symlink()
                    or manifest_path.name != "manifest.json" or not manifest_path.is_file()
                    or not manifest_path.resolve().is_relative_to(evidence_root.resolve())):
                raise RuntimeError("kernel evidence manifest is outside the protected run")
            try:
                verified, raw, meta = self._verified_manifest_snapshot(manifest_path, status)
                if meta.get("kernelEventlogRequested") is not True:
                    raise ValueError("archived INET kernel eventlog was not requested")
                source_path = manifest_path.parent / "document.json"
                eventlog = manifest_path.parent / "results" / "sim-kernel.elog"
                if (source_path.is_symlink() or eventlog.is_symlink()
                        or eventlog.parent.is_symlink() or not source_path.is_file()
                        or not eventlog.is_file()
                        or eventlog.stat().st_size > MAX_KERNEL_ELOG_BYTES):
                    raise ValueError("kernel eventlog or compiled source document is unavailable")
                hashes = meta.get("rawFilesSha256", {})
                def verify_bytes(file: Path, label: str, expected_hash: str | None,
                                 max_bytes: int) -> bytes:
                    if not isinstance(expected_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_hash):
                        raise ValueError(label + " has no valid raw-file hash")
                    data = read_bounded_regular_bytes(file, max_bytes)
                    if hashlib.sha256(data).hexdigest() != expected_hash:
                        raise ValueError(label + " differs from the verified engine run")
                    return data
                source_bytes = verify_bytes(source_path,"document",
                                            hashes.get("document.json"), 32*1024*1024)
                eventlog_bytes = verify_bytes(eventlog,"eventlog",
                                              hashes.get("results/sim-kernel.elog"),MAX_KERNEL_ELOG_BYTES)
                source = loads_strict(source_bytes)
                if (source["schemaVersion"] != 3
                        or source["id"] != binding["sourceDocumentId"]
                        or source["revision"] != binding["sourceRevision"]):
                    raise ValueError("kernel eventlog no longer matches the probe source identity")
                observations = parse_declared_kernel_hops(eventlog_bytes, source, self.inventory)
            except (EvidenceVerificationError, OSError, ValueError, KeyError, TypeError) as error:
                raise RuntimeError("kernel cable evidence not independently verifiable: "+str(error)) from error
            return {
                "runId":run_id, "status":status,
                "sourceDocumentId":source["id"], "sourceRevision":source["revision"],
                "sourceDocumentSha256":source_sha256,
                "manifestSha256":hashlib.sha256(raw).hexdigest(),
                "engineCommit":verified["commitSha"],
                **observations,
            }

    def _observed_isolated_icmp_probe(self, run_id: str, summarizer) -> dict[str, Any]:
        """Shared hash-verified input boundary for independent read-side claims.

        Only an independently verified terminal engine run with exact candidate
        document and .sca hashes can produce this response. The run's source
        binding must be a locally created isolated ICMP probe, never user-supplied.
        """
        if not isinstance(run_id, str) or not re.fullmatch(r"[a-f0-9]{32}", run_id):
            raise KeyError("run was not found")
        with self._run_operation(run_id):
            with self.lock:
                record = self.runs.get(run_id)
                if record is None:
                    raise KeyError("run was not found")
                binding = copy.deepcopy(record.get("sourceBinding"))
                if (record.get("status") not in SUCCESS_STATUSES | ASSERTION_FAILURE_STATUSES
                        or run_id in self.workers or not isinstance(binding, dict)
                        or binding.get("kind") != "ICMP"
                        or binding.get("kernelEventlogRequested") is not True):
                    raise RuntimeError("no finished isolated ICMP run with verified INET evidence")
                manifest_value = record.get("manifestPath")
                status = record["status"]
            source_sha = binding.get("sourceDocumentSha256")
            if not isinstance(source_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", source_sha):
                raise RuntimeError("isolated ICMP source content hash is unavailable")
            if not isinstance(manifest_value, str):
                raise RuntimeError("verified ICMP evidence manifest is missing")
            run_root = self.runs_root / run_id
            evidence_root = run_root / "engine-evidence"
            manifest_path = Path(manifest_value)
            if (run_root.is_symlink() or evidence_root.is_symlink()
                    or manifest_path.parent.is_symlink() or manifest_path.is_symlink()
                    or manifest_path.name != "manifest.json" or not manifest_path.is_file()
                    or not manifest_path.resolve().is_relative_to(evidence_root.resolve())):
                raise RuntimeError("ICMP evidence manifest is outside the protected run")
            try:
                verified, raw, evidence = self._verified_manifest_snapshot(manifest_path, status)
                hashes = evidence.get("rawFilesSha256", {})
                source_path = manifest_path.parent / "document.json"
                results = manifest_path.parent / "results"
                if (source_path.is_symlink() or not source_path.is_file()
                        or results.is_symlink() or not results.is_dir()):
                    raise ValueError("ICMP document or result directory is unavailable")
                sca_files = list(results.glob("*.sca"))
                if len(sca_files) != 1 or sca_files[0].is_symlink():
                    raise ValueError("ICMP evidence needs exactly one regular native scalar file")
                scalar_path = sca_files[0]
                scalar_name = scalar_path.relative_to(manifest_path.parent).as_posix()
                def verified_bytes(file: Path, label: str, expected: str | None,
                                   max_bytes: int) -> bytes:
                    if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
                        raise ValueError(label + " has no raw-file checksum")
                    data = read_bounded_regular_bytes(file, max_bytes)
                    if hashlib.sha256(data).hexdigest() != expected:
                        raise ValueError(label + " differs from the verified engine manifest")
                    return data
                source_bytes = verified_bytes(source_path,"document",
                                              hashes.get("document.json"),32*1024*1024)
                scalar_bytes = verified_bytes(scalar_path,"scalars",
                                              hashes.get(scalar_name),MAX_SCA_BYTES)
                source = loads_strict(source_bytes)
                result = summarizer(source, self.inventory, binding, scalar_bytes)
            except (EvidenceVerificationError, OSError, ValueError, KeyError, TypeError) as error:
                raise RuntimeError(
                    "isolated probe observations not independently verifiable: " + str(error)
                ) from error
            return {
                "runId":run_id, "status":status,
                "sourceDocumentId":source["id"], "sourceRevision":source["revision"],
                "sourceDocumentSha256":source_sha,
                "manifestSha256":hashlib.sha256(raw).hexdigest(),
                "scalarSha256":hashlib.sha256(scalar_bytes).hexdigest(),
                "engineCommit":verified["commitSha"],
                **result,
            }

    def observed_icmp_replies(self, run_id: str) -> dict[str, Any]:
        """Source-bound native PingApp counters; unrelated ARP failures cannot veto them."""
        return self._observed_isolated_icmp_probe(run_id, summarize_verified_ping_app)

    def observed_arp_counters(self, run_id: str) -> dict[str, Any]:
        """Independent source-bound native INET ARP counters, not protocol sessions."""
        return self._observed_isolated_icmp_probe(run_id, summarize_verified_arp_counters)

    def observed_ethernet_pcap(self, run_id: str) -> dict[str, Any]:
        """Actual signed per-interface Ethernet PCAP bytes, never a fake journey."""
        if not isinstance(run_id, str) or not re.fullmatch(r"[a-f0-9]{32}",run_id):
            raise KeyError("run was not found")
        with self._run_operation(run_id):
            with self.lock:
                record=self.runs.get(run_id)
                if record is None:
                    raise KeyError("run was not found")
                binding=copy.deepcopy(record.get("sourceBinding"))
                if (record.get("status") not in SUCCESS_STATUSES | ASSERTION_FAILURE_STATUSES
                        or run_id in self.workers or not isinstance(binding,dict)
                        or binding.get("kind")!="ICMP"
                        or binding.get("kernelEventlogRequested") is not True
                        or binding.get("pcapCaptureRequested") is not True):
                    raise RuntimeError("no finished opt-in ICMP run with native PCAP evidence")
                manifest_value=record.get("manifestPath")
                status=record["status"]
            if not isinstance(manifest_value,str):
                raise RuntimeError("PCAP evidence manifest is missing")
            run_root=self.runs_root/run_id
            evidence_root=run_root/"engine-evidence"
            manifest_path=Path(manifest_value)
            if (run_root.is_symlink() or evidence_root.is_symlink()
                    or manifest_path.parent.is_symlink()
                    or manifest_path.is_symlink() or manifest_path.name!="manifest.json"
                    or not manifest_path.is_file()
                    or not manifest_path.resolve().is_relative_to(evidence_root.resolve())):
                raise RuntimeError("PCAP evidence manifest is outside the protected run")
            try:
                verified,raw,manifest=self._verified_manifest_snapshot(
                    manifest_path,status)
                if manifest.get("pcapCaptureRequested") is not True:
                    raise ValueError("the independently verified run never requested PCAP")
                document_path=manifest_path.parent/"document.json"
                if document_path.is_symlink():
                    raise ValueError("PCAP source document is symlinked")
                document_bytes=read_bounded_regular_bytes(document_path,32*1024*1024)
                hashes=manifest.get("rawFilesSha256",{})
                if hashlib.sha256(document_bytes).hexdigest()!=hashes.get("document.json"):
                    raise ValueError("PCAP source document does not match the engine archive")
                document=loads_strict(document_bytes)
                if (document["schemaVersion"]!=3
                        or document["id"]!=binding.get("sourceDocumentId")
                        or document["revision"]!=binding.get("sourceRevision")):
                    raise ValueError("PCAP document differs from the original probe binding")
                # Bind immutable source interface/IP, unique ICMP fact and
                # destination before attributing any native PCAP observation.
                validate_isolated_probe_source(document,self.inventory,binding)
                compiled=compile_document(document,self.inventory,
                                          record_eventlog=True,record_pcap=True)
                if manifest.get("pcapCaptures")!=list(compiled.pcap_captures):
                    raise ValueError("PCAP capture modules differ from compiled source")
                observations=verify_pcap_capture_set(
                    manifest_path.parent,compiled.pcap_captures,hashes)
                if observations!=manifest.get("pcapObservations"):
                    raise ValueError("PCAP data differ from independently replayed archive")
                source_capture=select_exact_pcap_probe_source(
                    observations,binding.get("probeSourceId"),
                    binding.get("probeSourceInterfaceId"))
                source_echo=unique_echo_header_candidates(source_capture["icmpEcho"])
                source_arp=unique_arp_header_candidates(source_capture)
                cable_echo=compare_declared_cable_icmp_echo_capture_bytes(observations,document)
            except (EvidenceVerificationError,OSError,ValueError,TypeError,KeyError) as error:
                raise RuntimeError("native Ethernet PCAP is not verifiable: "+str(error)) from error
            return {
                "runId":run_id,"status":status,
                "claim":"REAL_INET_ETHERNET_ARP_CAPTURE_BYTES_ONLY",
                "sourceDocumentId":document["id"],
                "sourceRevision":document["revision"],
                "sourceDocumentSha256":binding["sourceDocumentSha256"],
                "manifestSha256":hashlib.sha256(raw).hexdigest(),
                "engineCommit":verified["commitSha"],
                "captures":observations,
                "sourceIcmpModuleId":binding["probeSourceId"],
                "sourceIcmpPortId":binding["probeSourceInterfaceId"],
                "sourceIcmpEchoCandidates":source_echo,
                "sourceArpHeaderCandidates":source_arp,
                "declaredCableIcmpEchoBytes":cable_echo,
                "identicalArpFrameBytes":compare_two_ethernet_arp_capture_points(observations,document),
                "declaredCableArpFrameBytes":compare_declared_cable_arp_capture_bytes(observations,document),
                "requestReplyPaired":False,
                "packetPathVerified":False,
                "neighborMappingVerified":False,
                "deliveredAtDestinationVerified":False,
            }

    def observed_run_timeline(self, run_id: str) -> dict[str, Any]:
        """Source-bound, independently verified packet-signal readings only."""
        if not isinstance(run_id, str) or not re.fullmatch(r"[a-f0-9]{32}", run_id):
            raise KeyError("run was not found")
        with self._run_operation(run_id):
            with self.lock:
                record = self.runs.get(run_id)
                if record is None:
                    raise KeyError("run was not found")
                if (record.get("status") not in SUCCESS_STATUSES | ASSERTION_FAILURE_STATUSES
                        or run_id in self.workers):
                    raise RuntimeError("run has no independently verified completed engine evidence")
                manifest_value = record.get("manifestPath")
            if not isinstance(manifest_value, str):
                raise RuntimeError("verified evidence manifest is missing")
            manifest_path = Path(manifest_value)
            run_root = self.runs_root / run_id
            evidence_root = run_root / "engine-evidence"
            if (run_root.is_symlink() or evidence_root.is_symlink()
                    or manifest_path.parent.is_symlink()
                    or manifest_path.name != "manifest.json" or manifest_path.is_symlink()
                    or not manifest_path.is_file()
                    or not manifest_path.resolve().is_relative_to(evidence_root.resolve())):
                raise RuntimeError("manifest is outside the protected run evidence")
            try:
                verified, raw, evidence = self._verified_manifest_snapshot(manifest_path, record["status"])
                results = manifest_path.parent / "results"
                if results.is_symlink() or not results.is_dir():
                    raise ValueError("verified results directory is unavailable")
                vector_paths = list(results.glob("*.vec"))
                if len(vector_paths) != 1 or vector_paths[0].is_symlink():
                    raise ValueError("verified result set does not have one regular vector")
                vector_path = vector_paths[0]
                if vector_path.stat().st_size > MAX_TIMELINE_VECTOR_BYTES:
                    raise ValueError("vector exceeds interactive replay limit")
                name = vector_path.relative_to(manifest_path.parent).as_posix()
                expected_digest = evidence.get("rawFilesSha256", {}).get(name)
                if not isinstance(expected_digest, str):
                    raise ValueError("vector file has no evidence manifest digest")
                # Parse only the exact immutable bytes whose SHA-256 is
                # checked, not a path reopened after that check (TOCTOU).
                vector_bytes = read_bounded_regular_bytes(vector_path,MAX_TIMELINE_VECTOR_BYTES)
                if hashlib.sha256(vector_bytes).hexdigest() != expected_digest:
                    raise ValueError("raw vector hash differs from archived engine evidence")
                observations = observed_packet_vectors(vector_bytes)
            except (EvidenceVerificationError, OSError, ValueError, KeyError, TypeError) as error:
                raise RuntimeError("engine evidence is not currently verifiable: " + str(error)) from error
            return {
                "runId": run_id, "status": record["status"],
                "manifestSha256": hashlib.sha256(raw).hexdigest(),
                "documentSha256": evidence.get("documentSha256"),
                "engineCommit": verified["commitSha"],
                **observations,
            }

    def get_run(self, run_id: str) -> dict[str, Any]:
        if not ID_RE.fullmatch(run_id):
            raise KeyError("run was not found")
        with self.lock:
            run = self.runs.get(run_id)
            if run is None:
                raise KeyError("run was not found")
            return {key: value for key, value in run.items() if key not in {"process", "processGroupId", "processKind"}}

    def cancel_run(self, run_id: str) -> dict[str, Any]:
        if not ID_RE.fullmatch(run_id):
            raise KeyError("run was not found")
        with self.lock:
            run = self.runs.get(run_id)
            if run is None:
                raise KeyError("run was not found")
            if run.get("status") in self.TERMINAL_RUN_STATUSES:
                return self.get_run(run_id)
            run_root = Path(run["runDirectory"])
            (run_root / "cancel.request").touch(exist_ok=True)
            run["cancelRequested"] = True
            run["updatedAt"] = now_utc()
            process = run.get("process")
            process_kind = run.get("processKind")
            self._persist_run(run)
        if isinstance(process, subprocess.Popen) and process_kind in {None, "preparation"}:
            self._terminate_process_group(process, grace=1.0)
        return self.get_run(run_id)


class SimRequestHandler(BaseHTTPRequestHandler):
    server_version = "SimLocal/0.1"
    sys_version = ""

    @property
    def state(self) -> AppState:
        return self.server.app_state  # type: ignore[attr-defined]

    def _headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'")

    def _json(self, status: int, data: Any) -> None:
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._headers()
        self.end_headers()
        self.wfile.write(raw)

    def _error(self, status: int, code: str, message: str) -> None:
        self._json(status, {"error": {"code": code, "message": message}})

    def _host_allowed(self) -> bool:
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def _origin_allowed(self) -> bool:
        return self.headers.get("Origin") == f"http://127.0.0.1:{self.server.server_port}"

    def _authorized(self) -> bool:
        return secrets.compare_digest(self.headers.get("X-Sim-Access-Key", ""), self.state.access_key)

    def _csrf_valid(self) -> bool:
        return secrets.compare_digest(self.headers.get("X-Sim-CSRF", ""), self.state.csrf_token)

    def _body(self) -> dict[str, Any]:
        if self.headers.get_content_type() != "application/json":
            raise ValueError("Content-Type must be application/json")
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise ValueError("invalid Content-Length") from error
        if size < 1 or size > MAX_JSON_BYTES:
            raise ValueError(f"request body must be from 1 byte to {MAX_JSON_BYTES} bytes")
        raw = self.rfile.read(size)
        result = loads_strict(raw)
        if not isinstance(result, dict):
            raise ValueError("request JSON must be an object")
        return result

    @staticmethod
    def _legacy_worker_bytes() -> bytes:
        """Serve the exact vendored ELK worker, split only for Git transport.

        No download or CDN occurs at runtime. The assembled bytes are checked
        against the SHA-256 of the user-supplied YadiLab legacy worker.
        """
        parts = [
            ROOT / "webapp" / "legacy" / "vendor" / f"elk-worker-part-{i:02d}.txt"
            for i in range(25)
        ]
        if not all(path.is_file() and not path.is_symlink() for path in parts):
            raise FileNotFoundError("complete pinned ELK worker is unavailable")
        body = b"".join(path.read_bytes() for path in parts)
        if hashlib.sha256(body).hexdigest() != (
            "275e6caf4af71c06f5afd673939bdb4c9a0edf6ad97b32476cb7bc6cfdc09d86"
        ):
            raise RuntimeError("local ELK worker SHA256 mismatch")
        return body

    def _legacy_asset(self, path: str) -> tuple[bytes, str] | None:
        """Explicit same-origin legacy UI assets; no arbitrary path traversal."""
        allowed = {
            "styles.css", "sim-overrides.css", "sim-ui.js", "sim-adapter.js",
            "documentation-layout.js", "documentation-rail-router.js",
            "sim-import.js", "sim-fault-lab.js", "sim-kernel-replay.js", "sim-training.js",
            "model.js", "canvas.js", "ui/dom.js", "ui/workspace-panels.js",
            "features/layout/elk.js", "vendor/elk-api.js",
            "vendor/ELK-LICENSE.md", "vendor/NOTICE.md",
        }
        relative = path.removeprefix("/legacy/")
        if path == "/legacy/vendor/elk-worker.js":
            return self._legacy_worker_bytes(), "text/javascript; charset=utf-8"
        if relative not in allowed:
            return None
        file_path = ROOT / "webapp" / "legacy" / relative
        if file_path.is_symlink() or not file_path.is_file():
            raise FileNotFoundError("missing declared local UI asset")
        mime = {
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".md": "text/plain; charset=utf-8",
        }[file_path.suffix]
        return file_path.read_bytes(), mime

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_allowed():
            self._error(HTTPStatus.FORBIDDEN, "HOST_REJECTED", "Sim accepts requests only through 127.0.0.1")
            return
        path = urlsplit(self.path).path
        if path in {"/", "/v3", "/legacy", "/classic", "/advanced"}:
            if path in {"/", "/v3", "/legacy"}:
                # Original YadiLab HTML and CSS are loaded intact. Only
                # same-origin URLs, product branding, CSRF and the module
                # entrypoint are rebound to Sim (never the Python legacy API).
                raw = (ROOT / "webapp" / "legacy" / "index.html").read_text(
                    encoding="utf-8"
                )
                raw = raw.replace("{{APP_NAME}}", "Sim")
                # The reference HTML remains byte-identical on disk, but its
                # legacy file-format claim would be false with Sim v3's
                # source-validated project store and .sim JSON export.
                raw = raw.replace(
                    'accept=".yadilab,application/json,.json,',
                    'accept=".sim,application/json,.json,'
                )
                raw = raw.replace(
                    "Spara skriver riktiga <code>.yadilab</code>-filer på din dator via den lokala servern.",
                    "Spara lagrar v3-projekt i Sims lokala projektarkiv. "
                    "Exportera JSON hämtar en .sim-kopia till datorn."
                )
                # The faithful legacy source HTML stays untouched on disk.
                # Add a discoverable link to the real, operational DHCP
                # capture tool in the advanced workspace at response time.
                original_save = '<button id="save-project" class="btn btn-primary" type="button">Spara projekt</button>'
                if raw.count(original_save) != 1:
                    raise RuntimeError("legacy application toolbar source changed")
                raw = raw.replace(
                    original_save,
                    '<a class="btn btn-outline" href="/advanced" '
                    'title="Analysera verklig DHCP-trafik från PCAP">DHCP-PCAP</a>'
                    + original_save,
                )
                raw = raw.replace('href="/styles.css"', 'href="/legacy/styles.css"')
                raw = raw.replace(
                    '<script src="/vendor/elk-api.js"></script>',
                    '<script src="/legacy/vendor/elk-api.js"></script>'
                )
                raw = raw.replace(
                    '<script type="module" src="/app.js"></script>',
                    '<script type="module" src="/legacy/sim-ui.js"></script>'
                )
                raw = raw.replace(
                    "</head>",
                    '<link rel="stylesheet" href="/legacy/sim-overrides.css">\n'
                    '<link rel="icon" type="image/svg+xml" href="/favicon.svg">\n</head>'
                )
                raw = raw.replace(
                    "<body>",
                    '<body data-csrf-token="{{CSRF_TOKEN}}">'
                )
            else:
                page = "v3.html" if path == "/advanced" else "index.html"
                raw = (ROOT / "webapp" / page).read_text(encoding="utf-8")
            # Same-origin, source-pinned lifecycle script, independent of the
            # original Legacy HTML. Every editor tab owns its own lease.
            raw = raw.replace("</body>",
                '<script defer src="/ui-lifecycle.js"></script>\n</body>')
            raw = raw.replace("{{CSRF_TOKEN}}", html.escape(self.state.csrf_token, quote=True))
            body = raw.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._headers()
            self.end_headers()
            self.wfile.write(body)
            return
        if path.startswith("/legacy/"):
            try:
                legacy = self._legacy_asset(path)
            except (FileNotFoundError, RuntimeError) as error:
                self._error(HTTPStatus.SERVICE_UNAVAILABLE, "LEGACY_ASSET_INVALID", str(error))
                return
            if legacy is not None:
                body, mime = legacy
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(body)))
                self._headers()
                self.end_headers()
                self.wfile.write(body)
                return
        assets = {"/styles.css": "styles.css", "/app.js": "app.js", "/typed-editor.js": "typed-editor.js", "/v3.css": "v3.css", "/v3.js": "v3.js", "/ui-lifecycle.js": "ui-lifecycle.js", "/favicon.svg": "favicon.svg"}
        if path in assets:
            asset = ROOT / "webapp" / assets[path]
            body = asset.read_bytes()
            content_type = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml"}[asset.suffix]
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self._headers()
            self.end_headers()
            self.wfile.write(body)
            return
        if not path.startswith("/api/"):
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "route not found")
            return
        if path != "/api/health" and not self._authorized():
            self._error(HTTPStatus.UNAUTHORIZED, "ACCESS_KEY_REQUIRED", "enter the temporary key printed by the local server")
            return
        try:
            if path == "/api/health":
                self._json(HTTPStatus.OK, {"status": "ready", "engine": self.state.engine_info(), "product": "Sim"})
            elif path == "/api/fact-schema-v3":
                from .semantic_v3 import FACT_SCHEMAS_PATH
                self._json(HTTPStatus.OK, json.loads(FACT_SCHEMAS_PATH.read_text(encoding="utf-8")))
            elif path == "/api/capabilities":
                self._json(HTTPStatus.OK, self.state.capability_summary())
            elif path == "/api/scenarios":
                self._json(HTTPStatus.OK, {"statusNote": SCENARIO_INDEX["statusNote"], "items": self.state.scenarios_list()})
            elif path.startswith("/api/scenarios/") and path.endswith("/document"):
                scenario_id = path.split("/")[-2]
                scenario = next((item for item in self.state.scenarios if item["id"] == scenario_id), None)
                if scenario is None:
                    raise KeyError("scenario was not found")
                document = json.loads((ROOT / scenario["document"]).read_text(encoding="utf-8"))
                self._json(HTTPStatus.OK, {"document": validate_document(document, self.state.inventory)})
            elif path == "/api/models":
                query = parse_qs(urlsplit(self.path).query)
                term = query.get("q", [""])[0][:120]
                offset = max(0, min(int(query.get("offset", ["0"])[0]), 100_000))
                limit = max(1, min(int(query.get("limit", ["100"])[0]), 200))
                self._json(HTTPStatus.OK, self.state.model_list(term, offset, limit))
            elif path == "/api/projects":
                self._json(HTTPStatus.OK, {"items": self.state.list_projects()})
            elif path == "/api/runs":
                self._json(HTTPStatus.OK, {"items": self.state.list_runs()})
            elif path.startswith("/api/projects/"):
                project_id = path.rsplit("/", 1)[-1]
                self._json(HTTPStatus.OK, self.state.load_project(project_id))
            elif path.startswith("/api/runs/") and path.endswith("/icmp-replies"):
                run_id = path.split("/")[-2]
                self._json(HTTPStatus.OK, self.state.observed_icmp_replies(run_id))
            elif path.startswith("/api/runs/") and path.endswith("/arp-counters"):
                run_id = path.split("/")[-2]
                self._json(HTTPStatus.OK, self.state.observed_arp_counters(run_id))
            elif path.startswith("/api/runs/") and path.endswith("/ethernet-pcap"):
                run_id = path.split("/")[-2]
                self._json(HTTPStatus.OK, self.state.observed_ethernet_pcap(run_id))
            elif path.startswith("/api/runs/") and path.endswith("/cable-hops"):
                run_id = path.split("/")[-2]
                self._json(HTTPStatus.OK, self.state.observed_run_cable_hops(run_id))
            elif path.startswith("/api/runs/") and path.endswith("/observations"):
                run_id = path.split("/")[-2]
                self._json(HTTPStatus.OK, self.state.observed_run_timeline(run_id))
            elif path.startswith("/api/runs/") and path.endswith("/evidence"):
                run_id = path.split("/")[-2]
                with self.state.archive_run_evidence(run_id) as archive:
                    archive.seek(0, os.SEEK_END)
                    byte_count = archive.tell()
                    archive.seek(0)
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/gzip")
                    self.send_header("Content-Disposition", f'attachment; filename="sim-evidence-{run_id}.tar.gz"')
                    self.send_header("Content-Length", str(byte_count))
                    self._headers()
                    self.end_headers()
                    shutil.copyfileobj(archive, self.wfile, length=65536)
            elif path.startswith("/api/runs/"):
                run_id = path.rsplit("/", 1)[-1]
                self._json(HTTPStatus.OK, self.state.get_run(run_id))
            else:
                self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "route not found")
        except KeyError as error:
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", str(error))
        except RuntimeError as error:
            self._error(HTTPStatus.CONFLICT, "EVIDENCE_UNAVAILABLE", str(error))
        except (ValueError, DocumentError) as error:
            self._error(HTTPStatus.BAD_REQUEST, getattr(error, "code", "INVALID_REQUEST"), str(error))

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_allowed() or not self._origin_allowed():
            self._error(HTTPStatus.FORBIDDEN, "ORIGIN_REJECTED", "mutating API calls must originate from this local Sim page")
            return
        if not self._csrf_valid():
            self._error(HTTPStatus.FORBIDDEN, "CSRF_REJECTED", "missing or invalid local request token")
            return
        if not self._authorized():
            self._error(HTTPStatus.UNAUTHORIZED, "ACCESS_KEY_REQUIRED", "enter the temporary key printed by the local server")
            return
        path = urlsplit(self.path).path
        try:
            payload = self._body()
            if path == "/api/auth/check":
                self._json(HTTPStatus.OK, {"authenticated": True, "engine": self.state.engine_info()})
            elif path == "/api/ui/session":
                if set(payload) != {"action", "tabId"}:
                    raise ValueError("browser lease accepts only action and tabId")
                result = self.server.ui_tabs.update(payload["action"], payload["tabId"])
                self._json(HTTPStatus.OK, result)
            elif path == "/api/tools/dhcp-pcap/analyze":
                raw, pool = decode_dhcp_pcap_upload(payload)
                self._json(HTTPStatus.OK, analyze_dhcp_pcap(raw, expected_pool=pool))
            elif path == "/api/projects/validate":
                if set(payload) != {"project"} or not isinstance(payload["project"], dict):
                    raise ValueError("project validation requires one project object")
                project = payload["project"]
                document = validate_document(project.get("document"), self.state.inventory)
                layout = _project_layout(
                        project.get("viewLayout", {}), _document_device_ids(document),
                        {r["id"]: (r["sourceId"], r["targetId"]) for r in document.get("relations", [])},
                        document["id"])
                readiness = engine_binding_readiness(document, self.state.inventory)
                source_sha256 = hashlib.sha256(json.dumps(
                    document, sort_keys=True, ensure_ascii=False,
                    separators=(",", ":"), allow_nan=False,
                ).encode("utf-8")).hexdigest()
                self._json(HTTPStatus.OK, {
                    "document": document, "viewLayout": layout,
                    "sourceDocumentSha256": source_sha256, **readiness,
                })
            elif path == "/api/projects/migrate":
                if set(payload) not in ({"document"}, {"document", "targetVersion"}):
                    raise ValueError("migration accepts document and optional targetVersion")
                source = validate_document(payload["document"], self.state.inventory)
                target = payload.get("targetVersion", 2)
                if type(target) is not int or target not in {2, 3}:
                    raise ValueError("unsupported migration target version")
                if target == 2 and source["schemaVersion"] == 1:
                    migrated = migrate_v1_to_v2(source, self.state.inventory)
                elif target == 3 and source["schemaVersion"] == 1:
                    migrated = migrate_v1_to_v3(source, self.state.inventory)
                elif target == 3 and source["schemaVersion"] == 2:
                    migrated = migrate_v2_to_v3(source, self.state.inventory)
                elif target == source["schemaVersion"]:
                    migrated = source
                else:
                    raise ValueError("downgrade is not a lossless migration")
                self._json(HTTPStatus.OK, {"document": migrated, "schemaVersion": target,
                                           "sourceSchemaVersion": source["schemaVersion"],
                                           "losslessMigration": True, "losslessV1Migration": source["schemaVersion"] == 1})
            elif path == "/api/projects/save":
                self._json(HTTPStatus.OK, self.state.save_project(payload))
            elif path == "/api/projects/layout":
                self._json(HTTPStatus.OK, self.state.save_project_layout(payload))
            elif path == "/api/export/spreadsheet":
                if set(payload) != {"document","format"}:
                    raise ValueError("documentation export requires a source document and format")
                fmt=payload["format"]
                if not isinstance(fmt,str) or fmt not in {"xlsx","ods"}:
                    raise ValueError("supported documentation formats: xlsx, ods")
                source=validate_document(payload["document"],self.state.inventory)
                if source["schemaVersion"]!=3:
                    raise ValueError("source-only XLSX/ODS export requires v3")
                from .documentation_workbook import export_documentation
                raw=export_documentation(source,fmt)
                self._json(HTTPStatus.OK,{
                    "filename":"network-documentation."+fmt,
                    "contentBase64":base64.b64encode(raw).decode("ascii"),
                    "sha256":hashlib.sha256(raw).hexdigest(),
                    "sourceDocumentId":source["id"],
                    "sourceRevision":source["revision"],
                    "claim":"SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE",
                    "excludesViewLayout":True
                })
            elif path == "/api/runs":
                self._json(HTTPStatus.ACCEPTED, self.state.start_run(payload))
            elif path == "/api/probes/icmp":
                self._json(HTTPStatus.ACCEPTED, self.state.start_icmp_probe(payload))
            elif path == "/api/probes/link-fault":
                self._json(HTTPStatus.ACCEPTED, self.state.start_link_fault_probe(payload))
            elif path == "/api/import/inspect":
                if set(payload) != {"files"}:
                    raise ValueError("import inspection accepts only a files array")
                files = payload.get("files")
                if not isinstance(files, list) or not files or len(files) > 20:
                    raise ValueError("select 1–20 source files")
                reports = []
                names: set[str] = set()
                total = 0
                for item in files:
                    name, raw = decode_upload(item)
                    if name in names:
                        raise DocumentImportError("DUPLICATE_FILENAME", f"source file name {name!r} occurs more than once")
                    names.add(name)
                    total += len(raw)
                    if total > 16 * 1024 * 1024:
                        raise DocumentImportError("UPLOAD_SIZE_LIMIT", "the combined import exceeds 16 MiB")
                    reports.append(inspect_document(name, raw))
                self._json(HTTPStatus.OK, {"files": reports})
            elif path == "/api/import/apply":
                self._json(HTTPStatus.OK, apply_import(payload, self.state.inventory))
            elif path.startswith("/api/runs/") and path.endswith("/cancel"):
                run_id = path.split("/")[-2]
                self._json(HTTPStatus.ACCEPTED, self.state.cancel_run(run_id))
            elif path.startswith("/api/runs/") and path.endswith("/delete"):
                run_id = path.split("/")[-2]
                self._json(HTTPStatus.OK, self.state.delete_completed_run(run_id))
            else:
                self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "route not found")
        except RuntimeError as error:
            self._error(HTTPStatus.CONFLICT, "REVISION_CONFLICT", str(error))
        except KeyError as error:
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", str(error))
        except DocumentError as error:
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, error.code, error.message)
        except DocumentImportError as error:
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, error.code, error.message)
        except (ValueError, TypeError, json.JSONDecodeError) as error:
            self._error(HTTPStatus.BAD_REQUEST, "INVALID_REQUEST", str(error))
        except subprocess.TimeoutExpired as error:
            self._error(HTTPStatus.GATEWAY_TIMEOUT, "EXTENSION_BUILD_TIMEOUT", str(error))

    def log_message(self, format: str, *args: Any) -> None:
        sys.stderr.write(f"[{now_utc()}] {self.address_string()} {format % args}\n")


class SimHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], state: AppState):
        self.app_state = state
        self.ui_tabs = BrowserTabLeases()
        self._ui_watcher_stop = threading.Event()
        self._ui_watcher: threading.Thread | None = None
        super().__init__(address, SimRequestHandler)

    def watch_last_tab(self) -> None:
        """Opt in only for packaged local ./Sim, never web tests by default."""
        if self._ui_watcher is not None:
            return

        def run() -> None:
            while not self._ui_watcher_stop.wait(1.0):
                with self.app_state.lock:
                    active = self.app_state._active_run_count()
                if self.ui_tabs.claim_exit_if_idle(active_runs=active):
                    print("Last Sim browser tab closed; stopping owned service and runs.",
                          flush=True)
                    # Called from a DIFFERENT thread from serve_forever, as
                    # required by BaseServer.shutdown's threading contract.
                    self.shutdown()
                    return

        self._ui_watcher = threading.Thread(target=run,
            daemon=True, name="sim-last-tab-watch")
        self._ui_watcher.start()

    def server_close(self) -> None:
        self._ui_watcher_stop.set()
        try:
            self.app_state.shutdown()
        finally:
            super().server_close()

    def shutdown(self) -> None:
        super().shutdown()
        self.app_state.shutdown()


def bind_local_server(host: str, port: int, state: AppState, *,
                      auto_port: bool = False) -> SimHTTPServer:
    """Only try binding local ports; never inspect or terminate another process.

    Auto-selection is opt-in from the packaged ./Sim launcher and only when
    the user did not select an explicit --port. A competing old Sim may hold
    8765, but it does not own any right to force the new app to exit.
    """
    if host != "127.0.0.1":
        raise ValueError("the local application binds only to 127.0.0.1")
    if type(port) is not int or not (1 <= port <= 65535):
        raise ValueError("port must be an integer from 1 through 65535")
    last_port = min(65535, port + 9) if auto_port else port
    for candidate in range(port, last_port + 1):
        try:
            server = SimHTTPServer((host, candidate), state)
        except OSError as error:
            if error.errno != errno.EADDRINUSE or candidate == last_port:
                if error.errno == errno.EADDRINUSE and auto_port:
                    raise OSError(errno.EADDRINUSE,
                        f"all localhost ports {port}–{last_port} are occupied; "
                        "close an unused instance or supply --port manually") from error
                raise
            continue
        if candidate != port:
            print(f"Local port {port} is occupied. Sim selected {candidate} "
                  "without stopping the existing service.", flush=True)
        return server
    raise AssertionError("bounded localhost bind loop exhausted unexpectedly")


def serve(host: str = "127.0.0.1", port: int = 8765,
          engine_root: Path | None = None, data_root: Path | None = None,
          *, auto_port: bool = False) -> None:
    if host != "127.0.0.1":
        raise ValueError("the local application binds only to 127.0.0.1")
    engine = engine_root or Path(os.environ.get("SIM_ENGINE_ROOT", "/workspace/Sim-engine"))
    storage = data_root or Path(os.environ.get("SIM_DATA_DIR", str(ROOT / "work" / "app-data")))
    access_key = secrets.token_urlsafe(36)
    csrf_token = secrets.token_urlsafe(32)
    state = AppState(engine, storage, access_key, csrf_token)
    server = bind_local_server(host, port, state, auto_port=auto_port)
    # A forked/test server must not stop itself merely because a browser tab
    # visited it. Only the trusted packaged Linux launcher opts in.
    if os.environ.get("SIM_EXIT_WITH_LAST_TAB") == "1":
        server.watch_last_tab()
    print(f"Sim local URL: http://127.0.0.1:{server.server_port}", flush=True)
    print(f"Sim temporary access key: {access_key}", flush=True)
    print(f"Sim data directory: {state.data_root}", flush=True)
    print(f"Sim engine available: {state.engine_info()['available']}", flush=True)
    # Closing a Linux terminal delivers SIGHUP; service managers usually
    # deliver SIGTERM. Default Python termination would skip server_close()
    # and strand the native runner's process group. Convert both to a normal
    # unwind, restoring previous signal handlers before returning.
    previous_handlers = {}
    if threading.current_thread() is threading.main_thread():
        def stop_from_terminal(_signal_number: int, _frame: Any) -> None:
            raise KeyboardInterrupt

        for signum in (signal.SIGHUP, signal.SIGTERM):
            previous_handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, stop_from_terminal)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nStopping Sim local service and its owned subprocesses.", flush=True)
    finally:
        for signum, previous in previous_handlers.items():
            signal.signal(signum, previous)
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=None,
                        help="force a specific local port; disables automatic fallback")
    parser.add_argument("--auto-port", action="store_true",
                        help="if default port is busy, try 9 subsequent localhost ports")
    parser.add_argument("--engine-root", type=Path)
    parser.add_argument("--data-dir", type=Path)
    args = parser.parse_args(argv)
    selected_port = args.port if args.port is not None else 8765
    if not (1 <= selected_port <= 65535):
        parser.error("--port must be from 1 to 65535")
    try:
        serve(args.host, selected_port, args.engine_root, args.data_dir,
              auto_port=args.auto_port and args.port is None)
    except OSError as error:
        print(f"Sim could not start: {error}", file=sys.stderr)
        return 2
    except ValueError as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
