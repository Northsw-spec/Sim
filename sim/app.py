"""Local Chrome application service for Sim.

The web process owns projects, validation, imports and OMNeT++ process control.
It has no network protocol simulator: every run is delegated to the real
version-pinned OMNeT++/INET runner.
"""

from __future__ import annotations

import argparse
import copy
import fcntl
import hashlib
import html
import json
import math
import os
import re
import resource
import secrets
import shlex
import signal
import stat
import subprocess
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
from .semantic import migrate_v1_to_v2
from .domain import DocumentError, validate_document
from .importers import ImportError as DocumentImportError, decode_upload, inspect_document
from .assess import validate_expectations
from tools.verify_evidence import EvidenceVerificationError, verify_evidence


ROOT = Path(__file__).resolve().parents[1]
INVENTORY_PATH = ROOT / "capabilities" / "inet-4.7.0.json"
SCENARIOS_PATH = ROOT / "capabilities" / "scenarios.json"
SCENARIO_INDEX = json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))
# The import API carries files as base64 within one JSON request. Allow the
# encoded form of its 16 MiB combined raw-file limit plus normal JSON overhead.
MAX_JSON_BYTES = 24 * 1024 * 1024
ID_RE = re.compile(r"^[0-9a-f]{32}$")

MODEL_PROFILES = {
    "inet.node.inet.StandardHost": {"title": "StandardHost", "gateSizes": {"ethg": 1}, "parameters": {}},
    "inet.node.ethernet.EthernetSwitch": {"title": "EthernetSwitch", "gateSizes": {"ethg": 2}, "parameters": {"hasStp": False}},
    "inet.node.inet.OspfRouter": {"title": "OspfRouter", "gateSizes": {"ethg": 2}, "parameters": {}},
}


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _document_device_ids(document: dict[str, Any]) -> set[str]:
    key = "devices" if document.get("schemaVersion") == 2 else "modules"
    return {entry["id"] for entry in document[key]}


def _project_layout(value: Any, module_ids: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - {"positions", "zoom"}:
        raise ValueError("viewLayout must contain only positions and zoom")
    positions = value.get("positions", {})
    if not isinstance(positions, dict):
        raise ValueError("viewLayout.positions must be an object")
    clean: dict[str, dict[str, float]] = {}
    for module_id, position in positions.items():
        if module_id not in module_ids or not isinstance(position, dict) or set(position) != {"x", "y"}:
            raise ValueError("viewLayout positions must refer to existing modules and contain x/y")
        x, y = position["x"], position["y"]
        if not _finite_number(x) or not _finite_number(y) or abs(x) > 100_000 or abs(y) > 100_000:
            raise ValueError("viewLayout positions must be finite and within ±100000")
        clean[module_id] = {"x": float(x), "y": float(y)}
    zoom = value.get("zoom", 1)
    if not _finite_number(zoom) or zoom < 0.1 or zoom > 5:
        raise ValueError("viewLayout.zoom must be from 0.1 to 5")
    return {"positions": clean, "zoom": float(zoom)}


class AppState:
    ACTIVE_RUN_STATUSES = {"QUEUED", "PREPARING", "RUNNING"}
    TERMINAL_RUN_STATUSES = {"SCENARIO_VERIFIED", "CUSTOM_ASSERTIONS_PASSED", "SCENARIO_REJECTED", "ENGINE_TESTED", "ENGINE_ERROR", "INVALID_MODEL", "TIMEOUT", "NOT_OBSERVABLE", "CANCELLED", "RESOURCE_LIMIT", "INTERRUPTED"}
    MAX_ACTIVE_RUNS = 2
    MAX_TOTAL_RUNS = 500
    MAX_RUN_BYTES = 256 * 1024 * 1024
    MAX_RUN_METADATA_BYTES = 128 * 1024
    MAX_TOTAL_RUN_BYTES = 4 * 1024 * 1024 * 1024
    MAX_RUNNER_OUTPUT_BYTES = 1024 * 1024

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

    @staticmethod
    def _terminate_process_group(process: subprocess.Popen[Any], grace: float = 2.0) -> None:
        pgid = process.pid
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            process.wait()
            return
        deadline = time.monotonic() + grace
        group_exists = True
        while time.monotonic() < deadline:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                group_exists = False
                break
            time.sleep(0.05)
        if group_exists:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            process.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()

    @staticmethod
    def _set_preparation_process_resources() -> None:
        resource.setrlimit(resource.RLIMIT_CPU, (185, 186))
        resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024, 256 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_AS, (4 * 1024 * 1024 * 1024, 4 * 1024 * 1024 * 1024))

    @staticmethod
    def _terminate_group_id(pgid: int, grace: float = 2.0) -> None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.05)
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass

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
            "libINET.so": (library, pin.get("inetLibrarySha256")),
            "opp_run": (opp_run, pin.get("oppRunSha256")),
            "opp_env": (opp_env, pin.get("oppEnvSha256")),
            "activate.sh": (activation, pin.get("activateScriptSha256")),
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
        artifacts_match = bool(pin) and all(artifact_hashes[name] == expected for name, (_, expected) in artifact_specs.items())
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
            "discoveredDeclarations": len(self.inventory["declarations"]),
            "productModules": self.inventory.get("productModules", []),
            "statusNote": "DISCOVERED_UPSTREAM means a NED declaration exists; it does not mean the model compiles or is scenario verified.",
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

    def list_projects(self) -> list[dict[str, Any]]:
        projects = []
        for path in self.projects_root.glob("*.json"):
            if path.is_symlink() or not ID_RE.fullmatch(path.stem):
                continue
            try:
                if path.stat().st_size > 4 * 1024 * 1024:
                    continue
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            projects.append({"id": path.stem, "name": data.get("name", "Untitled"), "revision": data.get("document", {}).get("revision", 0), "updatedAt": data.get("updatedAt")})
        return sorted(projects, key=lambda item: item.get("updatedAt") or "", reverse=True)

    def load_project(self, project_id: str) -> dict[str, Any]:
        if not ID_RE.fullmatch(project_id):
            raise KeyError("invalid project id")
        directory_fd = os.open(self.projects_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            project = self._read_project_at(directory_fd, f"{project_id}.json")
        finally:
            os.close(directory_fd)
        document = validate_document(project.get("document"), self.inventory)
        layout = _project_layout(project.get("viewLayout", {}), _document_device_ids(document))
        return {"id": project_id, "name": project.get("name", "Untitled"), "document": document, "viewLayout": layout, "updatedAt": project.get("updatedAt")}

    def save_project(self, payload: dict[str, Any]) -> dict[str, Any]:
        if set(payload) - {"projectId", "baseRevision", "name", "document", "viewLayout"}:
            raise ValueError("unsupported project fields")
        document = validate_document(payload.get("document"), self.inventory)
        name = payload.get("name", "Nytt nätverkslabb")
        if not isinstance(name, str) or not name.strip() or len(name) > 120 or any(ord(char) < 32 for char in name):
            raise ValueError("project name must be 1–120 printable characters")
        layout = _project_layout(payload.get("viewLayout", {}), {module["id"] for module in document["modules"]})
        project_id = payload.get("projectId")
        is_new = project_id is None
        if is_new:
            project_id = uuid.uuid4().hex
        elif not isinstance(project_id, str) or not ID_RE.fullmatch(project_id):
            raise ValueError("invalid project id")
        with self._project_transaction(project_id) as directory_fd:
            current_revision = 0
            if not is_new:
                current = self._read_project_at(directory_fd, f"{project_id}.json")
                current_revision = current.get("document", {}).get("revision")
                if payload.get("baseRevision") != current_revision:
                    raise RuntimeError("project changed on disk; reload it before saving")
            document = dict(document)
            document["revision"] = current_revision + 1
            project = {"schemaVersion": 1, "id": project_id, "name": name.strip(), "document": document, "viewLayout": layout, "updatedAt": now_utc()}
            rendered = json.dumps(project, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
            temporary_name = f".{project_id}.{secrets.token_hex(8)}.tmp"
            descriptor = os.open(temporary_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory_fd)
            try:
                with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                    stream.write(rendered)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary_name, f"{project_id}.json", src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
                os.fsync(directory_fd)
            finally:
                try:
                    os.unlink(temporary_name, dir_fd=directory_fd)
                except FileNotFoundError:
                    pass
        return {"id": project_id, "name": project["name"], "revision": document["revision"], "updatedAt": project["updatedAt"], "document": document, "viewLayout": layout}

    @contextmanager
    def _project_transaction(self, project_id: str):
        directory_fd = os.open(self.projects_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        lock_fd = -1
        try:
            lock_fd = os.open(f".{project_id}.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory_fd)
            if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
                raise RuntimeError("project lock is not a regular file")
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            yield directory_fd
        finally:
            if lock_fd >= 0:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)
            os.close(directory_fd)

    @staticmethod
    def _read_project_at(directory_fd: int, filename: str) -> dict[str, Any]:
        try:
            descriptor = os.open(filename, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=directory_fd)
        except OSError as error:
            if error.errno in {2, 40}:
                raise KeyError("project was not found") from error
            raise
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 4 * 1024 * 1024:
                raise KeyError("project was not found")
            return json.load(stream)

    def _ensure_extension(self, extension_name: str, run_id: str, cancel_file: Path) -> Path:
        with self.lock:
            existing = self.extensions.get(extension_name)
        if existing and existing.is_file():
            return existing
        if extension_name != "SimStpObserver":
            raise RuntimeError(f"no builder is registered for product extension {extension_name!r}")
        while not self.extension_lock.acquire(timeout=0.1):
            if cancel_file.exists() or self._shutting_down.is_set():
                raise InterruptedError("run cancelled while waiting to prepare the product extension")
        try:
            with self.lock:
                existing = self.extensions.get(extension_name)
            if existing and existing.is_file():
                return existing
            command = [sys.executable, str(ROOT / "tools" / "build_product_extension.py"), "--engine-root", str(self.engine_root), "--output", str(self.extensions_root)]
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
        used = {module["nedType"] for module in document["modules"]}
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

    def _run_worker(self, run_id: str, request: dict[str, Any], run_root: Path) -> None:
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
            compile_document(document, self.inventory)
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
                manifests = list((run_root / "engine-evidence").glob("scenario-*/manifest.json"))
                if len(manifests) != 1:
                    final_status = "ENGINE_ERROR"
                    final_error = "expected exactly one immutable engine manifest; " + tail
                else:
                    manifest_path = manifests[0]
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    claimed_status = manifest.get("status")
                    source_hashes_match = (
                        manifest.get("sourceDocumentSha256") == hashlib.sha256(document_path.read_bytes()).hexdigest()
                        and manifest.get("sourceExpectationsSha256") == hashlib.sha256(expectations_path.read_bytes()).hexdigest()
                    )
                    if not source_hashes_match:
                        final_status = "NOT_OBSERVABLE"
                        final_error = "runner inputs do not match the immutable run snapshots"
                    elif claimed_status in {"SCENARIO_VERIFIED", "ENGINE_TESTED"}:
                        if process.returncode != 0 or manifest.get("exitCode") != 0:
                            final_status = "ENGINE_ERROR"
                            final_error = "runner reported success despite a failed process"
                        elif claimed_status == "SCENARIO_VERIFIED":
                            try:
                                verify_evidence(manifest_path, INVENTORY_PATH, self.engine_root)
                            except (EvidenceVerificationError, ValueError, OSError, KeyError, TypeError) as error:
                                final_status = "NOT_OBSERVABLE"
                                final_error = "independent raw-evidence verification failed: " + str(error)
                            else:
                                final_status = "SCENARIO_VERIFIED" if request.get("scenarioId") else "CUSTOM_ASSERTIONS_PASSED"
                        else:
                            final_status = "ENGINE_TESTED"
                    elif claimed_status in {"SCENARIO_REJECTED", "ENGINE_ERROR", "TIMEOUT", "NOT_OBSERVABLE", "CANCELLED", "RESOURCE_LIMIT"}:
                        final_status = claimed_status
                    else:
                        final_status = "ENGINE_ERROR"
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

    def start_run(self, request: dict[str, Any]) -> dict[str, Any]:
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
        if has_document:
            validate_document(request["document"], self.inventory)
        elif "expectations" in request:
            raise ValueError("custom expectations require a document")
        if not has_scenario:
            validate_expectations(request.get("expectations", {"schemaVersion": 1, "assertions": []}))
        evaluation_mode = "REPAIR" if has_scenario and has_document else "REFERENCE" if has_scenario else "EXPLORATION"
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
            self.runs[run_id] = record
            self._persist_run(record)
            worker = threading.Thread(target=self._run_worker, args=(run_id, copy.deepcopy(request), run_root), name=f"sim-run-{run_id[:8]}", daemon=False)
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


def _mapped_value(row: dict[str, Any], index: Any, field: str, required: bool = False) -> tuple[Any, str | None]:
    if index is None:
        if required:
            raise ValueError(f"a source column must be mapped to {field}")
        return None, None
    if not isinstance(index, int) or isinstance(index, bool) or index < 0 or index >= len(row["values"]):
        raise ValueError(f"invalid source column index for {field}")
    if index in row.get("formulas", {}):
        raise ValueError(f"formula cell {row['cells'][index]} was not executed and cannot be applied to {field}")
    value = row["values"][index]
    if required and (value is None or value == ""):
        raise ValueError(f"required value for {field} is empty at {row['cells'][index]}")
    return value, row["cells"][index]


def _json_field(value: Any, field: str, default: dict[str, Any]) -> dict[str, Any]:
    if value in (None, ""):
        return default
    try:
        result = json.loads(value) if isinstance(value, str) else value
    except json.JSONDecodeError as error:
        raise ValueError(f"{field} must contain JSON: {error}") from error
    if not isinstance(result, dict):
        raise ValueError(f"{field} must be a JSON object")
    return result


def apply_import(payload: dict[str, Any], inventory: dict[str, Any]) -> dict[str, Any]:
    if set(payload) != {"document", "files", "mappings"}:
        raise ValueError("import apply requires document, files, and explicit mappings")
    document = copy.deepcopy(validate_document(payload["document"], inventory))
    if document["schemaVersion"] != 1:
        raise DocumentImportError("IMPORT_V2_NOT_SUPPORTED", "structured import requires a dedicated v2 import plan")
    files = payload["files"]
    mappings = payload["mappings"]
    if not isinstance(files, list) or not files or len(files) > 20 or not isinstance(mappings, list) or not mappings:
        raise ValueError("select 1–20 files and at least one explicit mapping")
    inspected: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    for item in files:
        name, raw = decode_upload(item)
        total_bytes += len(raw)
        if total_bytes > 16 * 1024 * 1024:
            raise DocumentImportError("UPLOAD_SIZE_LIMIT", "the combined import exceeds 16 MiB")
        if name in inspected:
            raise DocumentImportError("DUPLICATE_FILENAME", f"source file name {name!r} occurs more than once")
        inspected[name] = inspect_document(name, raw)
    candidate = copy.deepcopy(document)
    imported_modules: list[dict[str, Any]] = []
    imported_links: list[dict[str, Any]] = []
    receipt_rows: list[dict[str, Any]] = []
    allowed_device_fields = {"id", "nedType", "nedName", "gateSizes", "parameters"}
    allowed_link_fields = {"id", "sourceModuleId", "sourceGate", "sourceIndex", "destinationModuleId", "destinationGate", "destinationIndex", "channelType", "channelParameters"}
    for mapping in mappings:
        if not isinstance(mapping, dict) or set(mapping) != {"fileName", "tableIndex", "target", "columns"}:
            raise ValueError("each mapping must contain fileName, tableIndex, target, and columns")
        report = inspected.get(mapping["fileName"])
        target = mapping["target"]
        columns = mapping["columns"]
        index = mapping["tableIndex"]
        if report is None or not isinstance(index, int) or index < 0 or index >= len(report["tables"]):
            raise ValueError("mapping refers to a file or table that was not inspected")
        if target not in {"devices", "links"} or not isinstance(columns, dict):
            raise ValueError("mapping target must be devices or links")
        allowed_fields = allowed_device_fields if target == "devices" else allowed_link_fields
        if set(columns) - allowed_fields:
            raise ValueError(f"unsupported {target} mapping fields: {', '.join(sorted(set(columns) - allowed_fields))}")
        table = report["tables"][index]
        if not table["headers"]:
            raise ValueError(f"table {table['name']!r} has no header row")
        required = {"id", "nedType"} if target == "devices" else {"id", "sourceModuleId", "sourceGate", "sourceIndex", "destinationModuleId", "destinationGate", "destinationIndex"}
        if required - set(columns):
            raise ValueError(f"map required columns for {', '.join(sorted(required - set(columns)))}")
        for row in table["rows"]:
            record: dict[str, Any] = {}
            source_cells: dict[str, str] = {}
            for field, column_index in columns.items():
                value, source_cell = _mapped_value(row, column_index, field, field in required)
                if source_cell:
                    source_cells[field] = source_cell
                if value is not None:
                    record[field] = value
            if target == "devices":
                module = {"id": str(record["id"]), "nedType": str(record["nedType"]), "gateSizes": _json_field(record.get("gateSizes"), "gateSizes", {}), "parameters": _json_field(record.get("parameters"), "parameters", {})}
                if record.get("nedName") not in (None, ""):
                    module["nedName"] = str(record["nedName"])
                imported_modules.append(module)
                object_id = module["id"]
            else:
                try:
                    source_index = int(record["sourceIndex"])
                    destination_index = int(record["destinationIndex"])
                except (TypeError, ValueError) as error:
                    raise ValueError("link port indexes must be integers") from error
                link = {
                    "id": str(record["id"]),
                    "source": {"moduleId": str(record["sourceModuleId"]), "gate": str(record["sourceGate"]), "index": source_index},
                    "destination": {"moduleId": str(record["destinationModuleId"]), "gate": str(record["destinationGate"]), "index": destination_index},
                }
                if record.get("channelType"):
                    link["channelType"] = str(record["channelType"])
                    link["channelParameters"] = _json_field(record.get("channelParameters"), "channelParameters", {})
                imported_links.append(link)
                object_id = link["id"]
            receipt_rows.append({"target": target, "objectId": object_id, "sourceRow": row["rowNumber"], "sourceCells": source_cells, "fileName": mapping["fileName"], "table": table["name"]})
    candidate["modules"].extend(imported_modules)
    candidate["links"].extend(imported_links)
    provenance = candidate.get("provenance")
    if not isinstance(provenance, dict):
        provenance = {"prior": provenance} if provenance is not None else {}
    receipts = provenance.setdefault("imports", [])
    if not isinstance(receipts, list):
        raise ValueError("project provenance.imports must be an array")
    receipt = {"sourceFiles": [{"fileName": name, "sha256": report["sha256"], "sizeBytes": report["sizeBytes"]} for name, report in inspected.items()], "appliedAt": now_utc(), "objects": receipt_rows}
    receipts.append(receipt)
    candidate["provenance"] = provenance
    candidate = validate_document(candidate, inventory)
    compile_document(candidate, inventory)
    return {"document": candidate, "receipt": receipt, "inspection": list(inspected.values()), "added": {"devices": len(imported_modules), "links": len(imported_links)}}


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
        try:
            result = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError("request body is not valid UTF-8 JSON") from error
        if not isinstance(result, dict):
            raise ValueError("request JSON must be an object")
        return result

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_allowed():
            self._error(HTTPStatus.FORBIDDEN, "HOST_REJECTED", "Sim accepts requests only through 127.0.0.1")
            return
        path = urlsplit(self.path).path
        if path == "/":
            raw = (ROOT / "webapp" / "index.html").read_text(encoding="utf-8")
            raw = raw.replace("{{CSRF_TOKEN}}", html.escape(self.state.csrf_token, quote=True))
            body = raw.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._headers()
            self.end_headers()
            self.wfile.write(body)
            return
        assets = {"/styles.css": "styles.css", "/app.js": "app.js", "/favicon.svg": "favicon.svg"}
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
            elif path.startswith("/api/projects/"):
                project_id = path.rsplit("/", 1)[-1]
                self._json(HTTPStatus.OK, self.state.load_project(project_id))
            elif path.startswith("/api/runs/"):
                run_id = path.rsplit("/", 1)[-1]
                self._json(HTTPStatus.OK, self.state.get_run(run_id))
            else:
                self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "route not found")
        except KeyError as error:
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", str(error))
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
            elif path == "/api/projects/validate":
                if set(payload) != {"project"} or not isinstance(payload["project"], dict):
                    raise ValueError("project validation requires one project object")
                project = payload["project"]
                document = validate_document(project.get("document"), self.state.inventory)
                layout = _project_layout(project.get("viewLayout", {}), {module["id"] for module in document["modules"]})
                compile_document(document, self.state.inventory)
                self._json(HTTPStatus.OK, {"document": document, "viewLayout": layout})
            elif path == "/api/projects/migrate":
                if set(payload) != {"document"}:
                    raise ValueError("migration requires one document")
                migrated = migrate_v1_to_v2(payload["document"], self.state.inventory)
                self._json(HTTPStatus.OK, {"document": migrated, "schemaVersion": 2, "losslessV1Migration": True})
            elif path == "/api/projects/save":
                self._json(HTTPStatus.OK, self.state.save_project(payload))
            elif path == "/api/runs":
                self._json(HTTPStatus.ACCEPTED, self.state.start_run(payload))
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
        super().__init__(address, SimRequestHandler)

    def server_close(self) -> None:
        self.app_state.shutdown()
        super().server_close()

    def shutdown(self) -> None:
        super().shutdown()
        self.app_state.shutdown()


def serve(host: str = "127.0.0.1", port: int = 8765, engine_root: Path | None = None, data_root: Path | None = None) -> None:
    if host != "127.0.0.1":
        raise ValueError("the local application binds only to 127.0.0.1")
    engine = engine_root or Path(os.environ.get("SIM_ENGINE_ROOT", "/workspace/Sim-engine"))
    storage = data_root or Path(os.environ.get("SIM_DATA_DIR", str(ROOT / "work" / "app-data")))
    access_key = secrets.token_urlsafe(36)
    csrf_token = secrets.token_urlsafe(32)
    state = AppState(engine, storage, access_key, csrf_token)
    server = SimHTTPServer((host, port), state)
    print(f"Sim local URL: http://127.0.0.1:{server.server_port}", flush=True)
    print(f"Sim temporary access key: {access_key}", flush=True)
    print(f"Sim data directory: {state.data_root}", flush=True)
    print(f"Sim engine available: {state.engine_info()['available']}", flush=True)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nStopping Sim local service.", flush=True)
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--engine-root", type=Path)
    parser.add_argument("--data-dir", type=Path)
    args = parser.parse_args(argv)
    if not (1 <= args.port <= 65535):
        parser.error("--port must be from 1 to 65535")
    try:
        serve(args.host, args.port, args.engine_root, args.data_dir)
    except OSError as error:
        print(f"Sim could not start: {error}", file=sys.stderr)
        return 2
    except ValueError as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
