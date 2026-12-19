"""Run lifecycle, atomic journal, quota and process ownership controls.

This layer owns persisted run state and safe shutdown. It contains no HTTP
routing, protocol adapter or packet simulation. AppState supplies instance
paths, source inventory, worker orchestration, locks and extension state.
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .processes import terminate_group_id, terminate_process_group
from .projects import ID_RE
from .json_contract import loads_strict
from .evidence_io import read_bounded_regular_bytes
from .storage_quota import regular_tree_bytes
from .runner_protocol import RUN_STATUSES, MAX_CONTROL_BYTES

# The application passes this exact run-local token to each child process.
# It is not a security boundary against a malicious same-user process; it
# prevents one Sim run's stale PGID from terminating another Sim run.
PROCESS_RUN_ROOT_ENV = "SIM_PROCESS_OWNER_RUN_ROOT"


def _proc_bytes(directory: int, name: str, limit: int) -> bytes:
    # procfs reports st_size=0 for live cmdline and environ streams. Pin
    # their PID directory, then bound the actual read instead of using stat.
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("process identity exceeds its read limit")
    return data


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class RunLifecycleMixin:
    ACTIVE_RUN_STATUSES = {"QUEUED", "PREPARING", "RUNNING"}
    TERMINAL_RUN_STATUSES = RUN_STATUSES
    MAX_ACTIVE_RUNS = 2
    MAX_TOTAL_RUNS = 500
    MAX_RUN_BYTES = 256 * 1024 * 1024
    MAX_RUN_METADATA_BYTES = 128 * 1024
    MAX_TOTAL_RUN_BYTES = 4 * 1024 * 1024 * 1024
    MAX_RUNNER_OUTPUT_BYTES = MAX_CONTROL_BYTES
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
            if (run.get("status") in self.TERMINAL_RUN_STATUSES
                    and updates.get("status") in self.ACTIVE_RUN_STATUSES):
                raise InterruptedError("run already terminated during shutdown")
            candidate = {**run, **updates, "updatedAt": now_utc()}
            self._persist_run(candidate)
            run.clear()
            run.update(candidate)
            return {key: value for key, value in run.items() if key != "process"}

    def _recover_runs(self) -> None:
        """Recover every owned run directory, including corrupt journals.

        A missing, oversized, symlinked, malformed or contradictory journal
        must never silently hide retained evidence or fabricate a successful
        native outcome. Use the same byte limit as the atomic journal writer.
        """
        for run_root in sorted(self.runs_root.iterdir()):
            if (run_root.is_symlink() or not run_root.is_dir()
                    or not ID_RE.fullmatch(run_root.name)):
                continue
            record_path = run_root / "run.json"
            try:
                try:
                    record = loads_strict(
                        read_bounded_regular_bytes(record_path, self.MAX_RUN_METADATA_BYTES)
                    )
                except (OSError, UnicodeError, ValueError, RuntimeError):
                    record = None

                if (not isinstance(record, dict)
                        or record.get("id") != run_root.name
                        or record.get("runDirectory") != str(run_root)
                        or not isinstance(record.get("status"), str)
                        or record["status"] not in self.ACTIVE_RUN_STATUSES | self.TERMINAL_RUN_STATUSES
                        or not isinstance(record.get("createdAt", ""), str)
                        or not isinstance(record.get("updatedAt", ""), str)):
                    # Preserve the physical run identity for explicit export
                    # or deletion, but do not inherit any untrusted status,
                    # manifest path, process identifier, or source binding.
                    record = {
                        "id": run_root.name, "status": "INTERRUPTED",
                        "runDirectory": str(run_root),
                        "createdAt": now_utc(), "finishedAt": now_utc(),
                        "error": "run journal missing, malformed or inconsistent after restart",
                    }
                if record["status"] in self.ACTIVE_RUN_STATUSES:
                    process_group = record.get("processGroupId")
                    if (type(process_group) is int and process_group > 1
                            and self._owned_sim_process_group(process_group, run_root=run_root)):
                        self._terminate_group_id(process_group, grace=1.0)
                    # Only an intact ACTIVE journal authorizes process
                    # reaping. A terminal or corrupt journal may hold an old
                    # PGID that the OS has since assigned to another run.
                    self._terminate_recorded_engine_group(run_root, grace=1.0)
                    record.update({
                        "status": "INTERRUPTED", "finishedAt": now_utc(),
                        "error": "service restarted while the run was active",
                        "processGroupId": None, "processKind": None,
                    })
                record.pop("process", None)
                self.runs[run_root.name] = record
                self._persist_run(record)
            except (OSError, ValueError, RuntimeError):
                # If storage is unwritable, do not claim a recovered run.
                # Its bytes remain included by the disk quota scan.
                self.runs.pop(run_root.name, None)

    @staticmethod
    def _owned_sim_process_group(pgid: int, *, run_root: Path) -> bool:
        """Require both a recognizable native Sim process and its exact run owner.

        PGIDs are reusable. Seeing an opp_run or run_scenario.py command in
        the group is insufficient: the process must also inherit the unique
        run-root token injected by this application's Popen call. A missing
        or inaccessible /proc environment fails closed.
        """
        if type(pgid) is not int or not 1 < pgid <= 2**31 - 1 or pgid == os.getpgrp():
            return False
        proc_root = Path("/proc")
        if not proc_root.is_dir():
            return False
        expected = (PROCESS_RUN_ROOT_ENV + "=" + str(run_root)).encode("utf-8")
        markers = (b"run_scenario.py", b"build_product_extension.py",
                   b"opp_env", b"/opp_run")
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                pid = int(entry.name)
                directory = os.open(entry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    if os.getpgid(pid) != pgid or os.getsid(pid) != pgid:
                        continue
                    command = _proc_bytes(directory, "cmdline", 64 * 1024)
                    if not any(marker in command for marker in markers):
                        continue
                    environ = _proc_bytes(directory, "environ", 128 * 1024)
                    if (expected in environ.split(b"\x00") and os.getpgid(pid) == pgid
                            and os.path.samestat(os.fstat(directory), entry.stat())):
                        return True
                finally:
                    os.close(directory)
            except (OSError, ValueError, UnicodeError, RuntimeError):
                continue
        return False

    def _terminate_recorded_engine_group(
        self, run_root: Path, *, grace: float = 1.0,
    ) -> bool:
        """Kill only a positively identified Sim-owned native process group.

        The bounded run-local file is merely a PGID hint: it is not proof of
        process ownership. Never signal unrelated or re-used process groups.
        """
        if run_root.is_symlink() or not run_root.is_dir():
            return False
        try:
            pgid = int(read_bounded_regular_bytes(
                run_root / "engine-process-group", 64
            ).decode("ascii").strip())
        except (OSError, UnicodeError, ValueError, RuntimeError):
            return False
        if pgid <= 1 or not self._owned_sim_process_group(pgid, run_root=run_root):
            return False
        self._terminate_group_id(pgid, grace=grace)
        return True

    def _run_storage_bytes(
        self, run_root: Path, *, limit: int | None = None,
    ) -> int:
        return regular_tree_bytes(run_root, limit=limit)

    def _total_run_storage_bytes(self) -> int:
        # The admission check needs exact usage while under the quota, but
        # only an unambiguous over-limit result above it. Avoid continuing
        # through all retained native evidence after rejection is certain.
        used = 0
        for root in self.runs_root.iterdir():
            if root.is_dir() and not root.is_symlink():
                used += self._run_storage_bytes(
                    root, limit=max(0, self.MAX_TOTAL_RUN_BYTES - used),
                )
                if used > self.MAX_TOTAL_RUN_BYTES:
                    return used
        used += self._run_storage_bytes(
            self.extensions_root,
            limit=max(0, self.MAX_TOTAL_RUN_BYTES - used),
        )
        return used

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

    _terminate_group_id = staticmethod(terminate_group_id)

    def shutdown(self, grace: float = 4.0) -> None:
        with self.lock:
            if self._shutting_down.is_set():
                return
            self._shutting_down.set()
            active = [dict(run) for run in self.runs.values() if run.get("status") in self.ACTIVE_RUN_STATUSES]
            workers = list(self.workers.values())
        for run in active:
            run_root = Path(run["runDirectory"])
            try:
                (run_root / "cancel.request").touch(exist_ok=True)
            except OSError:
                pass
            process = run.get("process")
            if (isinstance(process, subprocess.Popen) and run.get("processKind") == "preparation"
                    and process.poll() is None):
                self._terminate_process_group(process, grace=1.0)
        deadline = time.monotonic() + grace
        for worker in workers:
            if worker is not threading.current_thread():
                worker.join(max(0.0, deadline - time.monotonic()))
        for run in active:
            run_root = Path(run["runDirectory"])
            # The worker may have switched from preparation to the runner
            # while we waited. Never signal a process from the stale snapshot.
            with self.lock:
                process = self.runs.get(run["id"], {}).get("process")
            if isinstance(process, subprocess.Popen) and process.poll() is None:
                self._terminate_process_group(process, grace=1.0)
            self._terminate_recorded_engine_group(run_root, grace=1.0)
            with self.lock:
                current = self.runs.get(run["id"])
                if current and current.get("status") in self.ACTIVE_RUN_STATUSES:
                    current.update(status="INTERRUPTED", finishedAt=now_utc(), updatedAt=now_utc(),
                                   error="service shutdown stopped the active run",
                                   process=None, processKind=None, processGroupId=None)
                    try:
                        self._persist_run(current)
                    except (OSError, RuntimeError) as error:
                        # Keep cleaning up other runs even on a full disk.
                        current["error"] += f" (journal write failed: {error})"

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
        if (isinstance(process, subprocess.Popen) and process_kind in {None, "preparation"}
                and process.poll() is None):
            self._terminate_process_group(process, grace=1.0)
        return self.get_run(run_id)
