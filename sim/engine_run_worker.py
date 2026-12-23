"""Supervise the pinned native runner and verify its published evidence."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from tools.verify_evidence import EvidenceVerificationError, verify_evidence

from .app_config import INVENTORY_PATH, ROOT
from .compiler import compile_document
from .domain import DocumentError
from .importers import ImportError as DocumentImportError
from .live_control import SCHEDULER
from .run_lifecycle import PROCESS_RUN_ROOT_ENV, now_utc
from .runner_protocol import (
    ASSERTION_FAILURE_STATUSES,
    SUCCESS_STATUSES,
    read_published_manifest,
    read_runner_control_file,
)


class EngineRunWorkerMixin:
    def _run_worker(self, run_id: str, request: dict[str, Any], run_root: Path,
                    record_eventlog: bool = False, record_pcap: bool = False) -> None:
        cancel_file = run_root / "cancel.request"
        process: subprocess.Popen[Any] | None = None
        final_status: str | None = None
        final_error: str | None = None
        exit_code: int | None = None
        tail: str | None = None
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
                "--output", str(run_root / "engine-evidence"),
                "--timeout", str(self.LIVE_TIMEOUT_SECONDS if request.get("interactive") else 180),
                "--run-id", run_id,
                "--cancel-file", str(cancel_file),
                "--process-pgid-file", str(run_root / "engine-process-group"),
            ]
            if record_eventlog:
                run_args.extend([
                    "--probe-source-document", str(run_root / "probe-source-document.json"),
                    "--probe-source-binding", str(run_root / "probe-source-binding.json"),
                ])
            if request.get("interactive"):
                scheduler = self._ensure_extension(SCHEDULER, run_id, cancel_file)
                run_args.extend(["--live-scheduler", str(scheduler),
                                 "--live-channel", str(run_root / "live")])
            if extension_manifest:
                run_args.extend(["--extensions", str(extension_manifest)])
            if record_eventlog:
                run_args.append("--record-eventlog")
            if record_pcap:
                run_args.append("--record-pcap")
            if cancel_file.exists() or self._shutting_down.is_set():
                raise InterruptedError("run cancelled before launching the runner")
            runner_output.parent.mkdir(parents=True, exist_ok=True)
            reason: str | None = None
            started = time.monotonic()
            with runner_output.open("wb") as output_stream:
                process = subprocess.Popen(
                    run_args, cwd=ROOT, stdout=output_stream,
                    stderr=subprocess.STDOUT, start_new_session=True,
                    env={**os.environ, PROCESS_RUN_ROOT_ENV: str(run_root)},
                )
                self._update_run(run_id, status="RUNNING", updatedAt=now_utc(), process=process, processKind="runner", processGroupId=process.pid, extensionManifest=str(extension_manifest) if extension_manifest else None)
                cancel_started: float | None = None
                while True:
                    finished = process.poll() is not None
                    # The marker is also written when supervision stops a run.
                    # Its presence on the next poll must not replace the first cause.
                    if reason is None:
                        if cancel_file.exists() or self._shutting_down.is_set():
                            reason = "cancelled"
                        elif self._run_storage_bytes(run_root, limit=self.MAX_RUN_BYTES) > self.MAX_RUN_BYTES:
                            reason = "storage quota exceeded"
                        elif runner_output.stat().st_size > self.MAX_RUNNER_OUTPUT_BYTES:
                            reason = "runner output limit exceeded"
                        elif time.monotonic() - started > 210:
                            reason = "run exceeded its total time limit"
                        if reason is not None and not finished:
                            cancel_file.touch(exist_ok=True)
                            cancel_started = time.monotonic()
                    if finished:
                        break
                    if cancel_started is not None and time.monotonic() - cancel_started > 3:
                        self._terminate_recorded_engine_group(run_root, grace=0.5)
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
                    control = read_runner_control_file(runner_output)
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
                        elif manifest.get("runId") != run_id:
                            final_status = "NOT_OBSERVABLE"
                            final_error = "native evidence is bound to a different product run ID"
                        else:
                            source_hashes_match = (
                                manifest.get("sourceDocumentSha256") == hashlib.sha256(document_path.read_bytes()).hexdigest()
                                and manifest.get("sourceExpectationsSha256") == hashlib.sha256(expectations_path.read_bytes()).hexdigest()
                            )
                            if (request.get("interactive") and
                                    claimed_status in SUCCESS_STATUSES | ASSERTION_FAILURE_STATUSES
                                    and (manifest.get("liveControl") or {}).get("runId") != run_id):
                                final_status = "NOT_OBSERVABLE"
                                final_error = "native live control evidence belongs to a different run"
                            elif not source_hashes_match:
                                final_status = "NOT_OBSERVABLE"
                                final_error = "runner inputs do not match the immutable run snapshots"
                            elif claimed_status in SUCCESS_STATUSES:
                                if (process.returncode != 0
                                        or type(manifest.get("exitCode")) is not int
                                        or manifest["exitCode"] != 0):
                                    final_status = "ENGINE_ERROR"
                                    final_error = "runner reported success despite a failed process"
                                else:
                                    try:
                                        verified = verify_evidence(manifest_path, INVENTORY_PATH, self.engine_root,
                                                             expected_run_id=run_id)
                                    except (EvidenceVerificationError, ValueError, OSError, KeyError, TypeError) as error:
                                        final_status = "NOT_OBSERVABLE"
                                        final_error = "independent raw-evidence verification failed: " + str(error)
                                    else:
                                        final_status = verified["status"]
                            elif claimed_status in ASSERTION_FAILURE_STATUSES | {"ENGINE_ERROR", "TIMEOUT", "NOT_OBSERVABLE", "CANCELLED", "RESOURCE_LIMIT", "INVALID_MODEL", "INTERRUPTED"}:
                                if claimed_status in ASSERTION_FAILURE_STATUSES:
                                    if (process.returncode != 1
                                            or type(manifest.get("exitCode")) is not int
                                            or manifest["exitCode"] != 0):
                                        final_status = "NOT_OBSERVABLE"
                                        final_error = "assertion failure lacks a successful, complete engine run"
                                    else:
                                        try:
                                            verified = verify_evidence(manifest_path, INVENTORY_PATH, self.engine_root,
                                                             expected_run_id=run_id)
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
                        summary = {key: manifest[key] for key in ("schemaVersion", "verifierVersion", "status", "runId", "documentRevision", "omnetppVersion", "omnetppBuild", "inetVersionMetadata", "inetLibrary", "loadedInetLibrary", "loadedInetLibrarySha256", "productExtensions", "exitCode", "documentSha256", "expectationsSha256", "commitSha", "seed") if key in manifest}
                        summary["assertions"] = manifest.get("assertions", [])[:200]
                        summary["assertionCount"] = len(manifest.get("assertions", []))
                        summary["scalars"] = manifest.get("scalars", [])[:200]
                        summary["scalarCount"] = len(manifest.get("scalars", []))
                        summary["runDirectory"] = str(manifest_path.parent)
                        self._update_run(run_id, manifest=summary, manifestPath=str(manifest_path), exitCode=process.returncode, stdoutTail=tail)
        except InterruptedError as error:
            final_status = "CANCELLED" if cancel_file.exists() or self._shutting_down.is_set() else "INTERRUPTED"
            final_error = str(error)
        except (ValueError, KeyError, DocumentError, DocumentImportError) as error:
            final_status = "INVALID_MODEL"
            final_error = str(error)
        except (OSError, subprocess.SubprocessError, RuntimeError) as error:
            # Disk exhaustion, process-start failures and native I/O errors
            # are execution faults, never evidence of invalid network facts.
            final_status = "ENGINE_ERROR"
            final_error = str(error)
        except Exception as error:
            final_status = "ENGINE_ERROR"
            final_error = f"unexpected run failure: {type(error).__name__}: {error}"
        finally:
            # Popen may have succeeded before journal persistence failed.
            # Always reap our own still-running process before publishing a
            # terminal status or relinquishing this run's worker slot.
            if process is not None and process.poll() is None:
                try:
                    self._terminate_process_group(process, grace=1.0)
                except OSError as cleanup_error:
                    final_status = "ENGINE_ERROR"
                    final_error = "native process cleanup failed: " + str(cleanup_error)
            # The Python runner can exit before a separately-sessioned
            # OMNeT++ child. If an engine PGID journal survived, reap only
            # the process group positively bound to this run's owner token.
            try:
                self._terminate_recorded_engine_group(run_root, grace=1.0)
            except (OSError, RuntimeError) as cleanup_error:
                final_status = "ENGINE_ERROR"
                final_error = "orphan engine cleanup failed: " + str(cleanup_error)
            # Publish terminal status and release the worker slot together so
            # clients can immediately read or export completed evidence.
            with self.lock:
                try:
                    current = self.runs.get(run_id, {})
                    if final_status is not None and current.get("status") in self.ACTIVE_RUN_STATUSES:
                        self._update_run(run_id, status=final_status, finishedAt=now_utc(),
                                         exitCode=exit_code, stdoutTail=tail, error=final_error,
                                         process=None, processKind=None, processGroupId=None)
                    elif current.get("process") is not None:
                        self._update_run(run_id, process=None, processKind=None, processGroupId=None)
                except (OSError, RuntimeError) as error:
                    # The last durable state will recover as interrupted on
                    # restart. Keep the current service responsive without
                    # claiming success or retaining a stranded active slot.
                    current.update(status="ENGINE_ERROR", finishedAt=now_utc(), exitCode=exit_code,
                                   error=f"run journal could not be finalized: {error}",
                                   process=None, processKind=None, processGroupId=None)
                finally:
                    self.workers.pop(run_id, None)
