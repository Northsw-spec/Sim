"""Local run history and original native-evidence archive storage.

This mixin owns terminal run deletion and bounded raw archive export.
It never declares a verified network outcome. The HTTP transport authorizes
requests, while AppState supplies per-run operation locks and run journals.
"""
from __future__ import annotations

import os
import shutil
import stat
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from .projects import ID_RE


class RunEvidenceStoreMixin:
    def list_runs(self) -> list[dict[str, Any]]:
        """Return bounded, non-secret summary of retained local evidence."""
        safe_fields = ("id", "status", "scenarioId", "evaluationMode",
                       "createdAt", "updatedAt", "finishedAt", "error", "exitCode",
                       "sourceBinding")
        with self.lock:
            summaries = [
                {key: run[key] for key in safe_fields if key in run}
                for run in self.runs.values()
            ]
        return sorted(
            summaries,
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
                        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                        with os.fdopen(os.open(candidate, flags), "rb") as stream:
                            fd_info = os.fstat(stream.fileno())
                            if (not stat.S_ISREG(fd_info.st_mode)
                                    or not os.path.samestat(info, fd_info)
                                    or fd_info.st_size != info.st_size):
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

