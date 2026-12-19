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
                def fail_closed(error: OSError) -> None:
                    raise error

                root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    directories = {Path("."): os.fstat(root_fd)}
                    with tarfile.open(fileobj=output, mode="w:gz", compresslevel=1) as archive:
                        for directory, children, files, parent_fd in os.fwalk(
                            ".", dir_fd=root_fd, follow_symlinks=False, onerror=fail_closed
                        ):
                            relative_dir = Path(directory)
                            expected = directories.pop(relative_dir, None)
                            if expected is None or not os.path.samestat(expected, os.fstat(parent_fd)):
                                raise RuntimeError("run evidence directory changed while being archived")
                            if (expected.st_mtime_ns != os.fstat(parent_fd).st_mtime_ns
                                    or expected.st_ctime_ns != os.fstat(parent_fd).st_ctime_ns):
                                raise RuntimeError("run evidence directory changed while being archived")
                            children.sort()
                            for child in children:
                                info = os.stat(child, dir_fd=parent_fd, follow_symlinks=False)
                                if stat.S_ISLNK(info.st_mode):
                                    raise RuntimeError("run archive contains a symlink")
                                if not stat.S_ISDIR(info.st_mode):
                                    raise RuntimeError("run archive contains an unsafe directory entry")
                                directories[relative_dir / child] = info
                            for name in sorted(files):
                                info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                                if stat.S_ISLNK(info.st_mode):
                                    raise RuntimeError("run archive contains a symlink")
                                if not stat.S_ISREG(info.st_mode):
                                    raise RuntimeError("run archive contains a nonregular file")
                                file_count += 1
                                total_bytes += info.st_size
                                if file_count > 5000 or total_bytes > self.MAX_RUN_BYTES:
                                    raise RuntimeError("run archive exceeds export limits")
                                relative = relative_dir / name
                                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                                descriptor = os.open(name, flags, dir_fd=parent_fd)
                                with os.fdopen(descriptor, "rb") as stream:
                                    fd_info = os.fstat(stream.fileno())
                                    if (not stat.S_ISREG(fd_info.st_mode)
                                            or not os.path.samestat(info, fd_info)
                                            or fd_info.st_size != info.st_size
                                            or fd_info.st_ctime_ns != info.st_ctime_ns):
                                        raise RuntimeError("run evidence changed while being archived")
                                    item = tarfile.TarInfo(name=f"sim-evidence/{run_id}/{relative.as_posix()}")
                                    item.size = fd_info.st_size
                                    item.mode = 0o600
                                    item.mtime = 0
                                    archive.addfile(item, fileobj=stream)
                                    after = os.fstat(stream.fileno())
                                    named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                                    if (not os.path.samestat(named, fd_info)
                                            or after.st_ctime_ns != fd_info.st_ctime_ns
                                            or after.st_mtime_ns != fd_info.st_mtime_ns
                                            or after.st_size != fd_info.st_size):
                                        raise RuntimeError("run evidence changed while being archived")
                            finished = os.fstat(parent_fd)
                            if (expected.st_mtime_ns != finished.st_mtime_ns
                                    or expected.st_ctime_ns != finished.st_ctime_ns):
                                raise RuntimeError("run evidence directory changed while being archived")
                    if not os.path.samestat(os.fstat(root_fd), root.lstat()):
                        raise RuntimeError("run archive root was replaced")
                    if directories:
                        raise RuntimeError("run evidence directory disappeared while being archived")
                finally:
                    os.close(root_fd)
                output.seek(0)
                return output
            except BaseException:
                output.close()
                raise

