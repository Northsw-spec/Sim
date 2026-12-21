"""Locked, durable project publication and crash recovery.

The project store supplies the bounded byte reader and canonical project
validator. Transactions use those same methods before publishing or restoring.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import stat
from contextlib import contextmanager
from typing import Any

from .json_contract import loads_strict

ID_RE = re.compile(r"^[0-9a-f]{32}$")
PROJECT_BACKUP_FILE_RE = re.compile(r"^\.([0-9a-f]{32})\.bak$")
PROJECT_JOURNAL_FILE_RE = re.compile(r"^\.([0-9a-f]{32})\.txn$")
PROJECT_TRANSACTION_FILE_RE = re.compile(
    r"^\.([0-9a-f]{32})\.([0-9a-f]{16})\.(?:tmp|bak)$"
)
MAX_PROJECT_BYTES = 4 * 1024 * 1024


class ProjectTransactionsMixin:
    """Serialize project access and recover interrupted publications."""

    @staticmethod
    def _write_at(directory_fd: int, filename: str, raw: bytes) -> None:
        descriptor = os.open(
            filename,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
            dir_fd=directory_fd,
        )
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())

    def _publish_project(self, directory_fd: int, project_id: str, raw: bytes, old_raw: bytes | None) -> dict[str, Any]:
        filename = f"{project_id}.json"
        temporary_name = f".{project_id}.{secrets.token_hex(8)}.tmp"
        # A stable backup and small transaction journal allow recovery without
        # scanning every project's temporary files on each normal Load/Save.
        backup_name = f".{project_id}.bak" if old_raw is not None else None
        journal_name = f".{project_id}.txn"
        replaced = False
        preserve_backup = False
        journal_written = False
        commit_state_started = False
        try:
            self._write_at(directory_fd, temporary_name, raw)
            staged = self._read_project_bytes_at(directory_fd, temporary_name)
            if staged != raw:
                raise OSError("staged project bytes differ from the validated serialization")
            self._project_from_bytes(staged, project_id)

            if backup_name is not None and old_raw is not None:
                self._write_at(directory_fd, backup_name, old_raw)
                # Make the rollback copy durable before replacing the old name.
                os.fsync(directory_fd)

            self._write_transaction_journal(
                directory_fd, project_id,
                {"version": 1, "state": "prepared", "hadPrevious": old_raw is not None},
            )
            journal_written = True

            os.replace(temporary_name, filename, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            replaced = True
            os.fsync(directory_fd)
            # Validate the published name through the exact Load path before
            # the caller receives a successful Save response.
            published = self._read_project_at(directory_fd, filename, project_id)
            # The replacement is durable before the journal switches to
            # committed. Restart can distinguish interrupted publication from
            # committed data whose backup cleanup was interrupted.
            commit_state_started = True
            self._write_transaction_journal(
                directory_fd, project_id,
                {"version": 1, "state": "committed", "hadPrevious": old_raw is not None},
            )
        except BaseException as error:
            if commit_state_started and journal_written:
                try:
                    self._write_transaction_journal(
                        directory_fd, project_id,
                        {"version": 1, "state": "prepared", "hadPrevious": old_raw is not None},
                    )
                except BaseException as journal_error:
                    preserve_backup = backup_name is not None
                    raise RuntimeError(
                        "project save failed and its transaction journal could not be reset"
                    ) from journal_error
            if replaced:
                try:
                    if backup_name is not None:
                        os.replace(backup_name, filename, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
                        backup_name = None
                    else:
                        os.unlink(filename, dir_fd=directory_fd)
                    os.fsync(directory_fd)
                except BaseException as restore_error:
                    preserve_backup = backup_name is not None
                    raise RuntimeError("project save failed and the previous project could not be restored") from restore_error
            if journal_written:
                try:
                    os.unlink(journal_name, dir_fd=directory_fd)
                    os.fsync(directory_fd)
                except FileNotFoundError:
                    pass
                except OSError:
                    # A prepared journal is safe to leave: restart recovery
                    # uses hadPrevious to recognize an already-restored file.
                    pass
            if backup_name is not None and not preserve_backup:
                try:
                    os.unlink(backup_name, dir_fd=directory_fd)
                except FileNotFoundError:
                    pass
            raise error
        finally:
            try:
                os.unlink(temporary_name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass

        # The committed journal is the durable commit record. Backup and
        # journal removal are recoverable cleanup, not Save failure.
        if backup_name is not None:
            try:
                os.unlink(backup_name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            except OSError:
                return published
            else:
                # Persist backup removal while the committed journal still
                # exists. A crash now leaves enough state to keep the new file.
                try:
                    os.fsync(directory_fd)
                except OSError:
                    return published
        try:
            os.unlink(journal_name, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        except OSError:
            return published
        try:
            os.fsync(directory_fd)
        except OSError:
            pass
        return published

    def _write_transaction_journal(
        self, directory_fd: int, project_id: str, state: dict[str, Any],
    ) -> None:
        journal_name = f".{project_id}.txn"
        temporary_name = f".{project_id}.{secrets.token_hex(8)}.tmp"
        raw = (json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        self._write_at(directory_fd, temporary_name, raw)
        try:
            os.replace(
                temporary_name, journal_name,
                src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
            )
            os.fsync(directory_fd)
        finally:
            try:
                os.unlink(temporary_name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass

    def _recover_project_transactions(self) -> None:
        """One startup scan for interrupted transactions from old releases."""
        directory_fd = os.open(
            self.projects_root,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            names = os.listdir(directory_fd)
        finally:
            os.close(directory_fd)
        project_ids = {
            filename[:-5] for filename in names
            if filename.endswith(".json") and ID_RE.fullmatch(filename[:-5])
        }
        project_ids.update(
            match.group(1) for filename in names
            if (match := PROJECT_TRANSACTION_FILE_RE.fullmatch(filename))
        )
        project_ids.update(
            match.group(1) for filename in names
            if (match := PROJECT_BACKUP_FILE_RE.fullmatch(filename))
        )
        project_ids.update(
            match.group(1) for filename in names
            if (match := PROJECT_JOURNAL_FILE_RE.fullmatch(filename))
        )
        transaction_names: dict[str, set[str]] = {}
        for filename in names:
            match = PROJECT_TRANSACTION_FILE_RE.fullmatch(filename)
            if match:
                transaction_names.setdefault(match.group(1), set()).add(filename)
        for project_id in sorted(project_ids):
            with self._project_transaction(
                    project_id, include_legacy_backups=True,
                    cleanup_orphan_temporaries=True,
                    recovery_names=transaction_names.get(project_id, ())):
                pass

    @contextmanager
    def _project_transaction(
        self, project_id: str, *, include_legacy_backups: bool = False,
        cleanup_orphan_temporaries: bool = False,
        recovery_names: Any = (),
    ):
        directory_fd = os.open(
            self.projects_root,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        lock_fd = -1
        try:
            lock_fd = os.open(
                f".{project_id}.lock",
                os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
                0o600,
                dir_fd=directory_fd,
            )
            if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
                raise RuntimeError("project lock is not a regular file")
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            self._recover_interrupted_project_transaction(
                directory_fd, project_id,
                include_legacy_backups=include_legacy_backups,
                cleanup_orphan_temporaries=cleanup_orphan_temporaries,
                recovery_names=recovery_names,
            )
            yield directory_fd
        finally:
            if lock_fd >= 0:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)
            os.close(directory_fd)

    def _recover_interrupted_project_transaction(
        self, directory_fd: int, project_id: str, *,
        include_legacy_backups: bool, cleanup_orphan_temporaries: bool,
        recovery_names: Any,
    ) -> None:
        """Recover a locked project's interrupted atomic save, if present."""
        backups: list[str] = []
        journal_name = f".{project_id}.txn"
        journal: dict[str, Any] | None = None
        try:
            os.stat(journal_name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        except OSError as error:
            raise RuntimeError("interrupted project journal cannot be inspected") from error
        else:
            try:
                raw_journal = self._read_project_bytes_at(directory_fd, journal_name)
                parsed_journal = loads_strict(raw_journal)
            except (OSError, ValueError, KeyError) as error:
                raise RuntimeError("interrupted project journal is unreadable") from error
            if (not isinstance(parsed_journal, dict)
                    or set(parsed_journal) != {"version", "state", "hadPrevious"}
                    or type(parsed_journal.get("version")) is not int
                    or parsed_journal["version"] != 1
                    or parsed_journal.get("state") not in {"prepared", "committed"}
                    or type(parsed_journal.get("hadPrevious")) is not bool):
                raise RuntimeError("interrupted project journal has an unsupported contract")
            journal = parsed_journal

        stable_backup = f".{project_id}.bak"
        try:
            os.stat(stable_backup, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        except OSError as error:
            raise RuntimeError("interrupted project backup cannot be inspected") from error
        else:
            backups.append(stable_backup)
        temporaries: list[str] = []
        if include_legacy_backups or cleanup_orphan_temporaries:
            for name in recovery_names:
                match = PROJECT_TRANSACTION_FILE_RE.fullmatch(name)
                if not match or match.group(1) != project_id:
                    continue
                if name.endswith(".bak") and include_legacy_backups:
                    backups.append(name)
                elif name.endswith(".tmp") and cleanup_orphan_temporaries:
                    temporaries.append(name)
        backups = sorted(set(backups))
        temporaries = sorted(set(temporaries))
        if len(backups) > 1:
            raise RuntimeError(
                "multiple interrupted project backups require explicit recovery"
            )
        if journal is not None and journal["state"] == "prepared":
            if journal["hadPrevious"]:
                if backups:
                    self._restore_interrupted_project_backup(
                        directory_fd, project_id, backups[0],
                    )
                else:
                    # A failed in-process rollback may have consumed the
                    # backup while leaving its prepared journal behind.
                    self._read_project_at(directory_fd, f"{project_id}.json", project_id)
            else:
                if backups:
                    raise RuntimeError(
                        "prepared first-save journal unexpectedly has a backup"
                    )
                try:
                    os.unlink(f"{project_id}.json", dir_fd=directory_fd)
                except FileNotFoundError:
                    pass
        elif journal is not None and journal["state"] == "committed":
            if not journal["hadPrevious"] and backups:
                raise RuntimeError(
                    "committed first-save journal unexpectedly has a backup"
                )
            self._read_project_at(directory_fd, f"{project_id}.json", project_id)
            for backup in backups:
                try:
                    os.unlink(backup, dir_fd=directory_fd)
                except FileNotFoundError:
                    pass
                except OSError as error:
                    raise RuntimeError("committed project backup could not be removed") from error
            if backups:
                try:
                    os.fsync(directory_fd)
                except OSError as error:
                    raise RuntimeError(
                        "committed project backup cleanup could not be made durable"
                    ) from error
        elif backups:
            # Previous versions retained a backup only if rollback failed.
            # In that format it is the authoritative previous version.
            self._restore_interrupted_project_backup(directory_fd, project_id, backups[0])

        if journal is not None:
            try:
                os.unlink(journal_name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            except OSError as error:
                raise RuntimeError("interrupted project journal could not be removed") from error

        # A staged temporary is never a committed project. Once the lock has
        # excluded another writer, remove only matching regular temp files.
        for temporary in temporaries:
            try:
                info = os.stat(temporary, dir_fd=directory_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError as error:
                raise RuntimeError("interrupted project temporary cannot be inspected") from error
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_PROJECT_BYTES:
                raise RuntimeError("interrupted project temporary is not a bounded regular file")
            try:
                os.unlink(temporary, dir_fd=directory_fd)
            except OSError as error:
                raise RuntimeError("interrupted project temporary could not be removed") from error
        if backups or journal is not None or temporaries:
            try:
                os.fsync(directory_fd)
            except OSError as error:
                raise RuntimeError("interrupted project recovery could not be made durable") from error

    def _restore_interrupted_project_backup(
        self, directory_fd: int, project_id: str, backup: str,
    ) -> None:
        try:
            info = os.stat(backup, dir_fd=directory_fd, follow_symlinks=False)
        except OSError as error:
            raise RuntimeError("interrupted project backup cannot be inspected") from error
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_PROJECT_BYTES:
            raise RuntimeError("interrupted project backup is not a bounded regular file")
        try:
            raw = self._read_project_bytes_at(directory_fd, backup)
            self._project_from_bytes(raw, project_id)
        except (OSError, ValueError, KeyError) as error:
            raise RuntimeError(
                "interrupted project backup failed validation; both versions were preserved"
            ) from error
        try:
            os.replace(
                backup, f"{project_id}.json",
                src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
            )
            os.fsync(directory_fd)
        except OSError as error:
            raise RuntimeError("interrupted project transaction could not be rolled back") from error
