"""Atomic, versioned project storage; independent from HTTP and network engine.

Project bytes have one bounded persistence contract shared by Save, Load and the
project list. Writes are serialized by a per-project interprocess lock and are
published only after the exact bytes pass the same validator used by Load.
"""
from __future__ import annotations

import errno
import fcntl
import json
import math
import os
import re
import secrets
import stat
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .domain import validate_document
from .json_contract import loads_strict

ID_RE = re.compile(r"^[0-9a-f]{32}$")
PROJECT_BACKUP_FILE_RE = re.compile(r"^\.([0-9a-f]{32})\.bak$")
PROJECT_JOURNAL_FILE_RE = re.compile(r"^\.([0-9a-f]{32})\.txn$")
PROJECT_TRANSACTION_FILE_RE = re.compile(
    r"^\.([0-9a-f]{32})\.([0-9a-f]{16})\.(?:tmp|bak)$"
)
PROJECT_SCHEMA_VERSION = 1
MAX_PROJECT_BYTES = 4 * 1024 * 1024
MAX_PROJECT_NAME_LENGTH = 120
PROJECT_FIELDS = {"schemaVersion", "id", "name", "document", "viewLayout", "updatedAt"}


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _finite_number(value: Any) -> bool:
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _document_device_ids(document: dict[str, Any]) -> set[str]:
    # The durable project archive is v3-only, independent of HTTP callers.
    if document.get("schemaVersion") != 3:
        raise ValueError("project layout requires NetworkDocument v3")
    return {entry["id"] for entry in document["elements"]
            if entry["kind"] in {"network.device", "network.module", "network.group"}}


def _project_layout(
    value: Any, module_ids: set[str],
    relation_ports: dict[str, tuple[str, str]] | None = None,
    document_id: str | None = None,
) -> dict[str, Any]:
    """Strict presentation-only data. Neither routes nor view transforms are engine facts.

    Optional fields preserve old {positions, zoom} projects without migration.
    Route cache is bound to the exact source document, relation and physical port IDs.
    """
    allowed = {"positions", "zoom", "layoutRevision", "routes", "pan",
               "panelStates", "lockedPositions"}
    if not isinstance(value, dict) or set(value) - allowed:
        raise ValueError("unsupported viewLayout fields")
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
    result: dict[str, Any] = {"positions": clean, "zoom": float(zoom)}
    if "layoutRevision" in value:
        rev = value["layoutRevision"]
        if type(rev) is not int or rev < 0 or rev > 1_000_000_000:
            raise ValueError("invalid viewLayout.layoutRevision")
        result["layoutRevision"] = rev
    if "pan" in value:
        pan = value["pan"]
        if not isinstance(pan, dict) or set(pan) != {"x", "y", "w", "h"}:
            raise ValueError("invalid viewLayout.pan")
        if any(not _finite_number(v) or abs(v) > 100_000 for v in pan.values()):
            raise ValueError("viewLayout.pan must contain bounded finite coordinates")
        if pan["w"] <= 0 or pan["h"] <= 0:
            raise ValueError("viewLayout.pan dimensions must be positive")
        result["pan"] = {k: float(pan[k]) for k in ("x", "y", "w", "h")}
    if "panelStates" in value:
        states = value["panelStates"]
        if not isinstance(states, list) or len(states) > 128 or any(type(v) is not bool for v in states):
            raise ValueError("viewLayout.panelStates must be a bounded boolean array")
        result["panelStates"] = states[:]
    if "lockedPositions" in value:
        locked = value["lockedPositions"]
        if (not isinstance(locked, list) or len(locked) > len(module_ids)
                or any(not isinstance(x, str) or x not in module_ids for x in locked)
                or len(set(locked)) != len(locked)):
            raise ValueError("invalid viewLayout.lockedPositions")
        result["lockedPositions"] = locked[:]
    if "routes" in value:
        routes = value["routes"]
        if not isinstance(routes, dict) or len(routes) > 5000 or relation_ports is None or document_id is None:
            raise ValueError("route cache requires a bounded, validated v3 source graph")
        saved = {}
        for link_id, entry in routes.items():
            if link_id not in relation_ports or not isinstance(entry, dict):
                raise ValueError("route cache references an unknown relation")
            required = {"sourcePortId", "targetPortId", "documentId", "layoutVersion", "path"}
            if set(entry) != required:
                raise ValueError("route cache has missing or unrecognized fields")
            src, dst = relation_ports[link_id]
            if (entry["sourcePortId"] != src or entry["targetPortId"] != dst
                    or entry["documentId"] != document_id
                    or entry["layoutVersion"] != "elkjs-0.13.0"):
                raise ValueError("route cache source identity or port mapping changed")
            path = entry["path"]
            if not isinstance(path, str) or len(path) > 4096:
                raise ValueError("invalid cached route length")
            tokens = path.split(" ")
            if len(tokens) < 6 or len(tokens) % 3 or len(tokens) > 768:
                raise ValueError("cached route has invalid coordinates")
            coords = []
            for n in range(0, len(tokens), 3):
                if tokens[n] != ("M" if n == 0 else "L"):
                    raise ValueError("cached route can contain only M/L segments")
                try:
                    x, y = float(tokens[n + 1]), float(tokens[n + 2])
                except ValueError as exc:
                    raise ValueError("cached route contains nonnumeric coordinates") from exc
                if any(not math.isfinite(q) or abs(q) > 100_000 for q in (x, y)):
                    raise ValueError("cached route contains unbounded coordinates")
                if coords and x != coords[-1][0] and y != coords[-1][1]:
                    raise ValueError("cached route contains diagonal segments")
                coords.append((x, y))
            saved[link_id] = dict(entry)
        result["routes"] = saved
    return result

class ProjectStoreMixin:
    """Project persistence boundary used by the local application service."""

    @staticmethod
    def _read_project_bytes_at(directory_fd: int, filename: str) -> bytes:
        try:
            descriptor = os.open(
                filename,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=directory_fd,
            )
        except OSError as error:
            if error.errno in {errno.ENOENT, errno.ELOOP}:
                raise KeyError("project was not found") from error
            raise
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise ValueError("project file is not a regular file")
            if metadata.st_size > MAX_PROJECT_BYTES:
                raise ValueError("project file exceeds the 4 MiB persistence limit")
            raw = stream.read(MAX_PROJECT_BYTES + 1)
            if len(raw) > MAX_PROJECT_BYTES:
                raise ValueError("project file exceeds the 4 MiB persistence limit")
            return raw

    def _project_from_bytes(self, raw: bytes, expected_id: str | None = None) -> dict[str, Any]:
        if len(raw) > MAX_PROJECT_BYTES:
            raise ValueError("serialized project exceeds the 4 MiB persistence limit")
        try:
            project = loads_strict(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("project file is not valid UTF-8 JSON") from error
        if not isinstance(project, dict):
            raise ValueError("project file must contain an object")
        unknown = set(project) - PROJECT_FIELDS
        if unknown:
            raise ValueError(f"project file contains unsupported fields: {', '.join(sorted(unknown))}")
        missing = PROJECT_FIELDS - set(project)
        if missing:
            raise ValueError(f"project file is missing required fields: {', '.join(sorted(missing))}")
        schema_version = project["schemaVersion"]
        if type(schema_version) is not int or schema_version != PROJECT_SCHEMA_VERSION:
            raise ValueError("project file uses an unsupported schema version")

        project_id = project.get("id")
        if not isinstance(project_id, str) or not ID_RE.fullmatch(project_id):
            raise ValueError("project id is invalid")
        if expected_id is not None and project_id != expected_id:
            raise ValueError("project id does not match its stored file name")
        name = project["name"]
        if (
            not isinstance(name, str)
            or not name.strip()
            or len(name) > MAX_PROJECT_NAME_LENGTH
            or any(ord(char) < 32 for char in name)
        ):
            raise ValueError("project name must be 1–120 printable characters")

        document = validate_document(project.get("document"), self.inventory)
        if document["schemaVersion"] != 3:
            raise ValueError("persisted projects must contain NetworkDocument v3")
        revision = document.get("revision")
        if not isinstance(revision, int) or isinstance(revision, bool) or revision < 1:
            raise ValueError("persisted project document revision must be a positive integer")
        layout = _project_layout(
            project["viewLayout"], _document_device_ids(document),
            {r["id"]: (r["sourceId"], r["targetId"]) for r in document.get("relations", [])},
            document["id"])
        updated_at = project["updatedAt"]
        if not isinstance(updated_at, str) or not updated_at or len(updated_at) > 64:
            raise ValueError("project updatedAt must be a short timestamp string")
        return {
            "schemaVersion": PROJECT_SCHEMA_VERSION,
            "id": project_id,
            "name": name,
            "document": document,
            "viewLayout": layout,
            "updatedAt": updated_at,
        }

    def _read_project_at(self, directory_fd: int, filename: str, expected_id: str | None = None) -> dict[str, Any]:
        return self._project_from_bytes(self._read_project_bytes_at(directory_fd, filename), expected_id)

    def list_projects(self) -> list[dict[str, Any]]:
        projects = []
        directory_fd = os.open(
            self.projects_root,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            names = os.listdir(directory_fd)
            project_ids = {
                filename[:-5] for filename in names
                if filename.endswith(".json")
                and ID_RE.fullmatch(filename[:-5])
            }
            # A process can die after staging a project transaction. Include
            # its generated ID in recovery even if the final .json name was
            # not published yet.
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
            for project_id in sorted(project_ids):
                filename = f"{project_id}.json"
                try:
                    with self._project_transaction(project_id) as transaction_fd:
                        project = self._read_project_at(
                            transaction_fd, filename, project_id,
                        )
                except (KeyError, OSError, ValueError):
                    # A corrupt record is isolated from other valid projects.
                    # Details stay local to Load; list responses do not leak paths.
                    continue
                projects.append({
                    "id": project_id,
                    "name": project["name"],
                    "revision": project["document"]["revision"],
                    "updatedAt": project["updatedAt"],
                })
        finally:
            os.close(directory_fd)
        return sorted(projects, key=lambda item: item.get("updatedAt") or "", reverse=True)

    def load_project(self, project_id: str) -> dict[str, Any]:
        if not isinstance(project_id, str) or not ID_RE.fullmatch(project_id):
            raise KeyError("invalid project id")
        with self._project_transaction(project_id) as directory_fd:
            project = self._read_project_at(
                directory_fd, f"{project_id}.json", project_id,
            )
        return {
            "id": project["id"],
            "name": project["name"],
            "document": project["document"],
            "viewLayout": project["viewLayout"],
            "updatedAt": project["updatedAt"],
        }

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

    def _serialize_project(self, project: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
        try:
            raw = (json.dumps(project, indent=2, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as error:
            raise ValueError("project cannot be serialized as strict UTF-8 JSON") from error
        if len(raw) > MAX_PROJECT_BYTES:
            raise ValueError("serialized project exceeds the 4 MiB persistence limit")
        # Validate the exact byte representation before it reaches disk.
        validated = self._project_from_bytes(raw, project.get("id"))
        return raw, validated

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
                # A crash while writing directly to .bak leaves a partial
                # rollback image that startup can mistake for the old project.
                staged_backup = f".{project_id}.{secrets.token_hex(8)}.tmp"
                try:
                    self._write_at(directory_fd, staged_backup, old_raw)
                    if self._read_project_bytes_at(directory_fd, staged_backup) != old_raw:
                        raise OSError("staged project backup differs from the original")
                    os.replace(staged_backup, backup_name,
                               src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
                finally:
                    try:
                        os.unlink(staged_backup, dir_fd=directory_fd)
                    except FileNotFoundError:
                        pass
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
        try:
            self._write_at(directory_fd, temporary_name, raw)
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


    def save_project_layout(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Atomic layout-only update, independently guarded against stale source and view."""
        if not isinstance(payload, dict) or set(payload) != {
            "projectId", "baseDocumentRevision", "baseLayoutRevision", "viewLayout"
        }:
            raise ValueError("layout save requires project and both revision guards")
        project_id = payload["projectId"]
        if not isinstance(project_id, str) or not ID_RE.fullmatch(project_id):
            raise ValueError("invalid project id")
        with self._project_transaction(project_id) as directory_fd:
            old_raw = self._read_project_bytes_at(directory_fd, f"{project_id}.json")
            current = self._project_from_bytes(old_raw, project_id)
            source = current["document"]
            revision = current["viewLayout"].get("layoutRevision", 0)
            if (type(payload["baseDocumentRevision"]) is not int
                    or type(payload["baseLayoutRevision"]) is not int
                    or payload["baseDocumentRevision"] != source["revision"]
                    or payload["baseLayoutRevision"] != revision):
                raise RuntimeError("project layout changed on disk; reload before saving")
            clean = _project_layout(
                payload["viewLayout"], _document_device_ids(source),
                {r["id"]: (r["sourceId"], r["targetId"])
                 for r in source.get("relations", [])}, source["id"])
            # The revision is a server-owned CAS token, not part of the
            # presentation content. A repeated Save with the same normalized
            # geometry is a genuine no-op: preserve the timestamp, exact file
            # bytes, and layout revision instead of manufacturing a conflict
            # for other editors which still hold the correct source snapshot.
            def presentation(layout: dict[str, Any]) -> dict[str, Any]:
                return {key: value for key, value in layout.items()
                        if key != "layoutRevision"}
            if presentation(clean) == presentation(current["viewLayout"]):
                saved = current
            else:
                if revision >= 1_000_000_000:
                    raise ValueError("layout revision limit exceeded")
                clean["layoutRevision"] = revision + 1
                updated = {**current, "viewLayout": clean, "updatedAt": now_utc()}
                raw, _ = self._serialize_project(updated)
                saved = self._publish_project(directory_fd, project_id, raw, old_raw)
        return {
            "id": saved["id"], "revision": saved["document"]["revision"],
            # Legacy revision-zero files deliberately omit layoutRevision.
            # A true no-op must return the logical generation 0 without
            # mutating the original file just to materialize that field.
            "layoutRevision": saved["viewLayout"].get("layoutRevision", 0),
            "document": saved["document"], "viewLayout": saved["viewLayout"],
            "updatedAt": saved["updatedAt"],
        }

    def save_project(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("project save requires an object")
        if set(payload) - {"projectId", "baseRevision", "baseLayoutRevision", "name", "document", "viewLayout"}:
            raise ValueError("unsupported project fields")
        document = validate_document(payload.get("document"), self.inventory)
        if document["schemaVersion"] != 3:
            raise ValueError("new projects require NetworkDocument v3")
        name = payload.get("name", "Nytt nätverkslabb")
        if (
            not isinstance(name, str)
            or not name.strip()
            or len(name) > MAX_PROJECT_NAME_LENGTH
            or any(ord(char) < 32 for char in name)
        ):
            raise ValueError("project name must be 1–120 printable characters")
        layout = _project_layout(
            payload.get("viewLayout", {}), _document_device_ids(document),
            {r["id"]: (r["sourceId"], r["targetId"]) for r in document.get("relations", [])},
            document["id"])
        project_id = payload.get("projectId")
        is_new = project_id is None
        if is_new:
            project_id = uuid.uuid4().hex
        elif not isinstance(project_id, str) or not ID_RE.fullmatch(project_id):
            raise ValueError("invalid project id")

        with self._project_transaction(project_id) as directory_fd:
            filename = f"{project_id}.json"
            old_raw: bytes | None = None
            current_revision = 0
            if not is_new:
                old_raw = self._read_project_bytes_at(directory_fd, filename)
                current = self._project_from_bytes(old_raw, project_id)
                current_revision = current["document"]["revision"]
                if "name" not in payload:
                    name = current["name"]
                # A Save advances one source document. The project file ID
                # is a storage identity, not permission to replace its
                # NetworkDocument with a different source document ID.
                # Import/new-document workflows must use Save As (no
                # projectId), which cannot overwrite an existing project.
                if document["id"] != current["document"]["id"]:
                    raise RuntimeError(
                        "project source identity changed; save as a new project")
                # Python bools compare equal to integers (True == 1).
                # Revision tokens are strict integer CAS guards, not truthy
                # flags. A coerced guard must never authorize an overwrite.
                if (type(payload.get("baseRevision")) is not int
                        or payload["baseRevision"] != current_revision):
                    raise RuntimeError("project changed on disk; reload it before saving")
                # A layout-only edit intentionally does not advance the
                # network document revision. Never let a document save erase
                # such an edit with a stale, unguarded viewLayout payload.
                current_layout = current["viewLayout"]
                layout_revision = current_layout.get("layoutRevision", 0)
                if "baseLayoutRevision" in payload:
                    guard = payload["baseLayoutRevision"]
                    if type(guard) is not int or guard != layout_revision:
                        raise RuntimeError("project layout changed on disk; reload it before saving")
                elif layout_revision != 0:
                    # Historical pre-layout-revision clients may update a
                    # never-edited legacy layout (revision 0); after the
                    # first view edit an explicit revision guard is required.
                    raise RuntimeError("project layout changed on disk; reload it before saving")

                if "viewLayout" not in payload:
                    # Retain geometry for surviving objects. A removed device
                    # or reconnected cable must not prevent a document-only save.
                    devices = _document_device_ids(document)
                    ports = {r["id"]: (r["sourceId"], r["targetId"]) for r in document.get("relations", [])}
                    retained = dict(current_layout)
                    retained["positions"] = {key: pos for key, pos in current_layout["positions"].items()
                                             if key in devices}
                    if "lockedPositions" in retained:
                        retained["lockedPositions"] = [
                            key for key in retained["lockedPositions"] if key in devices
                        ]
                    if "routes" in retained:
                        retained["routes"] = {
                            key: route for key, route in retained["routes"].items()
                            if ports.get(key) == (route["sourcePortId"], route["targetPortId"])
                        }
                    layout = _project_layout(retained, devices, ports, document["id"])
                # A nonzero saved layout revision must also be carried in
                # the view payload itself. Otherwise a stale revision-zero
                # view could be submitted with a fresh request guard.
                if (layout_revision != 0 and
                        layout.get("layoutRevision") != layout_revision) or (
                        layout_revision == 0 and
                        layout.get("layoutRevision", 0) != 0):
                    raise RuntimeError("project layout changed on disk; reload it before saving")

                before = {key: value for key, value in current_layout.items()
                          if key != "layoutRevision"}
                after = {key: value for key, value in layout.items()
                         if key != "layoutRevision"}
                if after != before:
                    if layout_revision >= 1_000_000_000:
                        raise ValueError("layout revision limit exceeded")
                    layout["layoutRevision"] = layout_revision + 1
                elif "layoutRevision" in current_layout:
                    layout["layoutRevision"] = layout_revision
                else:
                    # Preserve existing revision-zero project bytes and the
                    # legacy size-boundary storage compatibility contract.
                    layout.pop("layoutRevision", None)
            else:
                try:
                    os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise RuntimeError("generated project id already exists")
                # New project IDs have no prior layout generation; uploaded
                # client revision counters are not trusted. However a newly
                # saved nonempty visual layout (including routed 100-host
                # drawings) is already a persisted layout generation. Record
                # generation 1, rather than silently marking it untouched.
                has_initial_layout = (
                    bool(layout["positions"]) or layout["zoom"] != 1.0
                    or bool(layout.get("routes")) or bool(layout.get("pan"))
                    or bool(layout.get("panelStates"))
                    or bool(layout.get("lockedPositions"))
                )
                if has_initial_layout:
                    layout["layoutRevision"] = 1
                else:
                    layout.pop("layoutRevision", None)

            document = dict(document)
            document["revision"] = current_revision + 1
            record = {
                "schemaVersion": PROJECT_SCHEMA_VERSION,
                "id": project_id,
                "name": name.strip(),
                "document": document,
                "viewLayout": layout,
                "updatedAt": now_utc(),
            }
            raw, _validated = self._serialize_project(record)
            project = self._publish_project(directory_fd, project_id, raw, old_raw)

        return {
            "id": project["id"],
            "name": project["name"],
            "revision": project["document"]["revision"],
            "updatedAt": project["updatedAt"],
            "document": project["document"],
            "viewLayout": project["viewLayout"],
        }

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
                    or not isinstance(parsed_journal.get("state"), str)
                    or parsed_journal["state"] not in {"prepared", "committed"}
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
