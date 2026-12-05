"""Atomic, versioned project storage; independent from HTTP and network engine.

No simulator state is computed here. Project writes are single-writer transactions
with optimistic revision checks, fsync, no-follow paths and stable file IDs.
"""
from __future__ import annotations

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

ID_RE = re.compile(r"^[0-9a-f]{32}$")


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


class ProjectStoreMixin:
    """Project persistence boundary used by the local application service."""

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
        layout = _project_layout(payload.get("viewLayout", {}), _document_device_ids(document))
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

