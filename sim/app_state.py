"""Composition and initialization of the local application state."""
from __future__ import annotations

import json
import secrets
import threading
from pathlib import Path
from typing import Any

from .app_config import INVENTORY_PATH, SCENARIO_INDEX
from .engine_run_api import EngineRunApiMixin
from .engine_run_setup import EngineRunSetupMixin
from .engine_run_worker import EngineRunWorkerMixin
from .live_control import LiveControlMixin
from .model_catalogue import ModelCatalogueMixin
from .projects import ProjectStoreMixin
from .run_evidence_store import RunEvidenceStoreMixin
from .run_lifecycle import RunLifecycleMixin
from .run_observations import RunObservationsMixin

class AppState(ModelCatalogueMixin, RunLifecycleMixin, RunEvidenceStoreMixin,
               RunObservationsMixin, ProjectStoreMixin, LiveControlMixin,
               EngineRunSetupMixin, EngineRunWorkerMixin, EngineRunApiMixin):
    LIVE_TIMEOUT_SECONDS = 180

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
        self._live_control_key = secrets.token_bytes(32)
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
        self._shutdown_claim_lock = threading.Lock()
        self._closing_for_last_tab = False
        self._recover_project_transactions()
        self._recover_runs()
