"""Shared, repository-relative application configuration paths."""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INVENTORY_PATH = ROOT / "capabilities" / "inet-4.7.0.json"
SCENARIOS_PATH = ROOT / "capabilities" / "scenarios.json"
SCENARIO_INDEX = json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))
# The import API carries files as base64 within one JSON request. Allow the
# encoded form of its 16 MiB combined raw-file limit plus normal JSON overhead.
MAX_JSON_BYTES = 24 * 1024 * 1024
