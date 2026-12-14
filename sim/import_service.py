"""Only current, source-faithful tabular import into NetworkDocument v3.

Legacy v1/v2 spreadsheet import and documentation-topology-v1 conversions were
retired by the repository owner's explicit 2026-12-14 decision.
"""
from __future__ import annotations

from typing import Any
from .import_v3 import apply_import_v3


def apply_import(payload: dict[str, Any], inventory: dict[str, Any]) -> dict[str, Any]:
    """Fail closed for retired formats and delegate exclusively to v3."""
    return apply_import_v3(payload, inventory)
