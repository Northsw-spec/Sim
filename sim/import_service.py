"""Current v3-only, source-faithful tabular import.

Historical v1/v2 and documentation-topology conversion paths are retired.
This module owns the shared source-cell decoder required by v3 import.
"""
from __future__ import annotations

from typing import Any


def _mapped_value(row: dict[str, Any], index: Any, field: str,
                  required: bool = False) -> tuple[Any, str | None]:
    """Read an explicit mapped source cell, never execute a formula."""
    if index is None:
        if required:
            raise ValueError(f"a source column must be mapped to {field}")
        return None, None
    if not isinstance(index, int) or isinstance(index, bool) or index < 0 or index >= len(row["values"]):
        raise ValueError(f"invalid source column index for {field}")
    if index in row.get("formulas", {}):
        raise ValueError(f"formula cell {row['cells'][index]} was not executed and cannot be applied to {field}")
    value = row["values"][index]
    if required and (value is None or value == ""):
        raise ValueError(f"required value for {field} is empty at {row['cells'][index]}")
    return value, row["cells"][index]


def apply_import(payload: dict[str, Any], inventory: dict[str, Any]) -> dict[str, Any]:
    """Delegate exclusively to the canonical v3 importer."""
    from .import_v3 import apply_import_v3
    if isinstance(payload, dict) and payload.get("mode") == "source-documented-graph-v3":
        # Explicit, source-only named-sheet profile; candidate is still v3
        # and is never a physical INET cable or inferred interface.
        from .documented_graph_import_v3 import apply_documented_graph_v3
        return apply_documented_graph_v3(payload, inventory)
    return apply_import_v3(payload, inventory)
