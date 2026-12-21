"""Shared source import errors, limits and expansion accounting."""
from __future__ import annotations

import hashlib

MAX_IMPORT_MAPPINGS = 50
MAX_IMPORT_RECORDS = 50_000
MAX_IMPORT_EXPANDED_CELLS = 250_000


class ImportError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class ImportExpansionBudget:
    """One bounded expansion budget shared across a complete import operation."""

    def __init__(
        self, *, max_rows: int = MAX_IMPORT_RECORDS,
        max_cells: int = MAX_IMPORT_EXPANDED_CELLS,
    ) -> None:
        if (type(max_rows) is not int or max_rows < 1
                or type(max_cells) is not int or max_cells < 1):
            raise ValueError("import expansion limits must be positive integers")
        self.max_rows = max_rows
        self.max_cells = max_cells
        self.rows = 0
        self.cells = 0

    def consume_rows(self, count: int, context: str) -> None:
        if type(count) is not int or count < 0 or self.rows + count > self.max_rows:
            raise ImportError(
                "IMPORT_ROW_LIMIT",
                f"{context} exceeds the combined {self.max_rows}-row import limit",
            )
        self.rows += count

    def consume_cells(self, count: int, context: str) -> None:
        if type(count) is not int or count < 0 or self.cells + count > self.max_cells:
            raise ImportError(
                "IMPORT_CELL_LIMIT",
                f"{context} exceeds the combined {self.max_cells}-cell import limit",
            )
        self.cells += count


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
