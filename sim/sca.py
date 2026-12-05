"""Lossless-enough scalar record reader for OMNeT++ .sca files.

Raw files remain the authority. This parser preserves each scalar's module,
name, raw value, and source line without assigning network meaning.
"""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any


def parse_scalars(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="strict") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.startswith("scalar "):
                continue
            fields = shlex.split(line, posix=True)
            if len(fields) != 4:
                raise ValueError(f"malformed scalar record at {path}:{line_number}")
            records.append({
                "module": fields[1],
                "name": fields[2],
                "rawValue": fields[3],
                "line": line_number,
            })
    return records
