"""Lossless-enough scalar record reader for OMNeT++ .sca files.

Raw files remain the authority. This parser preserves each scalar's module,
name, raw value, and source line without assigning network meaning.
"""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any


# The scalar parser processes real engine output, not trusted application data.
# Bound physical file size, individual lines and resulting in-memory objects.
MAX_SCA_BYTES = 64 * 1024 * 1024
MAX_SCA_LINE_LENGTH = 65536
MAX_SCALAR_RECORDS = 200_000


def parse_scalars(path: Path) -> list[dict[str, Any]]:
    if path.stat().st_size > MAX_SCA_BYTES:
        raise ValueError("scalar evidence exceeds the configured file-size limit")
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="strict") as stream:
        line_number = 0
        while True:
            line = stream.readline(MAX_SCA_LINE_LENGTH + 1)
            if not line:
                break
            line_number += 1
            if len(line) > MAX_SCA_LINE_LENGTH:
                raise ValueError(f"scalar evidence line is too long at {path}:{line_number}")
            if not line.startswith("scalar "):
                continue
            fields = shlex.split(line, posix=True)
            if len(fields) != 4:
                raise ValueError(f"malformed scalar record at {path}:{line_number}")
            if len(records) >= MAX_SCALAR_RECORDS:
                raise ValueError("scalar evidence contains too many scalar records")
            records.append({
                "module": fields[1],
                "name": fields[2],
                "rawValue": fields[3],
                "line": line_number,
            })
    return records
