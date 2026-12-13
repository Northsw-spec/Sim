"""Bounded no-follow disk accounting shared by the app and native runner.

This is a storage guard, not proof of simulated protocol behavior.
The count is exact at or under the supplied limit; above it, scanning
may stop early and return any measured total greater than the limit.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path


def regular_tree_bytes(root: Path, *, limit: int | None = None) -> int:
    """Count regular-file sizes without following directory/file symlinks.

    os.fwalk holds a directory descriptor for each visited directory, so
    relative no-follow stat calls avoid repeated full-path lookups. A
    disappeared file is ignored (as in the previous rglob quota check);
    other filesystem errors fail closed instead of silently undercounting.
    """
    if not isinstance(root, Path) or (
        limit is not None and (type(limit) is not int or limit < 0)
    ):
        raise ValueError("invalid run storage root or quota limit")
    if root.is_symlink():
        raise ValueError("run storage root must not be a symlink")
    if not root.exists():
        return 0
    if not root.is_dir():
        raise ValueError("run storage root must be a directory")

    try:
        return _walk_bytes(root, limit)
    except FileNotFoundError:
        # A concurrent rename can interrupt fwalk's descent. Recount
        # from the root once so the moved directory is still charged.
        return _walk_bytes(root, limit)


def _walk_bytes(root: Path, limit: int | None) -> int:
    def fail_closed(error: OSError) -> None:
        raise error

    total = 0
    for _directory, _subdirs, files, dir_fd in os.fwalk(
        root, topdown=True, onerror=fail_closed, follow_symlinks=False,
    ):
        for name in files:
            try:
                info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
                if limit is not None and total > limit:
                    return total
    return total
