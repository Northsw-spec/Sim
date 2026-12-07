"""Bounded no-follow immutable byte snapshots for untrusted run evidence."""
from __future__ import annotations

import os
import stat
from pathlib import Path


def read_bounded_regular_bytes(path: Path, maximum: int) -> bytes:
    """Read one regular-file descriptor without following links or overallocating."""
    if not isinstance(path, Path) or type(maximum) is not int or maximum < 0:
        raise ValueError("invalid bounded evidence source or byte limit")
    if not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("no-follow file opening is required on this platform")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("engine evidence is not a regular file")
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("engine evidence exceeds the bounded byte limit")
    return data
