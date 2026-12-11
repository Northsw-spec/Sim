"""Bounded no-follow immutable byte snapshots for untrusted run evidence."""
from __future__ import annotations

import hashlib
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

def hash_regular_run_files(
    root: Path, *, max_files: int = 5000, max_bytes: int = 256 * 1024 * 1024,
) -> dict[str, str]:
    """Hash only bounded, no-follow native evidence under one run directory.

    Fail closed on links, special files, too many files or size overruns.
    The independent replay verifier must still check these exact hashes.
    """
    if (not isinstance(root, Path) or type(max_files) is not int
            or max_files < 1 or type(max_bytes) is not int or max_bytes < 0):
        raise ValueError("invalid native evidence archive limits")
    if not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("no-follow file opening is required")
    if root.is_symlink() or not root.is_dir():
        raise ValueError("native evidence root is not a trusted directory")

    def fail_closed(error: OSError) -> None:
        raise error

    hashes: dict[str, str] = {}
    total_bytes = 0
    for current, directories, files, dir_fd in os.fwalk(
        root, topdown=True, onerror=fail_closed, follow_symlinks=False,
    ):
        for name in directories:
            mode = os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode
            if not stat.S_ISDIR(mode):
                raise ValueError("native evidence contains an unsafe directory entry")
        for name in files:
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("native evidence contains a link or nonregular file")
            # The root manifest is published only after this snapshot.
            # Keep the existing independent verifier's exclusion convention.
            if name == "manifest.json":
                continue
            total_bytes += info.st_size
            if len(hashes) >= max_files or total_bytes > max_bytes:
                raise ValueError("native evidence exceeds file-count or byte limit")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            descriptor = os.open(name, flags, dir_fd=dir_fd)
            with os.fdopen(descriptor, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if (not stat.S_ISREG(opened.st_mode)
                        or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                        or opened.st_size != info.st_size):
                    raise ValueError("native evidence file changed during capture")
                digest = hashlib.sha256()
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
                after = os.fstat(stream.fileno())
                if (after.st_size != opened.st_size
                        or after.st_mtime_ns != opened.st_mtime_ns):
                    raise ValueError("native evidence file changed during hashing")
            name_relative = (Path(current).relative_to(root) / name).as_posix()
            hashes[name_relative] = digest.hexdigest()
    return dict(sorted(hashes.items()))
