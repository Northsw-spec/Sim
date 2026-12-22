"""Source-state provenance for checked-out Sim and verified offline Linux bundles.

A Git checkout and an installed bundle are different evidence sources.
The latter has no .git metadata; verify every packaged source against the
embedded allowlist before executing or independently checking engine results.
Self-contained checksums are integrity evidence, NOT upstream authenticity.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any

SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
# Source and data types that can affect the product or its evidence.
EXECUTABLE_SOURCE_SUFFIXES = frozenset({
    ".py", ".js", ".html", ".css", ".json", ".svg", ".ned",
    ".cpp", ".h", ".c", ".cxx", ".m", ".sh", ".bash",
    ".so", ".dylib", ".dll", ".pyd", ".pth", ".whl", ".egg",
})


REQUIRED_SOURCES = frozenset({
    "sim/source_provenance.py", "tools/run_scenario.py",
    "tools/verify_evidence.py", "tools/source_only_manifest.json",
    "sim/app.py",
})


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _checked_file(root: Path, relative: str) -> Path:
    posix = PurePosixPath(relative)
    if (not relative or posix.is_absolute() or ".." in posix.parts
            or posix.as_posix() != relative):
        raise ValueError("unsafe source manifest path")
    path = root.joinpath(*posix.parts)
    if (not path.is_file() or path.is_symlink()
            or not path.resolve(strict=True).is_relative_to(root.resolve(strict=True))):
        raise ValueError("missing, symlinked or escaping source: " + relative)
    return path


def _unverified() -> dict[str, Any]:
    return {
        "commitSha": None, "branch": None, "workingTreeClean": False,
        "sourceStateVerified": False, "provenanceMode": "UNVERIFIED",
        "sourceManifestSha256": None, "gitWorkingTreeClean": None,
        "ignoredBytecodeCount": None, "hiddenIndexEntryCount": None,
        "ignoredSourceCount": None,
    }


def _git_bytecode_paths(root: Path) -> list[str]:
    """Find tracked and ignored bytecode that Git status intentionally hides."""
    pathspecs = (
        ":(glob)**/__pycache__/**",
        ":(glob)**/*.pyc",
        ":(glob)**/*.pyo",
    )
    tracked = subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "-z", "--", *pathspecs],
        stderr=subprocess.DEVNULL,
    )
    ignored = subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "--others", "--ignored",
         "--exclude-standard", "-z", "--", *pathspecs],
        stderr=subprocess.DEVNULL,
    )
    return sorted({os.fsdecode(path) for path in (tracked + b"\0" + ignored).split(b"\0") if path})


def _git_hidden_source_counts(root: Path) -> tuple[int, int]:
    """Detect index flags and ignored product files hidden by ordinary status.

    Sparse or assume-unchanged checkouts cannot establish a complete clean
    source identity. Ignored executable sources can also shadow tracked code.
    """
    index = subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "-v", "-z"],
        stderr=subprocess.DEVNULL,
    )
    hidden = sum(
        entry[:1] == b"S" or entry[:1].islower()
        for entry in index.split(b"\0") if entry
    )
    ignored = subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "--others", "--ignored",
         "--exclude-standard", "-z", "--", "sim", "tools", "webapp",
         "capabilities", "packaging", ":(top,glob)*"],
        stderr=subprocess.DEVNULL,
    )
    count = 0
    for raw in ignored.split(b"\0"):
        if not raw:
            continue
        path = root / os.fsdecode(raw)
        if path.is_symlink() or path.suffix.lower() in EXECUTABLE_SOURCE_SUFFIXES:
            count += 1
    return hidden, count


def _verified_package(root: Path) -> dict[str, Any]:
    """Fail closed on missing hashes, unsafe paths, modified bundled sources.

    The package manifest and build-info assert a commit, and every source is
    hashed. This establishes local release *integrity*, not external signing.
    """
    meta_path = _checked_file(root, "package-manifest.json")
    build_path = _checked_file(root, "build-info.json")
    listing_path = _checked_file(root, "tools/source_only_manifest.json")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    build = json.loads(build_path.read_text(encoding="utf-8"))
    listing = json.loads(listing_path.read_text(encoding="utf-8"))
    commit = meta.get("sourceCommit")
    if (type(meta.get("schemaVersion")) is not int or meta["schemaVersion"] != 1
            or meta.get("type") != "sim-offline-source"
            or not isinstance(commit, str) or not SHA40.fullmatch(commit)
            or type(build.get("schemaVersion")) is not int or build["schemaVersion"] != 1
            or build.get("sourceCommit") != commit
            or type(listing.get("schemaVersion")) is not int or listing["schemaVersion"] != 1
            or listing.get("type") != "sim-offline-source"):
        raise ValueError("invalid or contradictory source package identity")
    files = listing.get("files")
    hashes = meta.get("filesSha256")
    if (not isinstance(files, list) or not isinstance(hashes, dict)
            or files != sorted(set(files))
            or set(files) != set(hashes)
            or not REQUIRED_SOURCES.issubset(files)):
        raise ValueError("release source allowlist does not match hash manifest")
    for relative in files:
        expected = hashes.get(relative)
        if (not isinstance(relative, str) or not isinstance(expected, str)
                or not SHA256.fullmatch(expected)
                or _sha(_checked_file(root, relative)) != expected):
            raise ValueError("release source hash mismatch: " + str(relative))
    # Python can execute a .pyc in place of its matching .py. Such bytecode
    # is NOT covered by the allowlist. It must not be shipped, generated by
    # the supported launcher or silently accepted at runtime. Also refuse
    # unlisted executable or data-defining source alongside verified files.
    wrapper_exceptions = {
        "packaging/linux/Sim", "packaging/linux/verify_bundle.py",
    }
    for source_dir in ("sim", "tools", "webapp", "packaging"):
        root_dir = root / source_dir
        if not root_dir.is_dir() or root_dir.is_symlink():
            raise ValueError("missing or symlinked release code directory")
        for candidate in root_dir.rglob("*"):
            if candidate.is_symlink() or "__pycache__" in candidate.relative_to(root).parts:
                raise ValueError("release source contains a symlink or bytecode cache")
            if not candidate.is_file():
                continue
            relative = candidate.relative_to(root).as_posix()
            suffix = candidate.suffix.lower()
            if suffix in {".pyc", ".pyo"}:
                raise ValueError("unverified Python bytecode is forbidden")
            if (suffix in EXECUTABLE_SOURCE_SUFFIXES
                    and relative not in hashes
                    and relative not in wrapper_exceptions):
                raise ValueError("unmanifested executable source: " + relative)
    return {
        "commitSha": commit, "branch": None, "workingTreeClean": False,
        "sourceStateVerified": True, "provenanceMode": "VERIFIED_LINUX_BUNDLE",
        "sourceManifestSha256": _sha(meta_path), "gitWorkingTreeClean": None,
        "ignoredBytecodeCount": 0, "hiddenIndexEntryCount": 0,
        "ignoredSourceCount": 0,
    }


def source_provenance(root: Path) -> dict[str, Any]:
    """Select strictly one source identity, never mask a dirty Git tree.

    Git wins only when its worktree root is exactly the current source root.
    An extracted Linux bundle has no Git root, and is verified independently.
    """
    root = root.resolve()
    try:
        top = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
            text=True, stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, ValueError, subprocess.SubprocessError):
        top = ""
    if top and Path(top).resolve() == root:
        try:
            commit = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "HEAD"],
                text=True, stderr=subprocess.DEVNULL,
            ).strip()
            branch = subprocess.check_output(
                ["git", "-C", str(root), "branch", "--show-current"],
                text=True, stderr=subprocess.DEVNULL,
            ).strip()
            status = subprocess.check_output(
                ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=all"],
                text=True, stderr=subprocess.DEVNULL,
            ).strip()
            bytecode_paths = _git_bytecode_paths(root)
            hidden_index, ignored_source = _git_hidden_source_counts(root)
            git_clean = bool(SHA40.fullmatch(commit)) and not status
            clean = git_clean and not (bytecode_paths or hidden_index or ignored_source)
            return {
                "commitSha": commit if SHA40.fullmatch(commit) else None,
                "branch": branch, "workingTreeClean": clean,
                "sourceStateVerified": clean, "provenanceMode": "GIT_CHECKOUT",
                "sourceManifestSha256": None,
                "gitWorkingTreeClean": git_clean,
                "ignoredBytecodeCount": len(bytecode_paths),
                "hiddenIndexEntryCount": hidden_index,
                "ignoredSourceCount": ignored_source,
            }
        except (OSError, ValueError, subprocess.SubprocessError):
            return _unverified()
    # A missing/invalid package is never reclassified as a clean Git tree.
    try:
        return _verified_package(root)
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return _unverified()
