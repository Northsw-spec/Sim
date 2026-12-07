"""Source-state provenance for checked-out Sim and verified offline Linux bundles.

A Git checkout and an installed bundle are different evidence sources.
The latter has no .git metadata; verify every packaged source against the
embedded allowlist before executing or independently checking engine results.
Self-contained checksums are integrity evidence, NOT upstream authenticity.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any

SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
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
        "sourceManifestSha256": None,
    }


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
    if (meta.get("schemaVersion") != 1
            or meta.get("type") != "sim-offline-source"
            or not isinstance(commit, str) or not SHA40.fullmatch(commit)
            or build.get("schemaVersion") != 1
            or build.get("sourceCommit") != commit
            or listing.get("schemaVersion") != 1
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
    return {
        "commitSha": commit, "branch": None, "workingTreeClean": False,
        "sourceStateVerified": True, "provenanceMode": "VERIFIED_LINUX_BUNDLE",
        "sourceManifestSha256": _sha(meta_path),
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
        if Path(top).resolve() == root:
            commit = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "HEAD"],
                text=True, stderr=subprocess.DEVNULL,
            ).strip()
            branch = subprocess.check_output(
                ["git", "-C", str(root), "branch", "--show-current"],
                text=True, stderr=subprocess.DEVNULL,
            ).strip()
            status = subprocess.check_output(
                ["git", "-C", str(root), "status", "--porcelain"],
                text=True, stderr=subprocess.DEVNULL,
            ).strip()
            clean = bool(SHA40.fullmatch(commit)) and not status
            return {
                "commitSha": commit if SHA40.fullmatch(commit) else None,
                "branch": branch, "workingTreeClean": clean,
                "sourceStateVerified": clean, "provenanceMode": "GIT_CHECKOUT",
                "sourceManifestSha256": None,
            }
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    # A missing/invalid package is never reclassified as a clean Git tree.
    try:
        return _verified_package(root)
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return _unverified()
