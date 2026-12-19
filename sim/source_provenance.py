"""Source-state provenance for checked-out Sim and verified offline Linux bundles.

A Git checkout and an installed bundle are different evidence sources.
The latter has no .git metadata; verify every packaged source against the
embedded allowlist before executing or independently checking engine results.
Self-contained checksums are integrity evidence, NOT upstream authenticity.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any

from .evidence_io import read_bounded_regular_bytes
from .json_contract import loads_strict

SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
REQUIRED_SOURCES = frozenset({
    "sim/source_provenance.py", "tools/run_scenario.py",
    "tools/verify_evidence.py", "tools/source_only_manifest.json",
    "sim/app.py", "sim/evidence_io.py", "sim/json_contract.py",
    "sim/scenario_provenance.py",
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
            or path.resolve(strict=True) != root.joinpath(*posix.parts)):
        raise ValueError("missing, symlinked or escaping source: " + relative)
    return path


def _unverified() -> dict[str, Any]:
    return {
        "commitSha": None, "branch": None, "workingTreeClean": False,
        "sourceStateVerified": False, "provenanceMode": "UNVERIFIED",
        "sourceManifestSha256": None, "gitWorkingTreeClean": None,
        "ignoredBytecodeCount": None,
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


def _verified_package(root: Path) -> dict[str, Any]:
    """Fail closed on missing hashes, unsafe paths, modified bundled sources.

    The package manifest and build-info assert a commit, and every source is
    hashed. This establishes local release *integrity*, not external signing.
    """
    meta_path = _checked_file(root, "package-manifest.json")
    build_path = _checked_file(root, "build-info.json")
    listing_path = _checked_file(root, "tools/source_only_manifest.json")
    def metadata(path: Path) -> tuple[dict[str, Any], str]:
        raw = read_bounded_regular_bytes(path, 32 * 1024 * 1024)
        value = loads_strict(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("package metadata must be a JSON object")
        return value, hashlib.sha256(raw).hexdigest()

    meta, manifest_digest = metadata(meta_path)
    build, build_digest = metadata(build_path)
    listing, listing_digest = metadata(listing_path)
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
            or not all(isinstance(name, str) for name in files)
            or files != sorted(set(files))
            or hashes.get("tools/source_only_manifest.json") != listing_digest
            or set(files) != set(hashes)
            or not REQUIRED_SOURCES.issubset(files)):
        raise ValueError("release source allowlist does not match hash manifest")
    for relative in files:
        expected = hashes.get(relative)
        if (not isinstance(relative, str) or not isinstance(expected, str)
                or not SHA256.fullmatch(expected)
                or _sha(_checked_file(root, relative)) != expected):
            raise ValueError("release source hash mismatch: " + str(relative))
    # Both release modes ship exactly the listed source files and two
    # launcher wrappers in these directories. Names alone determine membership.
    wrapper_exceptions = {
        "packaging/linux/Sim", "packaging/linux/verify_bundle.py",
    }
    for source_dir in ("sim", "tools", "webapp", "packaging"):
        root_dir = root / source_dir
        if not root_dir.is_dir() or root_dir.is_symlink():
            raise ValueError("missing or symlinked release code directory")
        pending = [root_dir]
        while pending:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    candidate = Path(entry.path)
                    relative = candidate.relative_to(root).as_posix()
                    if entry.is_symlink() or entry.name == "__pycache__":
                        raise ValueError("release source contains a symlink or bytecode cache")
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(candidate)
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        raise ValueError("nonregular release source: " + relative)
                    if candidate.suffix.lower() in {".pyc", ".pyo"}:
                        raise ValueError("unverified Python bytecode is forbidden")
                    if relative not in hashes and relative not in wrapper_exceptions:
                        raise ValueError("unmanifested release source: " + relative)
    if any(hashlib.sha256(read_bounded_regular_bytes(path, 32 * 1024 * 1024)).hexdigest() != expected
           for path, expected in ((meta_path, manifest_digest), (build_path, build_digest),
                                  (listing_path, listing_digest))):
        raise ValueError("package metadata changed during verification")
    return {
        "commitSha": commit, "branch": None, "workingTreeClean": False,
        "sourceStateVerified": True, "provenanceMode": "VERIFIED_LINUX_BUNDLE",
        "sourceManifestSha256": manifest_digest, "gitWorkingTreeClean": None,
        "ignoredBytecodeCount": 0,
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
            git_clean = bool(SHA40.fullmatch(commit)) and not status
            clean = git_clean and not bytecode_paths
            return {
                "commitSha": commit if SHA40.fullmatch(commit) else None,
                "branch": branch, "workingTreeClean": clean,
                "sourceStateVerified": clean, "provenanceMode": "GIT_CHECKOUT",
                "sourceManifestSha256": None,
                "gitWorkingTreeClean": git_clean,
                "ignoredBytecodeCount": len(bytecode_paths),
            }
        except (OSError, ValueError, subprocess.SubprocessError):
            return _unverified()
    # A broken local checkout or unavailable Git must not silently switch
    # to package provenance just because release metadata is also present.
    if os.path.lexists(root / ".git"):
        return _unverified()
    # A missing/invalid package is never reclassified as a clean Git tree.
    try:
        return _verified_package(root)
    except (OSError, ValueError, TypeError, RuntimeError):
        return _unverified()
