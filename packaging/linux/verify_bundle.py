#!/usr/bin/env python3
"""Verify Sim release source and the selected, explicitly declared engine payload mode."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fd:
        for chunk in iter(lambda: fd.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def checked(root: Path, rel: str) -> Path:
    p = PurePosixPath(rel)
    if p.is_absolute() or ".." in p.parts or p.as_posix() != rel:
        raise ValueError(f"unsafe filename: {rel!r}")
    f = root.joinpath(*p.parts)
    if not f.is_file() or f.is_symlink() or not f.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"missing/unsafe file: {rel}")
    return f


def verify_engine_payload(root: Path, mode: str) -> None:
    """Check that the package cannot silently mix embedded and external engines.

    EXTERNAL_PINNED_CHUNKS verifies the exact manifest + checksum contract,
    but does NOT claim to verify external bytes until restore_engine does so.
    """
    if mode not in ("EMBEDDED_CHUNKS", "EXTERNAL_PINNED_CHUNKS"):
        raise ValueError("unsupported or missing engine payload mode")
    engine = root / "third_party/sim_engine_linux_x86_64"
    sums = checked(root, "third_party/sim_engine_linux_x86_64/SHA256SUMS")
    manifest = json.loads(checked(
        root, "third_party/sim_engine_linux_x86_64/manifest.json"
    ).read_text(encoding="utf-8"))
    archive = manifest.get("archive")
    parts = archive.get("parts") if isinstance(archive, dict) else None
    if not isinstance(parts, list) or len(parts) != 6:
        raise ValueError("pinned engine manifest must declare exactly six parts")
    lines = sums.read_text(encoding="utf-8").splitlines()
    if len(lines) != 6:
        raise ValueError("engine SHA256SUMS must declare exactly six parts")
    for index, (line, entry) in enumerate(zip(lines, parts)):
        name = f"chunks/engine.tar.xz.part{index:03d}"
        match = re.fullmatch(
            r"([0-9a-f]{64})  (chunks/engine\.tar\.xz\.part[0-9]{3})", line
        )
        if (match is None or match.group(2) != name
                or not isinstance(entry, dict)
                or entry.get("path") != name
                or entry.get("sha256") != match.group(1)
                or type(entry.get("sizeBytes")) is not int
                or not 0 < entry["sizeBytes"] <= 40 * 1024 * 1024):
            raise ValueError("engine checksum list conflicts with pinned archive manifest")
        if mode == "EMBEDDED_CHUNKS":
            part = checked(engine, name)
            if part.stat().st_size != entry["sizeBytes"] or sha(part) != match.group(1):
                raise ValueError("embedded engine chunk does not match pinned manifest")
    chunks = engine / "chunks"
    if mode == "EXTERNAL_PINNED_CHUNKS" and (chunks.exists() or chunks.is_symlink()):
        raise ValueError("thin release must not include unverified engine chunks")


def main(root: Path) -> None:
    meta = json.loads(checked(root, "package-manifest.json").read_text())
    build = json.loads(checked(root, "build-info.json").read_text())
    commit = meta.get("sourceCommit")
    if (meta.get("schemaVersion") != 1 or meta.get("type") != "sim-offline-source"
            or not isinstance(commit, str)
            or not re.fullmatch(r"[a-f0-9]{40}", commit)
            or build.get("sourceCommit") != commit):
        raise ValueError("source commit does not match package identity")
    files = meta.get("filesSha256")
    if not isinstance(files, dict) or not files:
        raise ValueError("source hash allowlist is missing")
    for rel, expected in files.items():
        if not isinstance(rel, str) or not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError("invalid source allowlist")
        if sha(checked(root, rel)) != expected:
            raise ValueError(f"source hash mismatch: {rel}")
    # Package integrity must not be bypassed via importable but unlisted
    # .pyc or Python extension modules. Only explicit launcher/verifier
    # wrappers are outside the source-only archive allowlist.
    executable_suffixes = {
        ".py", ".js", ".html", ".css", ".json", ".svg", ".ned",
        ".cpp", ".h", ".c", ".cxx", ".m", ".sh", ".bash",
        ".so", ".dylib", ".dll", ".pyd", ".pth", ".whl", ".egg",
    }
    wrapper_exceptions = {"packaging/linux/Sim", "packaging/linux/verify_bundle.py"}
    for dirname in ("sim", "tools", "webapp", "packaging"):
        directory = root / dirname
        if not directory.is_dir() or directory.is_symlink():
            raise ValueError("missing or symlinked release code directory")
        for candidate in directory.rglob("*"):
            if candidate.is_symlink() or "__pycache__" in candidate.parts:
                raise ValueError("unverified release bytecode cache or symlink")
            if not candidate.is_file():
                continue
            relative = candidate.relative_to(root).as_posix()
            if candidate.suffix.lower() in {".pyc", ".pyo"}:
                raise ValueError("unverified Python bytecode is forbidden")
            if (candidate.suffix.lower() in executable_suffixes
                    and relative not in files
                    and relative not in wrapper_exceptions):
                raise ValueError("unmanifested executable code: " + relative)
    mode = build.get("enginePayloadMode")
    verify_engine_payload(root, mode)
    for rel in ("third_party/sim_engine_linux_x86_64/manifest.json",
                "third_party/sim_engine_linux_x86_64/restore_engine.py",
                "third_party/sim_engine_linux_x86_64/licenses/LICENSE-NOTICE.md",
                "packaging/linux/verify_bundle.py", "Sim"):
        checked(root, rel)
    if mode == "EMBEDDED_CHUNKS":
        print(f"PASS: source {commit}, {len(files)} source hashes and six embedded engine SHA-256 values")
    else:
        print(f"PASS: source {commit}, {len(files)} source hashes and an external pinned engine contract; "
              "external engine bytes must be checked separately during restore")


if __name__ == "__main__":
    try:
        main(Path(sys.argv[1]).resolve())
    except (OSError, ValueError, IndexError, json.JSONDecodeError) as err:
        print(f"FAIL: {err}", file=sys.stderr)
        raise SystemExit(1)
