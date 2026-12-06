#!/usr/bin/env python3
"""Check all shipped source hashes and the six pinned compiled engine chunks."""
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
    bundle = root / "third_party/sim_engine_linux_x86_64"
    sums = checked(root, "third_party/sim_engine_linux_x86_64/SHA256SUMS")
    names = []
    for line in sums.read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  (chunks/engine\.tar\.xz\.part[0-9]{3})", line)
        if m is None:
            raise ValueError("invalid engine SHA256SUMS entry")
        expected, rel = m.groups()
        names.append(rel)
        if sha(checked(bundle, rel)) != expected:
            raise ValueError(f"engine part hash mismatch: {rel}")
    if names != [f"chunks/engine.tar.xz.part{i:03d}" for i in range(6)]:
        raise ValueError("missing, duplicate or unrecognized engine archive part")
    for rel in ("third_party/sim_engine_linux_x86_64/manifest.json",
                "third_party/sim_engine_linux_x86_64/restore_engine.py",
                "third_party/sim_engine_linux_x86_64/licenses/LICENSE-NOTICE.md",
                "packaging/linux/verify_bundle.py", "Sim"):
        checked(root, rel)
    print(f"PASS: source {commit}, {len(files)} source hashes, all six binary SHA-256 values")


if __name__ == "__main__":
    try:
        main(Path(sys.argv[1]).resolve())
    except (OSError, ValueError, IndexError, json.JSONDecodeError) as err:
        print(f"FAIL: {err}", file=sys.stderr)
        raise SystemExit(1)
