#!/usr/bin/env python3
"""Verify Sim release source and the selected, explicitly declared engine payload mode."""
from __future__ import annotations

import hashlib
import json
import os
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


# Only these release-specific files may be added to the source-only
# allowlist. The exact tree must match the distributor's declared layout;
# extensions such as .zip, extensionless programs and hidden directories can
# carry importable/executable code too, so checking suffixes is insufficient.
RELEASE_ADDITIONS = frozenset({
    "Sim", "README-LINUX.txt", "build-info.json", "package-manifest.json",
    "packaging/linux/Sim", "packaging/linux/verify_bundle.py",
    "third_party/sim_engine_linux_x86_64/README.md",
    "third_party/sim_engine_linux_x86_64/SHA256SUMS",
    "third_party/sim_engine_linux_x86_64/manifest.json",
    "third_party/sim_engine_linux_x86_64/restore_engine.py",
    "third_party/sim_engine_linux_x86_64/licenses/INET-LGPL-3.0.md",
    "third_party/sim_engine_linux_x86_64/licenses/LICENSE-NOTICE.md",
    "third_party/sim_engine_linux_x86_64/licenses/OMNeT-Academic-Public-License-1.1.txt",
    "third_party/sim_engine_linux_x86_64/licenses/Python-PSF-3.12.14.txt",
    "third_party/sim_engine_linux_x86_64/licenses/opp-env-LGPL-3.0.txt",
})


def release_files(source_files: set[str], mode: str) -> set[str]:
    if mode not in ("EMBEDDED_CHUNKS", "EXTERNAL_PINNED_CHUNKS"):
        raise ValueError("unsupported release payload mode")
    names = set(source_files) | RELEASE_ADDITIONS
    if mode == "EMBEDDED_CHUNKS":
        names.update(
            f"third_party/sim_engine_linux_x86_64/chunks/engine.tar.xz.part{i:03d}"
            for i in range(6)
        )
    return names


def verify_package_inventory(root: Path, source_files: set[str], mode: str) -> None:
    """Require the exact tree of one full or thin release, with no extras.

    This is local tamper detection, not an authenticated trust anchor. The
    entire archive must first be verified against its external CI attestation.
    """
    expected_files = release_files(source_files, mode)
    expected_dirs = {
        "/".join(path.split("/")[:i])
        for path in expected_files
        for i in range(1, len(path.split("/")))
    }
    seen_files: set[str] = set()
    seen_dirs: set[str] = set()
    pending = [(root, "")]
    while pending:
        parent, prefix = pending.pop()
        try:
            with os.scandir(parent) as entries:
                for entry in entries:
                    relative = f"{prefix}/{entry.name}" if prefix else entry.name
                    if entry.is_symlink():
                        raise ValueError(f"release symlink is forbidden: {relative}")
                    if entry.is_dir(follow_symlinks=False):
                        if relative not in expected_dirs:
                            raise ValueError(f"undeclared release directory: {relative}")
                        seen_dirs.add(relative)
                        pending.append((Path(entry.path), relative))
                    elif entry.is_file(follow_symlinks=False):
                        if relative not in expected_files:
                            raise ValueError(f"undeclared release file: {relative}")
                        seen_files.add(relative)
                    else:
                        raise ValueError(f"unsafe release filesystem object: {relative}")
        except OSError as error:
            raise ValueError(f"cannot inventory release directory: {prefix or '.'}") from error
    missing_files = expected_files - seen_files
    missing_dirs = expected_dirs - seen_dirs
    if missing_files or missing_dirs:
        raise ValueError(
            f"incomplete release inventory: files={sorted(missing_files)[:3]}, "
            f"directories={sorted(missing_dirs)[:3]}"
        )
    # The shipped top-level entrypoint must be byte-identical to the reviewed
    # launcher copied into packaging/. This does not replace attestation.
    if sha(checked(root, "Sim")) != sha(checked(root, "packaging/linux/Sim")):
        raise ValueError("release launcher copies differ")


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
    # No extra importable code, shared libraries, archives, hidden modules,
    # symlinks, directories or nonregular filesystem objects may be present.
    # This applies to every distributed path, not only Python suffixes.
    mode = build.get("enginePayloadMode")
    verify_engine_payload(root, mode)
    verify_package_inventory(root, set(files), mode)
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
