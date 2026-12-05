#!/usr/bin/env python3
"""Build a reproducible, offline *Sim source-only* archive (no OMNeT++/INET).

An archive is not an engine installation or license grant. Users need an
already-installed compatible engine to perform real network simulations.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import subprocess
import tarfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ROOT_FILES = ("README.md", "MASTERPROMPT.md", "STYRDOKUMENT.md")
SOURCE_DIRS = ("sim", "tools", "webapp", "capabilities", "docs")
EXCLUDE_NAMES = {"__pycache__", ".pytest_cache", ".DS_Store", "work"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo", ".so", ".dll", ".dylib"}


def _source_files() -> list[Path]:
    paths: list[Path] = []
    for name in ROOT_FILES:
        path = ROOT / name
        if not path.is_file():
            raise FileNotFoundError(f"mandatory source package file missing: {name}")
        paths.append(path)
    for name in SOURCE_DIRS:
        root = ROOT / name
        if not root.is_dir():
            raise FileNotFoundError(f"mandatory source directory missing: {name}")
        paths.extend(path for path in root.rglob("*") if path.is_file())
    paths.extend(path for path in (ROOT / "tests" / "fixtures").rglob("*") if path.is_file())
    result = []
    for path in paths:
        relative = path.relative_to(ROOT)
        if path.is_symlink() or any(part in EXCLUDE_NAMES for part in relative.parts) or path.suffix in EXCLUDE_SUFFIXES:
            continue
        result.append(path)
    return sorted(set(result), key=lambda path: path.relative_to(ROOT).as_posix())


def _entry(tar: tarfile.TarFile, relative: str, data: bytes) -> None:
    meta = tarfile.TarInfo(relative)
    meta.size = len(data)
    meta.uid = meta.gid = meta.mtime = 0
    meta.uname = meta.gname = ""
    meta.mode = 0o644
    tar.addfile(meta, io.BytesIO(data))


def create_bundle(output: Path, source_commit: str = "unspecified") -> dict[str, Any]:
    files = _source_files()
    hashes = {}
    content = []
    for path in files:
        name = path.relative_to(ROOT).as_posix()
        data = path.read_bytes()
        hashes[name] = hashlib.sha256(data).hexdigest()
        content.append((name, data))
    manifest = {
        "schemaVersion": 1, "type": "sim-offline-source", "sourceCommit": source_commit,
        "engineIncluded": False, "inetIncluded": False, "filesSha256": hashes,
        "runCommand": "python3 tools/run_local.py --host 127.0.0.1 --port 8765",
        "engineDependency": "existing separately installed OMNeT++ 6.4.0 / INET 4.7.0",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + ".tmp")
    with temporary.open("xb") as file:
        with gzip.GzipFile(filename="", fileobj=file, mode="wb", mtime=0, compresslevel=9) as zipped:
            with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                for name, data in content:
                    _entry(tar, name, data)
                _entry(tar, "package-manifest.json",
                       (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, output)
    return {"archive": str(output), "files": len(files), "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
            "engineIncluded": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        sha = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
        if subprocess.check_output(["git", "-C", str(ROOT), "status", "--porcelain"], text=True).strip():
            raise RuntimeError("source tree must be clean to produce a reproducible named release")
        output = args.output or ROOT / "work" / "releases" / f"Sim-source-{sha[:12]}.tar.gz"
        print(json.dumps(create_bundle(output.resolve(), sha), indent=2))
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
