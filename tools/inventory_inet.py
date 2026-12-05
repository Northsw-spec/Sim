#!/usr/bin/env python3
"""Inventory NED declarations in an installed INET source tree.

Every discovered declaration is reported as DISCOVERED_UPSTREAM. This tool does
not infer that a declaration is bindable, compatible, runnable, or supported by
the Sim product.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any


DECLARATION = re.compile(
    r"^\s*(simple|module|network|channel|moduleinterface|channelinterface)\s+"
    r"([A-Za-z_]\w*)\b",
    re.MULTILINE,
)
PACKAGE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)
VERSION_PREFIX = re.compile(r"^inet-(\d+\.\d+\.\d+)-([0-9a-f]{8,40})$")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_version(root: Path) -> dict[str, str | None]:
    version_path = root / "Version"
    raw = version_path.read_text(encoding="utf-8").strip()
    match = VERSION_PREFIX.fullmatch(raw)
    return {
        "versionFile": raw,
        "version": match.group(1) if match else None,
        "sourceCommitPrefix": match.group(2) if match else None,
    }


def inventory(root: Path, product_modules: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    source = root / "src"
    if not source.is_dir():
        raise ValueError(f"INET source directory does not exist: {source}")

    records: list[dict[str, Any]] = []
    ned_files = sorted(source.rglob("*.ned"))
    file_hashes: dict[Path, str] = {}
    for path in ned_files:
        text = path.read_text(encoding="utf-8", errors="replace")
        package_match = PACKAGE.search(text)
        package = package_match.group(1) if package_match else ""
        relative = path.relative_to(root).as_posix()
        file_hashes[path] = sha256(path)
        for match in DECLARATION.finditer(text):
            kind, short_name = match.groups()
            records.append({
                "type": f"{package}.{short_name}" if package else short_name,
                "kind": kind,
                "source": relative,
                "line": text.count("\n", 0, match.start()) + 1,
                "sourceSha256": file_hashes[path],
                "status": "DISCOVERED_UPSTREAM",
                "productBinding": None,
            })

    records.sort(key=lambda item: (item["type"], item["source"], item["line"]))
    version = read_version(root)
    library = root / "src" / "libINET.so"
    library_info = None
    if library.is_file():
        library_info = {
            "path": library.relative_to(root).as_posix(),
            "sizeBytes": library.stat().st_size,
            "sha256": sha256(library),
        }

    return {
        "schemaVersion": 1,
        "inventoryKind": "upstream-ned-declarations",
        "statusSemantics": {
            "DISCOVERED_UPSTREAM": "A NED declaration was found in the inspected source tree. No Sim binding or working behavior is implied."
        },
        "inet": {
            **version,
            "sourceRoot": "INET_ROOT",
            "sourceDirectory": "src",
            "nedFileCount": len(ned_files),
            "declarationCount": len(records),
            "uniqueTypeCount": len({record["type"] for record in records}),
            "declarationsByKind": dict(sorted(Counter(record["kind"] for record in records).items())),
            "sharedLibrary": library_info,
        },
        "limitations": [
            "This inventory records declarations and source provenance only.",
            "Parameters, gate compatibility, build flags, protocol behavior, and combinations require separate source review and tests.",
            "All entries remain DISCOVERED_UPSTREAM until a versioned Sim binding and its required verification exist.",
        ],
        "productModules": product_modules or [],
        "declarations": records,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--inet-root",
        type=Path,
        default=Path(os.environ["INET_ROOT"]) if os.environ.get("INET_ROOT") else None,
        help="Installed INET source root (defaults to INET_ROOT).",
    )
    parser.add_argument("--output", type=Path, help="Write JSON to this path instead of stdout.")
    args = parser.parse_args(argv)
    if args.inet_root is None:
        parser.error("--inet-root or INET_ROOT is required")
    root = args.inet_root.resolve()
    try:
        retained_product_modules: list[dict[str, Any]] = []
        if args.output and args.output.is_file():
            previous = json.loads(args.output.read_text(encoding="utf-8"))
            candidate = previous.get("productModules", [])
            if isinstance(candidate, list) and all(isinstance(item, dict) for item in candidate):
                retained_product_modules = candidate
        result = inventory(root, retained_product_modules)
    except (OSError, ValueError) as error:
        print(f"inventory failed: {error}", file=sys.stderr)
        return 2
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
