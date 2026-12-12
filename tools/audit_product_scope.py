#!/usr/bin/env python3
"""Enforce that every first-party feature and CI workflow is product-only."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIRST_PARTY = frozenset({".github", "capabilities", "docs", "sim", "tools", "tests", "webapp"})
EXCLUDED_PREFIX = ("third_party/", "docs/evidence/", "webapp/legacy/vendor/")
EXCLUDED_FILES = frozenset({
    "MASTERPROMPT.md", "STYRDOKUMENT.md",
    "tools/audit_product_scope.py",
    "capabilities/inet-4.7.0.json",
})
FORBIDDEN = re.compile(r"research|forskn|experiment", re.IGNORECASE)


def active_sources() -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
    )
    paths = [raw.decode("utf-8") for raw in result.stdout.split(b"\0") if raw]
    return sorted(
        p for p in paths
        if not p.startswith(EXCLUDED_PREFIX)
        and (p.split("/", 1)[0] in FIRST_PARTY or p == "README.md")
    )


def audit_paths(paths: list[str]) -> list[str]:
    violations: list[str] = []
    for path in paths:
        if FORBIDDEN.search(path):
            violations.append("forbidden non-product path: " + path)
        if path in EXCLUDED_FILES:
            continue
        source = ROOT / path
        if not source.is_file():
            violations.append("tracked file absent: " + path)
            continue
        try:
            content = source.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue  # Images and other binary artifacts have no source text.
        for number, line in enumerate(content.splitlines(), 1):
            if FORBIDDEN.search(line):
                violations.append(
                    f"{path}:{number}: prohibited standalone activity: "
                    + line.strip()[:140]
                )
    return violations


def main() -> int:
    violations = audit_paths(active_sources())
    if violations:
        for entry in violations[:120]:
            print(entry, file=sys.stderr)
        if len(violations) > 120:
            print(f"... plus {len(violations) - 120} other violations",
                  file=sys.stderr)
        print(f"PRODUCT_SCOPE_REJECTED: {len(violations)} violations",
              file=sys.stderr)
        return 1
    print("PRODUCT_SCOPE_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
