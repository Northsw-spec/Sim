#!/usr/bin/env python3
"""Backwards-compatible G2 test entrypoint using the *single* canonical runner.

This is not a second verifier. Each reference scenario is evaluated by the same
source, executable pin, engine evidence and assertion contract as the app.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
G2 = ("direct-hosts", "switched-hosts", "missing-route")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, default=Path(os.environ["SIM_ENGINE_ROOT"]) if os.environ.get("SIM_ENGINE_ROOT") else None)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, default=ROOT / "work")
    args = parser.parse_args(argv)
    if args.engine_root is None:
        parser.error("--engine-root or SIM_ENGINE_ROOT is required")
    if not args.engine_root.resolve().is_dir():
        parser.error("the existing, pinned OMNeT++/INET engine is not available")
    failed: list[str] = []
    for case in G2:
        command = [
            sys.executable, str(ROOT / "tools/run_scenario.py"),
            str(ROOT / f"tests/fixtures/g2/{case}.json"),
            str(ROOT / f"tests/fixtures/g2/{case}.expected.json"),
            "--engine-root", str(args.engine_root.resolve()),
            "--inventory", str(args.inventory.resolve()),
            "--output", str(args.output.resolve()),
        ]
        result = subprocess.run(command, cwd=ROOT, check=False, capture_output=True, text=True)
        if result.returncode:
            failed.append(case)
            print(f"G2 {case}: REJECTED (exit {result.returncode})\n{result.stderr[-3000:]}", file=sys.stderr)
        else:
            print(f"G2 {case}: scenario assertions passed; independent artifact verification still required")
    if failed:
        print("Failed cases: " + ", ".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
