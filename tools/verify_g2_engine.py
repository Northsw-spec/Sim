#!/usr/bin/env python3
"""Run the G2 subset through the canonical real-engine matrix and verifier.

No second simulation runner, no separate status interpretation, and no success
without independent replay of archived raw evidence.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.run_engine_matrix import main as matrix_main  # noqa: E402

G2 = ("direct-hosts", "switched-hosts", "missing-route")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, default=Path(os.environ["SIM_ENGINE_ROOT"]) if os.environ.get("SIM_ENGINE_ROOT") else None)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, default=ROOT / "work" / "g2-engine-matrix")
    parser.add_argument("--timeout", type=int, default=45)
    parser.add_argument("--max-total-seconds", type=int, default=240)
    args = parser.parse_args(argv)
    if args.engine_root is None:
        parser.error("--engine-root or SIM_ENGINE_ROOT is required")
    if args.timeout < 1 or args.max_total_seconds < 1:
        parser.error("timeouts must be positive")
    return matrix_main([
        "--engine-root", str(args.engine_root.resolve()),
        "--inventory", str(args.inventory.resolve()),
        "--output", str(args.output.resolve()),
        "--timeout", str(args.timeout),
        "--max-total-seconds", str(args.max_total_seconds),
        "--cases", *G2,
    ])


if __name__ == "__main__":
    raise SystemExit(main())
