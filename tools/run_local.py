#!/usr/bin/env python3
"""Start the local Sim Chrome application without installing dependencies."""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Read Sim modules from checked-out source, never Git-ignored bytecode. The
# provenance gate separately rejects any caches found in the worktree.
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True
# Refuse local __pycache__ contents as import sources, including caches that
# Git ignores and therefore cannot see in status output.
sys.pycache_prefix = os.devnull

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.app import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
