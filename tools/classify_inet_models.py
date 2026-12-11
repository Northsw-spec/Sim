#!/usr/bin/env python3
"""Build deterministic, source-only model classifications from pinned NEDXML."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim.inet_model_classification import classify_index


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        index = json.loads(args.index.read_text(encoding="utf-8"))
        inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
        result = classify_index(index, inventory)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, sort_keys=True,
                                          separators=(",", ":"), ensure_ascii=False) + "\n",
                               encoding="utf-8")
        print(json.dumps({"models": len(result["models"]),
                          "blocked": sum(x["status"] == "BLOCKED"
                                         for x in result["models"])}, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print("model classification failed: " + str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
