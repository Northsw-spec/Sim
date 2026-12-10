#!/usr/bin/env python3
"""Replay original native Ethernet channel source, .sca and library hashes."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.verified_native_eth_delay import replay_native_eth_delay_evidence


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = replay_native_eth_delay_evidence(args.evidence_root.resolve())
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, "independent native Ethernet delay replay refused: " + str(error) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
