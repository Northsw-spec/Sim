#!/usr/bin/env python3
"""Inspect source-to-INET DHCP mapping without compiling or executing DHCP."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.dhcp_native_preflight import inspect_dhcp_native_compatibility
from sim.evidence_io import read_bounded_regular_bytes
from sim.json_contract import loads_strict


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("document", type=Path, help="NetworkDocument v3 JSON")
    parser.add_argument("--inventory", type=Path,
                        default=ROOT / "capabilities/inet-4.7.0.json")
    args = parser.parse_args()
    try:
        document = loads_strict(read_bounded_regular_bytes(args.document, 8 * 1024 * 1024))
        inventory = loads_strict(read_bounded_regular_bytes(args.inventory, 8 * 1024 * 1024))
        result = inspect_dhcp_native_compatibility(document, inventory)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, "DHCP source preflight rejected input: " + str(error) + "\n")
    print(json.dumps(asdict(result), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
