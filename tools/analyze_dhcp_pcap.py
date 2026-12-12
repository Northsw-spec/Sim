#!/usr/bin/env python3
"""Analyze one real Ethernet DHCP PCAP using Sim's production packet decoder.

Usage:
    python3 tools/analyze_dhcp_pcap.py capture.pcap
    python3 tools/analyze_dhcp_pcap.py capture.pcap --pool-start 192.0.2.100 --pool-end 192.0.2.199
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.dhcp_capture_analysis import analyze_dhcp_pcap  # noqa: E402
from sim.evidence_io import read_bounded_regular_bytes  # noqa: E402
from sim.pcap_dhcp import MAX_BYTES  # noqa: E402


def main() -> int:
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("pcap", type=Path)
    arg.add_argument("--pool-start")
    arg.add_argument("--pool-end")
    args = arg.parse_args()
    if (args.pool_start is None) != (args.pool_end is None):
        arg.error("--pool-start and --pool-end must be supplied together")
    pool = ({"start": args.pool_start, "end": args.pool_end}
            if args.pool_start is not None else None)
    try:
        raw = read_bounded_regular_bytes(args.pcap, MAX_BYTES)
        result = analyze_dhcp_pcap(raw, expected_pool=pool)
    except (OSError, ValueError) as error:
        arg.error(str(error))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
