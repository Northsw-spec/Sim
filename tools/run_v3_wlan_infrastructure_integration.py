#!/usr/bin/env python3
"""Replay real INET infrastructure association and bridged ICMP evidence."""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_wireless_fixture import (
    infrastructure_wlan_document, infrastructure_wlan_expectations,
)


def association_observations(path, *, wrong_channel):
    # INET 4.7.0 Ieee80211Primitives.msg: scan=1, authenticate=2, associate=4.
    accepted = []
    dropped = []
    vectors = {}
    with path.open(encoding="utf-8") as source:
        for line in source:
            fields = line.split()
            if len(fields) == 5 and fields[0] == "vector":
                if fields[2].endswith(".hostA.wlan[0].agent") and fields[3] in (
                    "acceptConfirm:vector", "dropConfirm:vector",
                ):
                    if fields[4] != "ETV" or fields[3] in vectors.values():
                        raise RuntimeError("Unexpected INET station confirmation vector declaration")
                    vectors[fields[1]] = fields[3]
            elif fields and fields[0] in vectors:
                entry = {"event": int(fields[1]), "timeSeconds": fields[2],
                         "confirmation": int(fields[3])}
                if vectors[fields[0]] == "acceptConfirm:vector":
                    accepted.append(entry)
                else:
                    dropped.append(entry)
    if len(vectors) != 2:
        raise RuntimeError("Missing station confirmation vectors")
    if wrong_channel:
        if accepted or not dropped or {row["confirmation"] for row in dropped} != {1}:
            raise RuntimeError("Off-channel station did not exclusively report failed scans")
    elif [row["confirmation"] for row in accepted] != [1, 2, 4] or dropped:
        raise RuntimeError("Expected successful scan, authentication and association in order")
    return {"accepted": accepted, "dropped": dropped}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    reports = []
    for label, wrong_channel in (
        ("infrastructure-wlan-associated", False),
        ("infrastructure-wlan-off-channel", True),
    ):
        result = _verified_case(
            label, infrastructure_wlan_document(wrong_channel=wrong_channel),
            infrastructure_wlan_expectations(wrong_channel=wrong_channel),
            engine_root=args.engine_root.resolve(), output=args.output.resolve(),
            inventory_path=ROOT / "capabilities/inet-4.7.0.json", timeout=args.timeout,
        )
        vector_name, = (name for name in result["rawFilesSha256"] if name.endswith(".vec"))
        run_dir, = (args.output / label).glob("scenario-*")
        result["stationConfirmations"] = association_observations(
            run_dir / vector_name, wrong_channel=wrong_channel,
        )
        reports.append(result)
    if (len({item["commitSha"] for item in reports}) != 1
            or len({item["seed"] for item in reports}) != 1
            or not all(item["workingTreeClean"] for item in reports)):
        raise RuntimeError("Infrastructure WLAN cases must share a clean source revision and seed")
    report = {"schemaVersion": 1, "status": "PASS", "cases": len(reports),
              "commitSha": reports[0]["commitSha"], "results": reports}
    (args.output / "suite-report.json").write_text(json.dumps(report, indent=2) + "\n",
                                                  encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("status", "cases", "commitSha")}))


if __name__ == "__main__":
    main()
