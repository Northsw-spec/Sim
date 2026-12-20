#!/usr/bin/env python3
"""Verify bounded native NTPv4 unicast with independent packet replay."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.pcap_ntp import verify_ntp_capture
from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_ntp_fixture import CASES, ntp_document


def expectations(mode: str) -> dict:
    offset = -400 if mode == "behind" else 250
    responds = mode != "silent"
    values = [
        ("client", "ntpRequestsSent", "=", 2),
        ("client", "ntpRepliesReceived", "=", 2 if responds else 0),
        ("server", "ntpRequestsReceived", "=", 2),
        ("server", "ntpRepliesSent", "=", 2 if responds else 0),
    ]
    if responds:
        values.extend([("client", "ntpLastOffsetMs", ">", offset - 5),
                       ("client", "ntpLastOffsetMs", "<", offset + 5),
                       ("client", "ntpLastRoundTripMs", ">=", 0),
                       ("client", "ntpLastRoundTripMs", "<", 5)])
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": host, "moduleSuffix": "app[0]", "scalar": scalar,
         "operator": op, "value": value} for host, scalar, op, value in values]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    built = subprocess.run([
        sys.executable, str(ROOT / "tools/build_product_extension.py"),
        "--extension", "SimNtp", "--engine-root", str(args.engine_root.resolve()),
        "--output", str(output / "native-product"),
    ], cwd=ROOT, capture_output=True, text=True, timeout=180)
    if built.returncode:
        raise RuntimeError("NTP native build failed: " + built.stderr[-8000:])
    extension = Path(json.loads(built.stdout)["manifest"])
    results = []
    for mode, label in CASES.items():
        document = ntp_document(mode)
        result = _verified_case(
            label, document, expectations(mode), output=output,
            engine_root=args.engine_root.resolve(), inventory_path=ROOT / "capabilities/inet-4.7.0.json",
            timeout=args.timeout, record_eventlog=True, record_pcap=True, extension_manifest=extension)
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        result["ntpObservations"] = verify_ntp_capture(
            manifest_path.parent, json.loads(manifest_path.read_text()), document)
        results.append(result)
    if len({item["commitSha"] for item in results}) != 1 or not all(item["workingTreeClean"] for item in results):
        raise RuntimeError("NTP cases require one clean source revision")
    report = {"schemaVersion": 1, "status": "PASS", "cases": len(results),
              "commitSha": results[0]["commitSha"], "results": results}
    (output / "suite-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "cases", "commitSha")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
