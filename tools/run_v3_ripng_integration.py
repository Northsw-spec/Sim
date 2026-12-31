#!/usr/bin/env python3
"""Run and replay bounded IPv6 RIPng route exchange with a disabled-peer control."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import subprocess

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.pcap_ripng import verify_ripng_captures
from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_ripng_fixture import ripng_direct_pair_document, ripng_expectations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    built = subprocess.run([
        sys.executable, str(ROOT / "tools/build_product_extension.py"),
        "--extension", "SimRipng", "--engine-root", str(args.engine_root.resolve()),
        "--output", str(output / "native-product"),
    ], cwd=ROOT, capture_output=True, text=True, timeout=180)
    if built.returncode:
        raise RuntimeError("SimRipng native build failed: " + built.stderr[-8000:])
    extension = Path(json.loads(built.stdout)["manifest"])
    results = []
    for expect_exchange in (True, False):
        document = ripng_direct_pair_document(disable_peer_interfaces=not expect_exchange)
        label = document["id"]
        result = _verified_case(
            label, document, ripng_expectations(expect_delivery=expect_exchange),
            output=output, engine_root=args.engine_root.resolve(),
            inventory_path=args.inventory.resolve(), timeout=args.timeout,
            record_eventlog=True, record_pcap=True, extension_manifest=extension,
        )
        manifests = sorted((output / label).glob("scenario-*/manifest.json"))
        if len(manifests) != 1:
            raise RuntimeError("RIPng case did not archive exactly one original manifest")
        path = manifests[0]
        manifest = json.loads(path.read_text(encoding="utf-8"))
        result["ripngObservations"] = verify_ripng_captures(
            path.parent, manifest, document, expect_exchange=expect_exchange,
        )
        results.append(result)
    if (len({item.get("commitSha") for item in results}) != 1
            or not all(item.get("workingTreeClean") is True for item in results)):
        raise RuntimeError("RIPng evidence cases must use one clean source revision")
    report = {"schemaVersion": 1, "suite": "v3-native-inet-ripng",
              "status": "PASS", "cases": len(results),
              "commitSha": results[0]["commitSha"], "results": results}
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("status", "cases", "commitSha")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
