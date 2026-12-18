#!/usr/bin/env python3
"""Verify bounded, source-owned DNS A/UDP request and NXDOMAIN profiles."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.pcap_dns import verify_dns_capture
from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_dns_fixture import RECORD_TTL, RECORD_IP, dns_document


def expectations(positive: bool) -> dict:
    address = ipaddress.IPv4Address(RECORD_IP).packed if positive else bytes(4)
    values = [
        ("client", "dnsQueriesSent", 1),
        ("client", "dnsRepliesReceived", 1),
        ("client", "dnsRcode", 0 if positive else 3),
        ("client", "dnsAnswerCount", int(positive)),
        ("client", "dnsAnswerTtl", RECORD_TTL if positive else 0),
        ("server", "dnsQueriesReceived", 1),
        ("server", "dnsAnswersSent", int(positive)),
        ("server", "dnsNxDomainSent", int(not positive)),
        ("server", "dnsNotImpSent", 0),
    ]
    values.extend(("client", "dnsAnswerOctet" + str(index), byte)
                  for index, byte in enumerate(address))
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": host, "moduleSuffix": "app[0]", "scalar": scalar,
         "operator": "=", "value": value}
        for host, scalar, value in values
    ]}


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    built = subprocess.run([
        sys.executable, str(ROOT / "tools/build_product_extension.py"),
        "--extension", "SimDns", "--engine-root", str(args.engine_root.resolve()),
        "--output", str(output / "native-product"),
    ], cwd=ROOT, capture_output=True, text=True, timeout=180)
    if built.returncode:
        raise RuntimeError("DNS native build failed: " + built.stderr[-8000:])
    extension = Path(json.loads(built.stdout)["manifest"])
    results = []
    for label, positive in (("dns-a-positive", True), ("dns-a-nxdomain", False)):
        document = dns_document(positive=positive)
        result = _verified_case(
            label, document, expectations(positive), output=output,
            engine_root=args.engine_root.resolve(),
            inventory_path=ROOT / "capabilities/inet-4.7.0.json",
            timeout=args.timeout, record_eventlog=True, record_pcap=True,
            extension_manifest=extension,
        )
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        result["dnsObservations"] = verify_dns_capture(
            manifest_path.parent, json.loads(manifest_path.read_text()), document,
        )
        results.append(result)
    if len({item["commitSha"] for item in results}) != 1 or not all(
        item["workingTreeClean"] for item in results
    ):
        raise RuntimeError("DNS cases require one clean source revision")
    report = {
        "schemaVersion": 1, "status": "PASS", "cases": len(results),
        "commitSha": results[0]["commitSha"], "results": results,
    }
    (output / "suite-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "cases", "commitSha")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
