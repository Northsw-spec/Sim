#!/usr/bin/env python3
"""Real pinned INET 4.7 station/AP 802.11 PCAP research proof.

Two cases share NED topology, seed, recorder settings and traffic.
Only station SSID (and source/rubric identity) differs. No fabricated
802.11 frame is accepted: inspect native DLT 105 bytes after run replay
and compare to original manifest SHA256. No WPA or air-hop proof.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from sim.evidence_io import read_bounded_regular_bytes  # noqa: E402
from sim.pcap_wifi import (  # noqa: E402
    MAX_WIFI_PCAP_BYTES, inspect_ieee80211_pcap,
)
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_infrastructure_fixture import (  # noqa: E402
    infrastructure_pcap_document, infrastructure_expectations,
)

PCAP_SOURCES = {
    "host-a": "results/sim-infra-station.pcap",
    "access-point": "results/sim-infra-ap.pcap",
}


def main() -> int:
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--engine-root", type=Path, required=True)
    arg.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    arg.add_argument("--output", type=Path, required=True)
    arg.add_argument("--timeout", type=int, default=55)
    args = arg.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path, engine_root = args.inventory.resolve(), args.engine_root.resolve()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))

    reports = []
    for label, bad_ssid in (
        ("infrastructure-wifi-pcap-ssid-matched", False),
        ("infrastructure-wifi-pcap-ssid-mismatch", True),
    ):
        source = infrastructure_pcap_document(ssid_mismatch=bad_ssid)
        document = validate_document(source, inventory)
        model = compile_document(document, inventory)
        if (model.status != "GENERATED_NOT_RUN"
                or len(document["relations"]) != 1
                or document["relations"][0]["id"] != "ap-to-wired"
                or model.ini_source.count(".recordPcap = true") != 2
                or model.ini_source.count(".fileFormat = \"pcap\"") != 2
                or any(name not in model.ini_source
                       for name in ("sim-infra-station.pcap", "sim-infra-ap.pcap"))
                or "radioIn[1]" in model.ned_source):
            raise RuntimeError(label + ": source did not request exactly two native WLAN PCAPs")
        result = _verified_case(
            label, document, infrastructure_expectations(ssid_mismatch=bad_ssid),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        manifests = list((output / label).glob("scenario-*/manifest.json"))
        if len(manifests) != 1:
            raise RuntimeError(label + ": missing unique native run manifest")
        manifest_path = manifests[0]
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        captures = {}
        for source_id, relative_path in PCAP_SOURCES.items():
            raw_file = manifest_path.parent / relative_path
            raw = read_bounded_regular_bytes(raw_file, MAX_WIFI_PCAP_BYTES)
            digest = hashlib.sha256(raw).hexdigest()
            if (digest != manifest.get("rawFilesSha256", {}).get(relative_path)
                    or digest != result["rawFilesSha256"].get(relative_path)
                    or result["commitSha"] != manifest.get("commitSha")):
                raise RuntimeError(label + ": captured native WLAN frames failed replay SHA")
            decoded = inspect_ieee80211_pcap(raw)
            captures[source_id] = dict(decoded, sourceRawPcapSha256=digest,
                                       sourceDocumentModuleId=source_id,
                                       relativePath=relative_path)
        mgmt = [frame for capture in captures.values()
                for frame in capture["sampleFrames"]]
        names = {frame["subtypeName"] for frame in mgmt}
        if bad_ssid:
            if "probe-request" not in names or (
                {"association-request", "association-response", "authentication"} & names):
                raise RuntimeError(label + ": wrong SSID shows association/authentication frames")
        else:
            if not {"association-request", "association-response",
                    "authentication"}.issubset(names):
                raise RuntimeError(label + ": required real 802.11 handshake frame types not captured")
        if any(frame["transmitterMAC"] == "00:00:00:00:00:00"
               for frame in mgmt):
            raise RuntimeError(label + ": invalid native MAC transmitter address")
        result["wifiNativePcapProof"] = {
            "claim": "NATIVE_INET_80211_MANAGEMENT_HEADER_BYTES_ONLY",
            "captures": captures, "sourceSsidMismatch": bad_ssid,
            "captureDirectionVerified": False,
            "airDeliveryVerified": False,
            "wpaAuthenticationVerified": False,
        }
        reports.append(result)
        print(json.dumps({"id": label, "status": result["status"],
                          "commitSha": result["commitSha"]}, sort_keys=True), flush=True)

    if (len({r["commitSha"] for r in reports}) != 1
            or len({r["seed"] for r in reports}) != 1
            or not all(r["workingTreeClean"] for r in reports)):
        raise RuntimeError("native Wi-Fi PCAP controls were not the same clean, seeded engine revision")
    report = {
        "schemaVersion": 1, "suite": "v3-inet-infrastructure-80211-pcap",
        "status": "PASS", "cases": len(reports),
        "commitSha": reports[0]["commitSha"],
        "claim": "SHA-verified native INET DLT105 management frame headers and MAC address bytes; no air-hop or WPA security proof",
        "results": reports,
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "cases": report["cases"],
                      "commitSha": report["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
