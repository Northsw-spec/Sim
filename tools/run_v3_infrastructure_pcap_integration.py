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
from sim.sca import MAX_SCA_BYTES  # noqa: E402
from sim.observed_timeline import MAX_TIMELINE_VECTOR_BYTES  # noqa: E402
from sim.verified_wifi_mac_boundary import verify_wifi_mac_boundary  # noqa: E402
from sim.kernel_cable_hops import MAX_KERNEL_ELOG_BYTES  # noqa: E402
from sim.verified_wifi_radio_hops import verify_native_wifi_radio_hops  # noqa: E402
from sim.pcap_wifi import (  # noqa: E402
    verify_native_wifi_captures,
)
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_infrastructure_fixture import (  # noqa: E402
    infrastructure_pcap_document, infrastructure_expectations,
)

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
        # All capture options come exclusively from the trusted runner.
        # The source document must not contain ANY native PCAP INI setting.
        model = compile_document(
            document, inventory, record_wifi_pcap=True, record_eventlog=True)
        if (model.status != "GENERATED_NOT_RUN"
                or len(document["relations"]) != 1
                or document["relations"][0]["id"] != "ap-to-wired"
                or model.ini_source.count(".recordPcap = true") != 2
                or model.ini_source.count(".fileFormat = \"pcap\"") != 2
                or len(model.wifi_pcap_captures) != 2
                or {item["sourceModuleId"] for item in model.wifi_pcap_captures}
                   != {"host-a", "access-point"}
                or "radioIn[1]" in model.ned_source):
            raise RuntimeError(label + ": source did not request exactly two native WLAN PCAPs")
        result = _verified_case(
            label, document, infrastructure_expectations(ssid_mismatch=bad_ssid),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
            record_wifi_pcap=True, record_eventlog=True,
            eventlog_cable_policy="require-absent" if bad_ssid else "require-received",
        )
        manifests = list((output / label).glob("scenario-*/manifest.json"))
        if len(manifests) != 1:
            raise RuntimeError(label + ": missing unique native run manifest")
        manifest_path = manifests[0]
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if (manifest.get("kernelEventlogRequested") is not True
                or "results/sim-kernel.elog" not in result["rawFilesSha256"]):
            raise RuntimeError(label + ": missing SHA-bound native OMNeT++ eventlog")
        # Independently replay immutable, source-bound native .elog bytes:
        # BS+SD+SH+ES proves a sendDirect, while a later E proves an
        # actual radio module dispatch for the same message and cause.
        elog_rel = "results/sim-kernel.elog"
        elog_raw = read_bounded_regular_bytes(
            manifest_path.parent / elog_rel, MAX_KERNEL_ELOG_BYTES)
        elog_digest = hashlib.sha256(elog_raw).hexdigest()
        if (elog_digest != manifest["rawFilesSha256"].get(elog_rel)
                or elog_digest != result["rawFilesSha256"].get(elog_rel)
                or manifest["commitSha"] != result["commitSha"]):
            raise RuntimeError(label + ": native radio eventlog integrity/SHA mismatch")
        cable_hops = result["kernelCableHops"]
        if (not isinstance(cable_hops, dict)
                or (bad_ssid and (cable_hops["matchedHops"] != 0
                                  or cable_hops["receiverModuleArrivals"] != 0))
                or (not bad_ssid and (cable_hops["matchedHops"] < 1
                                     or cable_hops["receiverModuleArrivals"] < 1))):
            raise RuntimeError(label + ": native wired-cable control contradicts source SSID")
        radio_hops = verify_native_wifi_radio_hops(
            elog_raw, network_name=model.network_type.rsplit(".", 1)[-1],
            station_name=model.module_names["host-a"],
            access_point_name=model.module_names["access-point"],
            ssid_mismatch=bad_ssid, application_start_seconds="5",
        )
        if (radio_hops["receiverModuleEventArrivals"] < 4
                or radio_hops["wirelessSignalSends"]
                   != radio_hops["receiverModuleEventArrivals"]
                or not radio_hops["kernelRadioDispatchVerified"]):
            raise RuntimeError(label + ": missing exact native radio sender/receiver dispatches")
        if manifest.get("wifiPcapCaptureRequested") is not True:
            raise RuntimeError(label + ": native WLAN capture was not runner-owned")
        if manifest.get("wifiPcapCaptures") != list(model.wifi_pcap_captures):
            raise RuntimeError(label + ": native WLAN capture source contract differs")
        replayed = verify_native_wifi_captures(
            manifest_path.parent, model.wifi_pcap_captures,
            result["rawFilesSha256"])
        if replayed != manifest.get("wifiPcapObservations"):
            raise RuntimeError(label + ": independently replayed WLAN bytes disagree")
        captures = {}
        for item in replayed:
            capture = item["capture"]
            source_id, digest = (
                capture["sourceModuleId"], item["sourceRawPcapSha256"])
            if (digest != result["rawFilesSha256"].get(capture["relativePath"])
                    or result["commitSha"] != manifest.get("commitSha")):
                raise RuntimeError(label + ": native WLAN SHA/commit mismatch")
            captures[source_id] = dict(
                item["observations"], sourceRawPcapSha256=digest,
                sourceDocumentModuleId=source_id,
                relativePath=capture["relativePath"])
        if set(captures) != {"host-a", "access-point"}:
            raise RuntimeError(label + ": missing one of two source WLAN capture points")
        # Equal *counts* across raw recordings and native radio events
        # are a consistency check, NOT a per-frame ID/PCAP-byte join.
        if (radio_hops["wirelessSignalSends"] != captures["host-a"]["packetCount"]
                or radio_hops["wirelessSignalSends"] != captures["access-point"]["packetCount"]):
            raise RuntimeError(label + ": native radio event count differs from recorded MAC frames")
        result["wifiNativeKernelRadioProof"] = dict(
            radio_hops, sourceRawEventlogSha256=elog_digest,
            sourceRawEventlogPath=elog_rel)
        # Independently inspect exact raw native MAC upper/lower E/T/V
        # and scalar observations. Only SHA-authenticated files from the
        # same independent replay can satisfy this source-bound gate.
        source_mac_bytes = {}
        source_mac_hashes = {}
        for rel, maximum in (
            ("results/General-#0.sca", MAX_SCA_BYTES),
            ("results/General-#0.vec", MAX_TIMELINE_VECTOR_BYTES),
        ):
            raw = read_bounded_regular_bytes(manifest_path.parent / rel, maximum)
            digest = hashlib.sha256(raw).hexdigest()
            if (digest != manifest["rawFilesSha256"].get(rel)
                    or digest != result["rawFilesSha256"].get(rel)):
                raise RuntimeError(label + ": native 802.11 MAC scalar/vector SHA mismatch")
            source_mac_bytes[rel] = raw
            source_mac_hashes[rel] = digest
        mac_boundary = verify_wifi_mac_boundary(
            source_mac_bytes["results/General-#0.sca"],
            source_mac_bytes["results/General-#0.vec"],
            network_instance=model.network_type.rsplit(".", 1)[-1],
            station_name=model.module_names["host-a"],
            access_point_name=model.module_names["access-point"],
            wired_host_name=model.module_names["host-b"],
            wrong_ssid=bad_ssid,
        )
        if (mac_boundary["wiredSinkUdpPackets"] != (0 if bad_ssid else
                mac_boundary["macCounts"]["accessPoint"]["sentToUpper"])
                or mac_boundary["macUpperBoundaryForwardingObserved"] == bad_ssid
                or mac_boundary["individualFrameAcceptedByMacVerified"] is not False):
            raise RuntimeError(label + ": native MAC upper-boundary proof failed")
        result["wifiNativeMacBoundaryProof"] = dict(
            mac_boundary, sourceRawFilesSha256=source_mac_hashes)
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
        "claim": "SHA-verified native INET DLT105 MAC headers, E/BS/SD/SH/ES source-bound radio dispatch and E/T/V plus scalar IEEE80211 MAC lower-to-upper boundary counts; no causal frame-identity join or WPA/physical-air proof",
        "results": reports,
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "cases": report["cases"],
                      "commitSha": report["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
