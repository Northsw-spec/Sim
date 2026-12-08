#!/usr/bin/env python3
"""Real pinned INET native IPv4 Arp over Wi-Fi bridge, contrasted by SSID.

NOT GlobalArp. Original SHA-bound INET Arp module type, E/T/V ARP requests
and replies, source-bound Ethernet ARP frame bytes at both physical
cable endpoints, and real radio/kernel event dispatch. The research
fixture does not register typed Wi-Fi routing/ARP product facts.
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
from sim.verified_wifi_arp_wire import verify_wifi_real_arp  # noqa: E402
from sim.pcap_wifi import verify_native_wifi_captures  # noqa: E402
from sim.verified_wifi_arp_pcap import (  # noqa: E402
    inspect_ieee80211_arp_bytes, compare_native_wifi_arp_captures,
    MAX_80211_ARP_PCAP_BYTES, summarize_native_wifi_capture_provenance,
)
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_infrastructure_fixture import (  # noqa: E402
    infrastructure_native_arp_document, infrastructure_native_arp_expectations,
)


def main() -> int:
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--engine-root", type=Path, required=True)
    arg.add_argument("--inventory", type=Path, default=ROOT/"capabilities/inet-4.7.0.json")
    arg.add_argument("--output", type=Path, required=True)
    arg.add_argument("--timeout", type=int, default=55)
    args = arg.parse_args()
    output, engine_root, inventory_path = (
        args.output.resolve(), args.engine_root.resolve(), args.inventory.resolve())
    output.mkdir(parents=True, exist_ok=True)
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    results = []
    for label, bad_ssid in (
        ("infrastructure-native-arp-matched-ssid", False),
        ("infrastructure-native-arp-wrong-ssid", True),
    ):
        source = infrastructure_native_arp_document(ssid_mismatch=bad_ssid)
        document = validate_document(source, inventory)
        model = compile_document(document, inventory,
                                 record_wifi_pcap=True,
                                 record_eventlog=True)
        if (model.status != "GENERATED_NOT_RUN"
                or "GlobalArp" in model.ini_source
                or "**.arp.typename = \"Arp\"" not in model.ini_source
                or model.pcap_captures
                or len(model.wifi_pcap_captures) != 2
                or len(document["relations"]) != 1
                or document["relations"][0]["id"] != "ap-to-wired"
                or {item["sourceModuleId"] for item in model.wifi_pcap_captures}
                   != {"access-point", "host-a"}):
            raise RuntimeError(label + ": malformed native ARP research engine boundary")
        result = _verified_case(
            label, document, infrastructure_native_arp_expectations(
                ssid_mismatch=bad_ssid),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
            record_eventlog=True, record_wifi_pcap=True,
            eventlog_cable_policy="require-absent" if bad_ssid else "require-received",
        )
        paths = list((output/label).glob("scenario-*/manifest.json"))
        if len(paths) != 1:
            raise RuntimeError(label + ": missing one original native run manifest")
        path = paths[0]
        manifest = json.loads(path.read_text(encoding="utf-8"))
        if (manifest.get("pcapCaptureRequested") is not False
                or manifest.get("wifiPcapCaptureRequested") is not True
                or manifest.get("kernelEventlogRequested") is not True
                or manifest.get("pcapCaptures") != []
                or manifest.get("wifiPcapCaptures") != list(model.wifi_pcap_captures)):
            raise RuntimeError(label + ": missing runner-owned original PCAP/eventlog contracts")
        raw_evidence = {}
        digest_map = {}
        for rel, limit in (
            ("results/General-#0.sca", MAX_SCA_BYTES),
            ("results/General-#0.vec", MAX_TIMELINE_VECTOR_BYTES),
        ):
            raw = read_bounded_regular_bytes(path.parent / rel, limit)
            sha = hashlib.sha256(raw).hexdigest()
            if (sha != result["rawFilesSha256"].get(rel)
                    or sha != manifest["rawFilesSha256"].get(rel)
                    or result["commitSha"] != manifest.get("commitSha")):
                raise RuntimeError(label + ": native local ARP raw-file SHA differs")
            raw_evidence[rel], digest_map[rel] = raw, sha
        arp = verify_wifi_real_arp(
            raw_evidence["results/General-#0.sca"],
            raw_evidence["results/General-#0.vec"],
            network_instance=model.network_type.rsplit(".", 1)[-1],
            station_name=model.module_names["host-a"],
            wired_host_name=model.module_names["host-b"],
            wrong_ssid=bad_ssid,
        )
        # All original 802.11 packet bytes and wired cable kernel hops
        # are SHA-verified, without enabling Ethernet PcapRecorder:
        # INET 4.7 cannot serialize AP's declared-only Ethernet FCS
        # when converting the real unicast/broadcast ARP frame. Never
        # replace this with a fake Ethernet packet or skip native checks.
        checked = verify_native_wifi_captures(
            path.parent, model.wifi_pcap_captures, result["rawFilesSha256"])
        recordings = {}
        radio_digests = {}
        radio_digests_by_owner = {}
        for capture in checked:
            owner = capture["capture"]["sourceModuleId"]
            rel = capture["capture"]["relativePath"]
            original = read_bounded_regular_bytes(
                path.parent / rel, MAX_80211_ARP_PCAP_BYTES)
            digest = hashlib.sha256(original).hexdigest()
            if (digest != capture["sourceRawPcapSha256"]
                    or digest != result["rawFilesSha256"].get(rel)
                    or digest != manifest["rawFilesSha256"].get(rel)):
                raise RuntimeError(label + ": original WLAN ARP PCAP SHA mismatch")
            recordings[owner] = inspect_ieee80211_arp_bytes(original)
            radio_digests[rel] = digest
            if owner in radio_digests_by_owner:
                raise RuntimeError(label + ": duplicated source-bound WLAN capture owner")
            radio_digests_by_owner[owner] = digest
        capture_provenance = summarize_native_wifi_capture_provenance(
            radio_digests_by_owner)
        candidate = compare_native_wifi_arp_captures(
            recordings, wrong_ssid=bad_ssid)
        if bad_ssid:
            if (arp["wiredHostReplyCount"] != 0
                    or any(v["originalArpDataFrames"] for v in recordings.values())
                    or result["kernelCableHops"]["matchedHops"] != 0):
                raise RuntimeError(label + ": wrong SSID carried native ARP to bridged peer")
        else:
            if (arp["stationRequestCount"] < 1
                    or arp["wiredHostReplyCount"] < 1
                    or candidate["perCaptureArpFrameCounts"]["host-a"] < 2
                    or candidate["perCaptureArpFrameCounts"]["access-point"] < 2
                    or result["kernelCableHops"]["receiverModuleArrivals"] < 2):
                raise RuntimeError(label + ": original INET WLAN ARP request/reply absent")
        result["nativeInfrastructureArpProof"] = {
            "claim": "REAL_INET_IPV4_ARP_VECTORS_AND_80211_RFC826_BYTES_ONLY",
            "sourceRawFilesSha256": {**digest_map, **radio_digests},
            "nativeArp": arp,
            "wifiArpPcapObservations": recordings,
            "dualWifiCaptureArpHeaderCandidates": candidate,
            "wifiCaptureProvenance": capture_provenance,
            # Neither a module label in .elog nor an 802.11 ARP payload
            # establishes original Ethernet RFC826 octets on the AP wire.
            "wiredEthernetRfc826FrameBytesVerified": False,
            "wrongSsid": bad_ssid,
            "individualArpTransactionCausalityVerified": False,
            "wireless80211ArpHeaderBytesVerified": not bad_ssid,
            # The pinned INET 4.7 AP intentionally writes its own MAC to
            # 802.11 FromDS Address3. Real RFC826 ARP sender stays wired
            # host MAC, so successful protocol traffic is not proof of
            # transparent original-source address fidelity.
            "80211TransparentSourceAddressFidelityVerified": False,
            "pinnedInet47ApAddress3RewritingObserved": candidate[
                "pinnedInet47ApAddress3RewritingObserved"],
            "globalArpUsed": False,
        }
        results.append(result)
        print(json.dumps({"id": label, "status": result["status"],
                          "commitSha": result["commitSha"]}, sort_keys=True), flush=True)
    if (len({item["commitSha"] for item in results}) != 1
            or len({item["seed"] for item in results}) != 1
            or any(not item["workingTreeClean"] for item in results)):
        raise RuntimeError("local ARP positive and negative source engines differ")
    report = {
        "schemaVersion": 1, "suite": "v3-inet-ordinary-wifi-arp",
        "status": "PASS", "cases": len(results),
        "commitSha": results[0]["commitSha"],
        "claim": "Actual INET Arp module type, ETV request/reply, SHA-pinned DLT105 802.11 LLC/SNAP RFC826 request/reply original bytes and real cable kernel arrival; no GlobalArp or per-frame radio/ARP causal join",
        "results": results,
    }
    (output/"suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "cases": report["cases"],
                      "commitSha": report["commitSha"]}, sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
