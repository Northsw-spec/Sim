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
from sim.pcap import (  # noqa: E402
    verify_pcap_capture_set, compare_declared_cable_arp_capture_bytes,
    inspect_ethernet_pcap, MAX_CAPTURE_BYTES,
)
from sim.verified_wifi_arp_pcap import (  # noqa: E402
    inspect_ieee80211_arp_bytes, compare_native_wifi_arp_captures,
    MAX_80211_ARP_PCAP_BYTES, summarize_native_wifi_capture_provenance,
    verify_arp_cross_medium_temporal_order,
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
                                 record_pcap=True, record_wifi_pcap=True,
                                 record_eventlog=True)
        if (model.status != "GENERATED_NOT_RUN"
                or "GlobalArp" in model.ini_source
                or "**.arp.typename = \"Arp\"" not in model.ini_source
                or len(model.pcap_captures) != 2
                or {item["sourceModuleId"] for item in model.pcap_captures}
                   != {"access-point", "host-b"}
                or {item["sourcePortId"] for item in model.pcap_captures}
                   != {"ap-eth0", "host-b-eth0"}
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
            record_eventlog=True, record_pcap=True, record_wifi_pcap=True,
            permit_empty_ethernet_recorder_output=bad_ssid,
            eventlog_cable_policy="require-absent" if bad_ssid else "require-received",
        )
        paths = list((output/label).glob("scenario-*/manifest.json"))
        if len(paths) != 1:
            raise RuntimeError(label + ": missing one original native run manifest")
        path = paths[0]
        manifest = json.loads(path.read_text(encoding="utf-8"))
        if (manifest.get("pcapCaptureRequested") is not True
                or manifest.get("permitEmptyEthernetRecorderOutput") is not bad_ssid
                or manifest.get("wifiPcapCaptureRequested") is not True
                or manifest.get("kernelEventlogRequested") is not True
                or manifest.get("pcapCaptures") != list(model.pcap_captures)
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
        # Joint original native DLT1 and DLT105 capture on the same
        # engine run, with trusted recording-only FCS/checksum mode.
        ethernet_checked = verify_pcap_capture_set(
            path.parent, model.pcap_captures, result["rawFilesSha256"],
            allowed_wifi_paths=tuple(item["relativePath"]
                                     for item in model.wifi_pcap_captures),
            permit_empty_recorder_output=bad_ssid)
        if ethernet_checked != manifest.get("pcapObservations"):
            raise RuntimeError(label + ": independently replayed Ethernet PCAP differs")
        ethernet_cable = compare_declared_cable_arp_capture_bytes(
            ethernet_checked, document)
        if (ethernet_cable["declaredCablesCompared"] != 1
                or (not bad_ssid
                    and (not ethernet_cable["comparisonComplete"]
                         or ethernet_cable["incompleteCables"] != 0))
                or (bad_ssid
                    and (ethernet_cable["comparisonComplete"]
                         or ethernet_cable["incompleteCables"] != 1))):
            raise RuntimeError(label + ": untrusted or incomplete native Ethernet cable ARP evidence")
        ethernet_digests = {
            entry["capture"]["relativePath"]: entry["rawSha256"]
            for entry in ethernet_checked
        }
        if (len(ethernet_digests) != 2
                or any(digest != manifest["rawFilesSha256"].get(rel)
                       for rel, digest in ethernet_digests.items())):
            raise RuntimeError(label + ": Ethernet raw bytes not SHA-bound to manifest")
        # A second, strictly opt-in interpretation of the ORIGINAL SHA-bound
        # INET 4.7.0 DLT1 recording. The general-purpose Ethernet PCAP
        # interpreter must not presume every DLT1 capture includes FCS.
        # The pinned research fixture demonstrably DOES export FCS; insist
        # that every native frame (including non-ARP) passes original CRC32.
        ethernet_fcs_by_port = {}
        for original in ethernet_checked:
            declared = original["capture"]
            port = declared["sourcePortId"]
            if port in ethernet_fcs_by_port or port not in {"ap-eth0", "host-b-eth0"}:
                raise RuntimeError(label + ": repeated/untrusted Ethernet FCS source port")
            if bad_ssid:
                # The upstream negative recorder is 0 bytes with no
                # PCAP header. It is not a valid zero-packet PCAP and
                # cannot establish CRC32 integrity or absence of traffic.
                ethernet_fcs_by_port[port] = {
                    "sourceModuleId": declared["sourceModuleId"],
                    "rawSha256": original["rawSha256"],
                    "claim": "HEADERLESS_EMPTY_NO_ETHERNET_FCS_OR_ZERO_TRAFFIC_PROOF",
                    "nativeEthernetFcsVerified": False,
                    "nativeEthernetRecordTimeOrderVerified": False,
                    "nativeFramesValidated": None,
                    "nativeArpFramesValidated": None,
                }
                continue
            rel = declared["relativePath"]
            raw = read_bounded_regular_bytes(path.parent / rel, MAX_CAPTURE_BYTES)
            if hashlib.sha256(raw).hexdigest() != original["rawSha256"]:
                raise RuntimeError(label + ": Ethernet FCS raw snapshot differs from source-bound PCAP")
            checked_fcs = inspect_ethernet_pcap(
                raw, require_pinned_inet47_original_fcs=True)
            # Strictly checked FCS does not alter the already-replayed
            # original RFC826 ARP fields or packet timestamps.
            if (not checked_fcs["nativeEthernetFcsVerified"]
                    or checked_fcs["nativeEthernetRecordTimeOrderVerified"] is not True
                    or checked_fcs["nativeEthernetFcsValidatedFrames"] != original["packetRecords"]
                    or checked_fcs["nativeEthernetFcsValidatedArpFrames"] != original["arpFrames"]
                    or any(original.get(key) != value
                           for key, value in checked_fcs.items()
                           if key not in {
                               "nativeEthernetFcsVerified",
                               "nativeEthernetRecordTimeOrderVerified",
                               "nativeEthernetFcsValidatedFrames",
                               "nativeEthernetFcsValidatedArpFrames",
                               "pinnedInet47OriginalFcsCrc32IntegrityOnly",
                               "ethernetPacketInstanceCausalityVerified",
                           })):
                raise RuntimeError(label + ": verified native FCS changes original Ethernet PCAP observations")
            ethernet_fcs_by_port[port] = {
                "sourceModuleId": declared["sourceModuleId"],
                "rawSha256": original["rawSha256"],
                "claim": "PINNED_INET47_NATIVE_ETHERNET_CRC32_BYTES_ONLY",
                "nativeEthernetFcsVerified": True,
                "nativeEthernetRecordTimeOrderVerified": True,
                "nativeFramesValidated": checked_fcs["nativeEthernetFcsValidatedFrames"],
                "nativeArpFramesValidated": checked_fcs["nativeEthernetFcsValidatedArpFrames"],
                "ethernetPacketInstanceCausalityVerified": False,
            }
        if set(ethernet_fcs_by_port) != {"ap-eth0", "host-b-eth0"}:
            raise RuntimeError(label + ": incomplete source-bound Ethernet FCS recorders")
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
        cross_medium_timeline = None
        if bad_ssid:
            # Pinned INET 4.7.0 defers writing the PCAP global header
            # until a packet is emitted. Both DLT1 files are exactly zero
            # bytes here. This is *absence of a capture*, NOT a verified
            # zero-packet PCAP. Independent ARP vectors + kernel eventlog +
            # WLAN evidence remain the negative observation gate.
            if (arp["wiredHostReplyCount"] != 0
                    or any(v["originalArpDataFrames"] for v in recordings.values())
                    or len(ethernet_checked) != 2
                    or any(entry.get("emptyRecorderOutput") is not True
                           or entry.get("arpFrames") is not None
                           or entry.get("packetRecords") is not None
                           or entry["observations"] != []
                           or entry["rawSha256"] != hashlib.sha256(b"").hexdigest()
                           for entry in ethernet_checked)
                    or ethernet_cable["rawByteMatches"] != 0
                    or result["kernelCableHops"]["matchedHops"] != 0):
                raise RuntimeError(label + ": wrong SSID observation or raw recorder provenance invalid")
        else:
            if (any(entry.get("emptyRecorderOutput") is not False
                    for entry in ethernet_checked)
                    or arp["stationRequestCount"] < 1
                    or arp["wiredHostReplyCount"] < 1
                    or candidate["perCaptureArpFrameCounts"]["host-a"] < 2
                    or candidate["perCaptureArpFrameCounts"]["access-point"] < 2
                    or result["kernelCableHops"]["receiverModuleArrivals"] < 2):
                raise RuntimeError(label + ": original INET WLAN ARP request/reply absent")
            header = candidate["headerCandidates"][0]
            originals = {
                "request": header["request"]["rawArpHex"],
                "reply": header["reply"]["rawArpHex"],
            }
            # The exact original 28-octet RFC826 bytes must be captured at
            # BOTH declared physical Ethernet ports. Neither scalar/eventlog
            # packet names nor reconstructed synthetic frames qualify.
            for capture in ethernet_checked:
                if (capture["truncatedForDisplay"]
                        or capture["truncatedPacketRecords"] != 0):
                    raise RuntimeError(label + ": incomplete Ethernet ARP PCAP")
                for opcode, raw_hex in originals.items():
                    matching = [
                        row for row in capture["observations"]
                        if (row["opcode"] == opcode and row["rawArpHex"] == raw_hex
                            and row["ethernetSourceMac"] == row["senderMac"]
                            and (opcode != "reply"
                                 or row["ethernetDestinationMac"]
                                    == header["request"]["arpSourceMac"]))
                    ]
                    if not matching:
                        raise RuntimeError(label + ": missing original RFC826 Ethernet "
                                           + opcode + " at " + capture["capture"]["sourcePortId"])
            if (ethernet_cable["rawByteMatches"] < 2
                    or {row["opcode"] for row in ethernet_cable["observations"]}
                       != {"request", "reply"}
                    or any(row["relationId"] != "ap-to-wired"
                           for row in ethernet_cable["observations"])):
                raise RuntimeError(label + ": missing unique Ethernet request/reply "
                                   "byte matches at canonical cable endpoints")
            # A strict cross-medium timestamp consistency check is separate
            # from native byte identity, NED cable identity, and kernel hops.
            # It establishes ordering only, never individual packet causality.
            cross_medium_timeline = verify_arp_cross_medium_temporal_order(
                candidate, ethernet_checked,
                expected_ports={"ap-eth0": "access-point",
                                "host-b-eth0": "host-b"})
        result["nativeInfrastructureArpProof"] = {
            "claim": "REAL_INET_IPV4_ARP_VECTORS_80211_AND_ETHERNET_RFC826_BYTES",
            "sourceRawFilesSha256": {**digest_map, **radio_digests,
                                     **ethernet_digests},
            "nativeArp": arp,
            "wifiArpPcapObservations": recordings,
            "dualWifiCaptureArpHeaderCandidates": candidate,
            "wifiCaptureProvenance": capture_provenance,
            "sourceBoundEthernetPcapObservations": ethernet_checked,
            "sourceBoundOriginalEthernetFcsByPort": ethernet_fcs_by_port,
            "positiveNativeEthernetFcsVerified": not bad_ssid,
            "positiveNativeEthernetRecordTimeOrderVerified": not bad_ssid,
            "bothSourceBoundWifiRecordTimeOrderVerified": candidate[
                "allSourceBound80211RecordTimeOrderVerified"],
            "negativeEthernetFcsIndependentlyAvailable": False if bad_ssid else None,
            "declaredEthernetCableArpByteObservations": ethernet_cable,
            "crossMediumArpPcapTimeline": cross_medium_timeline,
            "wiredEthernetRfc826FrameBytesVerified": not bad_ssid,
            "negativeEthernetRecorderOutputsEmptyHeaderless": bad_ssid,
            "negativeEthernetZeroTrafficIndependentlyProvenByPcap": False,
            # Matching original bytes at both recorder locations cannot
            # establish unique packet identity or independent RF reception.
            "individualWiredPacketIdentityVerified": False,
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
        "claim": "Actual native INET Arp ETV, SHA-bound DLT105 WLAN and DLT1 Ethernet RFC826 original bytes on both cable ports, kernel arrivals; no unique packet-instance or RF causal join",
        "results": results,
    }
    (output/"suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "cases": report["cases"],
                      "commitSha": report["commitSha"]}, sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
