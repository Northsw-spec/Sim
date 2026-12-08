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
from sim.pcap import (  # noqa: E402
    verify_pcap_capture_set, compare_declared_cable_arp_capture_bytes,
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
                or len(model.wifi_pcap_captures) != 2
                or len(document["relations"]) != 1
                or document["relations"][0]["id"] != "ap-to-wired"
                or {item["sourceModuleId"] for item in model.pcap_captures}
                   != {"access-point", "host-b"}
                or {item["sourceModuleId"] for item in model.wifi_pcap_captures}
                   != {"access-point", "host-a"}):
            raise RuntimeError(label + ": malformed native ARP research engine boundary")
        result = _verified_case(
            label, document, infrastructure_native_arp_expectations(
                ssid_mismatch=bad_ssid),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
            record_eventlog=True, record_pcap=True, record_wifi_pcap=True,
            eventlog_cable_policy="require-absent" if bad_ssid else "require-received",
        )
        paths = list((output/label).glob("scenario-*/manifest.json"))
        if len(paths) != 1:
            raise RuntimeError(label + ": missing one original native run manifest")
        path = paths[0]
        manifest = json.loads(path.read_text(encoding="utf-8"))
        if (manifest.get("pcapCaptureRequested") is not True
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
        # Original physical cable PCAPs are separate from the Wi-Fi PCAPs.
        # Compare actual RFC826 ARP frame bytes at the AP and wired sink,
        # without calling equal frame bytes a proven causal journey.
        checked = verify_pcap_capture_set(
            path.parent, model.pcap_captures, result["rawFilesSha256"],
            allowed_wifi_paths=tuple(
                item["relativePath"] for item in model.wifi_pcap_captures),
        )
        cable = compare_declared_cable_arp_capture_bytes(checked, document)
        opcodes = {row["opcode"] for row in cable["observations"]}
        if bad_ssid:
            if (arp["wiredHostReplyCount"] != 0
                    or cable["rawByteMatches"] != 0
                    or any(item["arpFrames"] for item in checked)
                    or result["kernelCableHops"]["matchedHops"] != 0):
                raise RuntimeError(label + ": bad SSID unexpectedly delivered ARP to Ethernet")
        else:
            if (arp["stationRequestCount"] < 1
                    or arp["wiredHostReplyCount"] < 1
                    or cable["rawByteMatches"] < 2
                    or not {"request", "reply"}.issubset(opcodes)
                    or result["kernelCableHops"]["receiverModuleArrivals"] < 2):
                raise RuntimeError(label + ": missing native Arp request/reply bytes on actual bridge")
        result["nativeInfrastructureArpProof"] = {
            "claim": "REAL_INET_IPV4_ARP_VECTORS_AND_ETHERNET_RFC826_BYTES_ONLY",
            "sourceRawFilesSha256": digest_map,
            "nativeArp": arp,
            "ethernetCaptures": checked,
            "declaredCableArp": cable,
            "wrongSsid": bad_ssid,
            "individualArpTransactionCausalityVerified": False,
            "wireless80211ArpHeaderBytesVerified": False,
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
        "claim": "Real INET Arp modules, native ARP request/reply ETV and SHA-verified RFC826 bridge-side Ethernet bytes; no GlobalArp, no individual wireless-frame causal join",
        "results": results,
    }
    (output/"suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "cases": report["cases"],
                      "commitSha": report["commitSha"]}, sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
