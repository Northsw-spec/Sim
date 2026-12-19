#!/usr/bin/env python3
"""Real pinned INET mixed-protocol integration; four independent raw replays.

All routing, switching, ICMP and RSTP are executed by OMNeT++/INET.
This runner supplies only configuration, assertions and evidence verification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from tools.typed_v3_mixed_fixture import (  # noqa: E402
    expectations, ospf_icmp_document, vlan_rstp_icmp_document,
    ospf_v2_instance_icmp_document, ospf_multiarea_abr_icmp_document,
)


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def _verified_case(
    label: str, document: dict, expected: dict, *,
    output: Path, engine_root: Path, inventory_path: Path, timeout: int,
    expected_status: str = "CUSTOM_ASSERTIONS_PASSED",
    record_eventlog: bool = False,
    record_pcap: bool = False,
    record_wifi_pcap: bool = False,
    permit_empty_ethernet_recorder_output: bool = False,
    eventlog_cable_policy: str = "require-received",
    extension_manifest: Path | None = None,
) -> dict:
    # Keep the pre-existing Ethernet cable proof strict by default.
    # An explicit all-negative wireless SSID control cannot fabricate
    # a LAN cable hop merely to meet an unrelated positive criterion.
    if (eventlog_cable_policy not in {"require-received", "require-absent"}
            or (not record_eventlog and eventlog_cable_policy != "require-received")):
        raise ValueError("invalid explicit native kernel cable proof policy")
    run = output / label
    run.mkdir(parents=True, exist_ok=False)
    doc_path = run / "document.json"
    rubric_path = run / "expectations.json"
    _write(doc_path, document)
    _write(rubric_path, expected)
    command=[
        sys.executable, str(ROOT / "tools/run_scenario.py"), str(doc_path),
        str(rubric_path), "--engine-root", str(engine_root),
        "--inventory", str(inventory_path), "--output", str(run),
        "--timeout", str(timeout),
    ]
    if extension_manifest is not None:
        if not extension_manifest.is_file():
            raise ValueError("the explicitly built product extension manifest does not exist")
        command.extend(["--extensions", str(extension_manifest)])
    if record_eventlog:
        command.append("--record-eventlog")
    if record_pcap:
        command.append("--record-pcap")
    if record_wifi_pcap:
        command.append("--record-wifi-pcap")
    if permit_empty_ethernet_recorder_output:
        if not record_pcap or eventlog_cable_policy != "require-absent":
            raise ValueError("empty Ethernet capture is supported only in explicit negative control")
        command.append("--permit-empty-ethernet-recorder-output")
    execute = subprocess.run(
        command,cwd=ROOT,capture_output=True,text=True,timeout=timeout+90)
    manifests = sorted(run.glob("scenario-*/manifest.json"))
    if len(manifests) != 1:
        raise RuntimeError(label + ": no unique raw engine manifest: " + execute.stderr[-2500:])
    path = manifests[0]
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if execute.returncode or manifest.get("status") != expected_status:
        # OMNeT++ writes its engine diagnostics into a dedicated run.log,
        # not to the Python wrapper's stdout/stderr. Never hide those errors.
        engine_log_path = path.parent / "run.log"
        if engine_log_path.is_file():
            engine_lines = engine_log_path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
            # LD_DEBUG=libs may produce thousands of ELF loader messages.
            # Collect significant diagnostics from the entire engine log,
            # rather than returning an unhelpful tail of "calling fini".
            markers = ("error", "exception", "cannot", "failed", "not found",
                       "unknown", "l2networkconfigurator", "invalid", "fatal")
            suspicious = [
                line[:450] for line in engine_lines
                if any(marker in line.casefold() for marker in markers)
            ]
            engine_error = (
                "ENGINE LOG MATCHES:\n" + "\n".join(suspicious[-45:])[-7000:]
                + "\nENGINE LOG FIRST LINES:\n"
                + "\n".join(engine_lines[:28])[-1800:]
            )
        else:
            engine_error = "<engine run.log unavailable>"
        # A nonzero engine exit and a failed protocol rubric are different
        # failures. Show which exact genuine native .sca scalar was missing,
        # zero or duplicated. LD_DEBUG can drown out protocol EV_INFO lines;
        # never diagnose lease state from the first loader messages.
        failed_scalars = [
            {key: item.get(key) for key in
             ("moduleId", "moduleSuffix", "scalar", "actual",
              "expected", "operator", "matches", "passed")}
            for item in manifest.get("assertions", [])
            if item.get("passed") is not True or item.get("matches") != 1
        ]
        failed_log = [
            item for item in manifest.get("logAssertions", [])
            if item.get("passed") is not True
        ]
        scalar_sample = [
            {key: item.get(key) for key in ("module", "name", "rawValue")}
            for item in manifest.get("scalars", [])
            if "dhcp" in str(item.get("name", "")).casefold()
            or "ping" in str(item.get("name", "")).casefold()
        ][:30]
        diagnostics = {
            "status": manifest.get("status"), "case": label,
            "resultSetError": manifest.get("resultSetError"),
            "engineExitCode": manifest.get("exitCode"),
            "failingScalarAssertions": failed_scalars[:20],
            "failingLogAssertions": failed_log[:20],
            "nativeScalarSample": scalar_sample,
            "engineDiagnostics": engine_error[:5500],
        }
        (run / "failure-summary.json").write_text(
            json.dumps(diagnostics, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        raise RuntimeError(
            label + ": INET observations contradict the rubric: "
            + json.dumps({key: value for key, value in diagnostics.items()
                          if key != "engineDiagnostics"}, sort_keys=True)[-5500:]
            + "\n" + engine_error[-2200:]
            + "\n" + execute.stderr[-750:] + "\n" + execute.stdout[-750:]
        )
    verify = subprocess.run([
        sys.executable, str(ROOT / "tools/verify_evidence.py"), str(path),
        "--inventory", str(inventory_path), "--engine-root", str(engine_root),
    ], cwd=ROOT, capture_output=True, text=True, timeout=timeout + 70)
    if verify.returncode:
        raise RuntimeError(label + ": independent raw replay failed: " + verify.stderr[-2500:])
    verified = json.loads(verify.stdout)
    if (verified.get("verified") is not True
            or verified.get("status") != manifest["status"]
            or verified.get("commitSha") != manifest["commitSha"]
            or verified.get("seed") != manifest["seed"]):
        raise RuntimeError(label + ": raw replay contradicts original evidence")
    traced_hops = None
    if record_eventlog:
        # Positive LIVE INET proof for the new kernel-to-v3 cable binding,
        # not a unit-test substitution. Distinct from pure compiler checks.
        if manifest.get("kernelEventlogRequested") is not True:
            raise RuntimeError(label + ": eventlog opt-in not recorded in raw proof")
        from sim.kernel_cable_hops import parse_declared_kernel_hops
        eventlog=path.parent/"results"/"sim-kernel.elog"
        traced_hops=parse_declared_kernel_hops(
            eventlog,document,json.loads(inventory_path.read_text(encoding="utf-8")))
        if eventlog_cable_policy == "require-received":
            if traced_hops["matchedHops"]<1:
                raise RuntimeError(label + ": real INET eventlog had no source-bound cable SendHop")
            if traced_hops["receiverModuleArrivals"]<1:
                raise RuntimeError(label + ": no real INET E event reached the declared receiver node")
        elif (traced_hops["matchedHops"] != 0
                or traced_hops["receiverModuleArrivals"] != 0):
            raise RuntimeError(label + ": negative source case unexpectedly crossed the wired cable")
        if (traced_hops["packetDeliveryVerified"] is not False
                or traced_hops["icmpSuccessVerified"] is not False):
            raise RuntimeError(label + ": kernel receipt falsely asserted application delivery")
    ping_observation = None
    arp_observation = None
    arp_packet_vectors = None
    arp_pcap_frames = None
    multi_cable_pcap = None
    if record_eventlog and label == "direct-link-intact-baseline":
        from sim.verified_icmp_reply import summarize_verified_ping_app
        from sim.sca import inspect_result_set
        scalar_path, vector_path, _index, _vector_meta = inspect_result_set(
            path.parent/"results")
        ping_observation=summarize_verified_ping_app(document,
            json.loads(inventory_path.read_text(encoding="utf-8")),{
                "kind":"ICMP","sourceDocumentId":document["id"],
                "sourceRevision":document["revision"],"probeSourceId":"host-a",
                "probeSourceInterfaceId":"if-host-a-eth0",
                "probeSourceIPv4":"192.168.42.1",
                "probeDestinationIPv4":"192.168.42.2",
            },scalar_path)
        if (ping_observation["pingRepliesObserved"] < 1
                or ping_observation["pingRequestsSent"]
                   < ping_observation["pingRepliesObserved"]
                or ping_observation["rttVerified"] is not False):
            raise RuntimeError(label + ": real INET PingApp receiver scalar proof failed")
        # Same original, independently replayed .sca: these exact INET
        # ipv4.arp node counters are observable in the live direct-link
        # baseline. This is NOT a paired ARP request/reply or a session trace.
        from sim.verified_arp_observation import summarize_verified_arp_counters
        arp = summarize_verified_arp_counters(document,
            json.loads(inventory_path.read_text(encoding="utf-8")),{
                "kind":"ICMP","sourceDocumentId":document["id"],
                "sourceRevision":document["revision"],"probeSourceId":"host-a",
                "probeSourceInterfaceId":"if-host-a-eth0",
                "probeSourceIPv4":"192.168.42.1",
                "probeDestinationIPv4":"192.168.42.2",
            },scalar_path)
        arp_observation = arp
        source_arp, dest_arp = arp["source"], arp["destination"]
        if (arp["claim"] != "REAL_INET_ARP_ENDPOINT_COUNTERS_ONLY"
                or source_arp["status"] != "OBSERVED"
                or dest_arp["status"] != "OBSERVED"
                or source_arp["sourceModuleId"] != "host-a"
                or dest_arp["sourceModuleId"] != "host-b"
                or source_arp["counters"]["arpResolutionInitiated:count"] < 1
                or source_arp["counters"]["arpRequestSent:count"] < 1
                or dest_arp["counters"]["arpReplySent:count"] < 1
                or arp["arpSessionVerified"] is not False
                or arp["requestReplyPaired"] is not False
                or arp["neighborMappingVerified"] is not False):
            raise RuntimeError(label + ": real INET ARP endpoint counters were not independently observed")
        # INET 4.7.0 Arp.ned writes these real timestamped E/T/V samples.
        # Independently validate the exact .vec raw digest against the
        # replayed manifest. An ARP count cannot substitute for signal samples.
        from sim.evidence_io import read_bounded_regular_bytes
        from sim.observed_timeline import observed_packet_vectors, MAX_TIMELINE_VECTOR_BYTES
        vector_rel=vector_path.relative_to(path.parent).as_posix()
        vector_raw=read_bounded_regular_bytes(vector_path,MAX_TIMELINE_VECTOR_BYTES)
        if hashlib.sha256(vector_raw).hexdigest()!=manifest["rawFilesSha256"].get(vector_rel):
            raise RuntimeError(label + ": ARP vector raw bytes differ from verified engine manifest")
        timeline=observed_packet_vectors(vector_raw)
        if timeline["claim"]!="ENGINE_VECTOR_OBSERVATION_ONLY":
            raise RuntimeError(label + ": ARP vector data is not native engine evidence")
        source_samples=[s for s in timeline["observations"]
                        if s["engineModule"]==source_arp["engineModule"]
                        and s["signal"]=="arpRequestSent:vector(packetBytes)"
                        and float(s["rawValue"])>0]
        dest_samples=[s for s in timeline["observations"]
                      if s["engineModule"]==dest_arp["engineModule"]
                      and s["signal"]=="arpReplySent:vector(packetBytes)"
                      and float(s["rawValue"])>0]
        if not source_samples or not dest_samples:
            raise RuntimeError(label + ": exact INET ARP request/reply vector samples not independently observed")
        arp_packet_vectors={
            "claim":"REAL_INET_ARP_PACKET_BYTES_VECTOR_SAMPLES_ONLY",
            "source":source_samples, "destination":dest_samples,
            "perPacketIdentityVerified":False, "arpSessionVerified":False,
            "requestReplyPaired":False, "packetPathVerified":False,
            "boundedTimelineTruncated":timeline["truncated"],
            "sourceRawVectorSha256":hashlib.sha256(vector_raw).hexdigest(),
        }
    if record_pcap and label == "direct-link-intact-baseline":
        from sim.pcap import verify_pcap_capture_set
        from sim.evidence_io import read_bounded_regular_bytes
        # The independent verifier already replayed the same PCAP bytes.
        # The integration assertion now checks their concrete meaning at
        # exact compiled interface modules; it never guesses a packet path.
        captures=manifest.get("pcapCaptures",[])
        if manifest.get("pcapCaptureRequested") is not True or len(captures)!=2:
            raise RuntimeError(label + ": no native per-interface PCAP binding")
        captures_by_owner={c["sourceModuleId"]:c for c in captures}
        if set(captures_by_owner)!={"host-a","host-b"}:
            raise RuntimeError(label + ": PCAP interfaces are not the two native hosts")
        checked=verify_pcap_capture_set(path.parent,captures,manifest["rawFilesSha256"])
        data={c["capture"]["sourceModuleId"]:c for c in checked}
        source_requests=[
            sample for sample in data["host-a"]["observations"]
            if sample["opcode"]=="request"
            and sample["senderIPv4"]=="192.168.42.1"
            and sample["targetIPv4"]=="192.168.42.2"
        ]
        destination_replies=[
            sample for sample in data["host-b"]["observations"]
            if sample["opcode"]=="reply"
            and sample["senderIPv4"]=="192.168.42.2"
            and sample["targetIPv4"]=="192.168.42.1"
        ]
        if not source_requests or not destination_replies:
            raise RuntimeError(label + ": native Ethernet PCAP lacks actual ARP request/reply bytes")
        from sim.pcap import compare_two_ethernet_arp_capture_points
        matching=compare_two_ethernet_arp_capture_points(checked,document)
        if (matching["declaredDirectCableId"]!="access-cable"
                or matching["rawByteMatches"]<2
                or {item["opcode"] for item in matching["matches"]}!={"request","reply"}
                or matching["packetIdentityVerified"] is not False
                or matching["packetPathVerified"] is not False):
            raise RuntimeError(label + ": exact ARP Ethernet frame bytes not observed at both real ports")
        from sim.pcap import compare_declared_cable_arp_capture_bytes
        cable_matches=compare_declared_cable_arp_capture_bytes(checked,document)
        if (cable_matches["declaredCablesCompared"]!=1
                or cable_matches["rawByteMatches"]<2
                or {item["opcode"] for item in cable_matches["observations"]}!={"request","reply"}
                or cable_matches["packetPathVerified"] is not False
                or cable_matches["cableDeliveryVerified"] is not False):
            raise RuntimeError(label + ": exact ARP bytes absent at both declared direct-link ports")
        from sim.pcap_icmp import unique_echo_header_candidates, compare_declared_cable_icmp_echo_capture_bytes
        from sim.pcap_arp import unique_arp_header_candidates
        source_echo=data["host-a"]["icmpEcho"]
        echo_candidates=unique_echo_header_candidates(source_echo)
        if (source_echo["echoRequests"]<1 or source_echo["echoReplies"]<1
                or echo_candidates["uniqueHeaderCandidates"]<1
                or echo_candidates["causalRequestReplyVerified"] is not False
                or echo_candidates["rttVerified"] is not False):
            raise RuntimeError(label + ": checksum-verified ICMP Echo bytes absent from real source PCAP")
        # A stronger, still strictly limited evidence join: exact whole
        # checksum-valid ICMP Echo bytes at both ends of a physical cable.
        # This is NOT a causal packet journey or end-to-end hop proof.
        source_arp_headers=unique_arp_header_candidates(data["host-a"])
        if (source_arp_headers["uniqueHeaderCandidates"]<1
                or source_arp_headers["arpSessionVerified"] is not False
                or source_arp_headers["requestReplyPaired"] is not False):
            raise RuntimeError(label + ": exact RFC 826 ARP header candidate not observed in native source PCAP")
        cable_echo=compare_declared_cable_icmp_echo_capture_bytes(checked,document)
        if (cable_echo["declaredCablesCompared"]!=1
                or cable_echo["rawFrameByteMatches"]<2
                or {item["opcode"] for item in cable_echo["observations"]}!={"request","reply"}
                or cable_echo["packetPathVerified"] is not False
                or cable_echo["cableDeliveryVerified"] is not False):
            raise RuntimeError(label + ": exact checksum-valid ICMP bytes absent at both real cable ports")
        arp_pcap_frames={
            "declaredCableIcmpEchoBytes":cable_echo,
            "sourceArpHeaderCandidates":source_arp_headers,
            "sourceIcmpEcho":source_echo,
            "sourceIcmpEchoHeaderCandidates":echo_candidates,
            "identicalArpFrameBytes":matching,
            "declaredCableArpFrameBytes":cable_matches,
            "claim":"REAL_INET_ETHERNET_ARP_CAPTURE_BYTES_ONLY",
            "sourceRequestSamples":source_requests[:20],
            "destinationReplySamples":destination_replies[:20],
            "pcapFiles":checked,
            "requestReplyPaired":False,
            "packetPathVerified":False,
        }
    if record_pcap and label == "vlan-rstp-icmp-positive":
        from sim.pcap import (
            verify_pcap_capture_set, compare_declared_cable_arp_capture_bytes,
        )
        expected_captures=manifest.get("pcapCaptures",[])
        # These are 2 exact host interfaces + 4 switch ports on 3 cables.
        if (manifest.get("pcapCaptureRequested") is not True
                or len(expected_captures)!=6
                or len({c["sourcePortId"] for c in expected_captures})!=6
                or {c["sourceModuleId"] for c in expected_captures}
                   != {"host-a","host-b","switch-a","switch-b"}):
            raise RuntimeError(label + ": missing exact native switch/host PCAP port identity")
        replay=verify_pcap_capture_set(path.parent,expected_captures,manifest["rawFilesSha256"])
        cables=compare_declared_cable_arp_capture_bytes(replay,document)
        if (cables["declaredCablesCompared"]!=3
                or cables["rawByteMatches"]<2
                or len({row["relationId"] for row in cables["observations"]})<2
                or cables["cableDeliveryVerified"] is not False
                or cables["forwardingVerified"] is not False
                or cables["packetPathVerified"] is not False):
            raise RuntimeError(label + ": native L2 ARP bytes not observed across declared switch cables")
        from sim.pcap_icmp import compare_declared_cable_icmp_echo_capture_bytes
        echo_cables=compare_declared_cable_icmp_echo_capture_bytes(replay,document)
        if (echo_cables["declaredCablesCompared"]!=3
                or echo_cables["rawFrameByteMatches"]<3
                or len({row["relationId"] for row in echo_cables["observations"]})!=3
                or echo_cables["packetPathVerified"] is not False
                or echo_cables["cableDeliveryVerified"] is not False):
            raise RuntimeError(label + ": exact ICMP Echo bytes absent on one or more native switch cables")
        multi_cable_pcap={
            "declaredCableIcmpEchoBytes":echo_cables,
            "claim":"REAL_INET_MULTIPORT_ARP_CAPTURE_BYTES_ONLY",
            "captures":replay,
            "cableByteObservations":cables,
            "packetPathVerified":False,
            "forwardingVerified":False,
            "arpSessionVerified":False,
        }
    return {
        "pingAppReplySummary":ping_observation,
        "arpEndpointCounterSummary":arp_observation,
        "arpPacketSignalVectorProof":arp_packet_vectors,
        "arpRawEthernetPcapProof":arp_pcap_frames,
        "multiCableEthernetPcapProof":multi_cable_pcap,
        "kernelCableHops":traced_hops,
        "id": label, "documentId": document["id"],
        "status": manifest["status"], "commitSha": manifest["commitSha"],
        "seed": manifest["seed"], "assertions": manifest["assertions"],
        "logAssertions": manifest["logAssertions"],
        "independentReplay": verified, "workingTreeClean": manifest["workingTreeClean"],
        "manifestSha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "rawFilesSha256": manifest["rawFilesSha256"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=55)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path, engine_root = args.inventory.resolve(), args.engine_root.resolve()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    cases = (
        ("ospf-icmp-positive", ospf_icmp_document(area_mismatch=False), False,
         ("OSPFASConfig", "PingApp", "ipv4.configurator.networkConfiguratorModule")),
        ("ospf-icmp-area-mismatch", ospf_icmp_document(area_mismatch=True), True,
         ("OSPFASConfig", "PingApp", "0.0.0.1")),
        ("vlan-rstp-icmp-positive", vlan_rstp_icmp_document(bad_tag=False), False,
         ("VlanPolicyLayer", "PingApp", "mappedVlanIds")),
        ("vlan-rstp-icmp-bad-tag", vlan_rstp_icmp_document(bad_tag=True), True,
         ("VlanPolicyLayer", "PingApp", "81")),
        ("ospf-instance-v2-icmp-positive", ospf_v2_instance_icmp_document(), False,
         ("OSPFASConfig", "PingApp", "RFC1583Compatible")),
        ("ospf-multiarea-abr-icmp-positive", ospf_multiarea_abr_icmp_document(), False,
         ("OSPFASConfig", "PingApp", "0.0.0.1", "0.0.0.2", "areaID")),
    )
    reports: list[dict] = []
    for label, raw, negative, markers in cases:
        document = validate_document(raw, inventory)
        model = compile_document(document, inventory)
        compiled = model.ned_source + "\n" + model.ini_source
        if any(marker not in compiled for marker in markers):
            raise RuntimeError(label + ": expected distinct typed adapter settings not emitted")
        if "vlan-rstp" in label and "Rstp" not in model.ned_source:
            raise RuntimeError(label + ": STP protocol was not enabled in NED")
        report = _verified_case(
            label, document, expectations("host-a", negative=negative),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
            record_eventlog=(label=="vlan-rstp-icmp-positive"),
            record_pcap=(label=="vlan-rstp-icmp-positive"),
        )
        reports.append(report)
        print(json.dumps({"id": label, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)
    # Only gPTP generates traffic in this tree. Require actual cable reception
    # and inspect native counters without inferring clock accuracy from them.
    timing = json.loads((ROOT / "examples/gptp-chain.json").read_text(encoding="utf-8"))
    reports.append(_verified_case(
        "gptp-chain", timing, {"schemaVersion": 1, "assertions": [
            {"moduleId": node, "moduleSuffix": "gptp",
             "scalar": "packetDropNotAddressedToUs:count", "operator": "=", "value": 0}
            for node in ("bridge-a", "bridge-b", "bridge-c")
        ]}, output=output, engine_root=engine_root, inventory_path=inventory_path,
        timeout=args.timeout, record_eventlog=True,
    ))
    # No application traffic. Require native link reception in the IGMP LAN.
    membership = json.loads((ROOT / "examples/igmpv2-membership.json").read_text(encoding="utf-8"))
    reports.append(_verified_case(
        "igmpv2-membership", membership, {"schemaVersion": 1, "assertions": [
            {"moduleId": node, "moduleSuffix": "ipv4.ip",
             "scalar": "packetDropNoRouteFound:count", "operator": "=", "value": 0}
            for node in ("host-a", "router")
        ]}, output=output, engine_root=engine_root, inventory_path=inventory_path,
        timeout=args.timeout, record_eventlog=True,
    ))
    # Observe the control topology only. Cable activity is not a claim of
    # multicast payload delivery or successful pruning.
    for topology in ("pim-dm-transit", "pim-sm-transit"):
        transit = json.loads((ROOT / "examples" / (topology + ".json")).read_text(encoding="utf-8"))
        reports.append(_verified_case(
            topology, transit, {"schemaVersion": 1, "assertions": [
                {"moduleId": node, "moduleSuffix": "ipv4.ip",
                 "scalar": "packetDropForwardingDisabled:count", "operator": "=", "value": 0}
                for node in ("router", "routerb")
            ]}, output=output, engine_root=engine_root, inventory_path=inventory_path,
            timeout=args.timeout, record_eventlog=True,
        ))
    ring = json.loads((ROOT / "examples/mrp-ring.json").read_text(encoding="utf-8"))
    reports.append(_verified_case(
        "mrp-ring", ring, {"schemaVersion": 1, "assertions": [
            {"moduleId": "bridge-a", "moduleSuffix": "bridging", "scalar": counter,
             "operator": ">", "value": 0}
            for counter in ("number of dispatched MRP frames to the network",
                            "number of delivered PDUs to the MRP module")
        ]}, output=output, engine_root=engine_root, inventory_path=inventory_path,
        timeout=args.timeout,
    ))
    # The relay counts both MRP and CFM. This measures client control traffic,
    # not a decoded CCM count or a recovery-time guarantee.
    continuity = json.loads((ROOT / "examples/cfm-continuity.json").read_text(encoding="utf-8"))
    reports.append(_verified_case(
        "cfm-continuity", continuity, {"schemaVersion": 1, "assertions": [
            {"moduleId": client, "moduleSuffix": "bridging",
             "scalar": "number of received PDUs from MRP module", "operator": ">=", "value": 100}
            for client in ("bridge-b", "bridge-c")
        ]}, output=output, engine_root=engine_root, inventory_path=inventory_path,
        timeout=args.timeout,
    ))
    eigrp = json.loads((ROOT / "examples/eigrp-transit.json").read_text(encoding="utf-8"))
    reports.append(_verified_case(
        "eigrp-transit", eigrp, expectations("host-a", negative=False),
        output=output, engine_root=engine_root, inventory_path=inventory_path, timeout=args.timeout,
    ))
    ripng = json.loads((ROOT / "examples/ripng-transit.json").read_text(encoding="utf-8"))
    reports.append(_verified_case(
        "ripng-transit", ripng, {"schemaVersion": 1, "assertions": [
            {"moduleId": node, "moduleSuffix": "rip", "scalar": signal,
             "operator": operator, "value": value}
            for node in ("router", "routerb")
            for signal, operator, value in (("rcvdResponse:count", ">=", 1), ("badResponse:count", "=", 0))
        ]}, output=output, engine_root=engine_root, inventory_path=inventory_path,
        timeout=args.timeout,
    ))
    # The AODV app precedes PingApp in the deterministic host vector.
    adhoc = json.loads((ROOT / "examples/aodv-wlan.json").read_text(encoding="utf-8"))
    reports.append(_verified_case(
        "aodv-wlan", adhoc, {"schemaVersion": 1, "assertions": [
            {"moduleId": "host-a", "moduleSuffix": "app[1]", "scalar": signal,
             "operator": ">", "value": 0}
            for signal in ("Pings sent", "pingRxSeq:count")
        ]}, output=output, engine_root=engine_root, inventory_path=inventory_path,
        timeout=args.timeout,
    ))
    # Both protocols use the MANET routing slot, leaving app[0] for PingApp.
    for topology in ("gpsr-wlan", "dsdv-wlan"):
        radio = json.loads((ROOT / "examples" / (topology + ".json")).read_text(encoding="utf-8"))
        reports.append(_verified_case(
            topology, radio, {"schemaVersion": 1, "assertions": [
                {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": signal,
                 "operator": ">", "value": 0}
                for signal in ("Pings sent", "pingRxSeq:count")
            ]}, output=output, engine_root=engine_root, inventory_path=inventory_path,
            timeout=args.timeout,
        ))
    if len({item["commitSha"] for item in reports}) != 1:
        raise RuntimeError("mixed protocol source commit differs across cases")
    if (reports[0]["seed"] != reports[1]["seed"]
            or reports[2]["seed"] != reports[3]["seed"]):
        raise RuntimeError("negative controls changed seed within a protocol topology")
    if not all(item["workingTreeClean"] for item in reports):
        raise RuntimeError("mixed protocol engine source tree was modified")
    result = {
        "schemaVersion": 1, "suite": "v3-native-inet-mixed-protocols",
        "status": "PASS", "cases": len(reports), "commitSha": reports[0]["commitSha"],
        "scope": "OSPFv2 @1/@2+IPv4+ICMP (including real multi-area ABR), VLAN+RSTP+IPv4+ICMP with negative controls, gPTP, IGMPv2 PIM-DM/SM cable reception RIPng responses, MRP/CFM control frames and ICMP over EIGRP, AODV, GPSR and DSDV",
        "results": reports,
    }
    _write(output / "suite-report.json", result)
    print(json.dumps({"status": result["status"], "cases": len(reports),
                      "commitSha": result["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
