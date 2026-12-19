"""Bind verified scenario evidence to the committed scenario catalogue."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .evidence_io import read_bounded_regular_bytes
from .json_contract import loads_strict


EVIDENCE_SOURCE_FILES = (
    "capabilities/inet-4.7.0.json",
    "capabilities/scenarios.json",
    "sim/assess.py",
    "sim/compiler.py",
    "sim/compile_manifest.py",
    "sim/model_binding.py",
    "sim/render_literals.py",
    "sim/ned_renderer.py",
    "sim/ini_renderer.py",
    "sim/capture_planner.py",
    "sim/channel_parameter_contracts.py",
    "sim/domain.py",
    "sim/gate_size_authority.py",
    "sim/ned_channel_source_contracts.py",
    "sim/ned_effective_gate_contracts.py",
    "sim/ned_gate_contracts.py",
    "sim/ned_gate_vector_size_contracts.py",
    "sim/ned_source_classification.py",
    "sim/reviewed_ned_gate_shapes.py",
    "sim/dhcp_capture_analysis.py",
    "sim/pcap_dhcp.py",
    "sim/observers/StpResultRecorder.ned",
    "sim/observers/cpp/StpResultRecorder.cc",
    "sim/observers/cpp/ForwardingGraph.h",
    "sim/dhcp_source_contracts.py",
    "sim/evidence_io.py",
    "sim/storage_quota.py",
    "sim/binding_registry.py",
    "sim/protocol_contracts.py",
    "sim/protocol_projection.py",
    "sim/source_contracts.py",
    "sim/adapter_effects.py",
    "sim/execution_gate.py",
    "sim/inventory_context.py",
    "sim/adapter_stage.py",
    "sim/app.py",
    "sim/runtime_interactions.py",
    "sim/live_control.py",
    "sim/live_network.py",
    "sim/native/SimLiveScheduler.cc",
    "sim/engine_artifacts.py",
    "sim/engine_memory.py",
    "sim/engine_ir.py",
    "sim/native_root_contract.py",
    "sim/ir_validation.py",
    "sim/v3_native_root.py",
    "sim/v3_topology.py",
    "sim/interface_contracts.py",
    "sim/interface_registry.py",
    "sim/v3_structure.py",
    "sim/ned_model_contracts.py",
    "sim/ned_inheritance.py",
    "sim/ned_declarations.py",
    "sim/ir_connections.py",
    "sim/inet_icmp_traffic_binding.py",
    "sim/inet_dns_binding.py",
    "sim/inet_ntp_binding.py",
    "sim/inet_snmp_binding.py",
    "sim/inet_syslog_binding.py",
    "sim/inet_tftp_binding.py",
    "sim/inet_stun_binding.py",
    "sim/inet_http_binding.py",
    "sim/inet_telnet_binding.py",
    "sim/inet_ldap_binding.py",
    "sim/inet_ftp_binding.py",
    "sim/inet_coap_binding.py",
    "sim/inet_modbus_binding.py",
    "sim/inet_mqtt_binding.py",
    "sim/inet_smtp_binding.py",
    "sim/inet_sip_binding.py",
    "sim/inet_rtp_binding.py",
    "sim/inet_mdns_binding.py",
    "sim/inet_llmnr_binding.py",
    "sim/inet_ssdp_binding.py",
    "sim/inet_bfd_binding.py",
    "sim/inet_bgpv4_binding.py",
    "sim/verified_bgp_routes.py",
    "sim/inet_ripng_binding.py",
    "sim/inet_ripv2_binding.py",
    "sim/verified_ripv2_routes.py",
    "sim/observers/SimDns.ned",
    "sim/observers/SimNtp.ned",
    "sim/observers/SimSnmp.ned",
    "sim/observers/SimSyslog.ned",
    "sim/observers/SimTftp.ned",
    "sim/observers/SimStun.ned",
    "sim/observers/SimHttp.ned",
    "sim/observers/SimTelnet.ned",
    "sim/observers/SimLdap.ned",
    "sim/observers/SimFtp.ned",
    "sim/observers/SimCoap.ned",
    "sim/observers/SimModbus.ned",
    "sim/observers/SimMqtt.ned",
    "sim/observers/SimSmtp.ned",
    "sim/observers/SimSip.ned",
    "sim/observers/SimRtp.ned",
    "sim/observers/SimMdns.ned",
    "sim/observers/SimLlmnr.ned",
    "sim/observers/SimSsdp.ned",
    "sim/observers/SimBfd.ned",
    "sim/observers/cpp/SimDns.cc",
    "sim/observers/cpp/SimNtp.cc",
    "sim/observers/cpp/SimSnmp.cc",
    "sim/observers/cpp/SimSyslog.cc",
    "sim/observers/cpp/SimTftp.cc",
    "sim/observers/cpp/SimStun.cc",
    "sim/observers/cpp/SimHttp.cc",
    "sim/observers/cpp/SimTelnet.cc",
    "sim/observers/cpp/SimLdap.cc",
    "sim/observers/cpp/SimFtp.cc",
    "sim/observers/cpp/SimCoap.cc",
    "sim/observers/cpp/SimModbus.cc",
    "sim/observers/cpp/SimMqtt.cc",
    "sim/observers/cpp/SimSmtp.cc",
    "sim/observers/cpp/SimSip.cc",
    "sim/observers/cpp/SimRtp.cc",
    "sim/observers/cpp/SimMdns.cc",
    "sim/observers/cpp/SimLlmnr.cc",
    "sim/observers/cpp/SimSsdp.cc",
    "sim/observers/cpp/SimBfd.cc",
    "sim/pcap_dns.py",
    "sim/duration_values.py",
    "sim/host_app_contracts.py",
    "sim/dhcpv6_topology.py",
    "sim/inet_aodv_binding.py",
    "sim/inet_arp_binding.py",
    "sim/inet_cfm_binding.py",
    "sim/inet_eigrp_binding.py",
    "sim/inet_igmp_binding.py",
    "sim/inet_pim_binding.py",
    "sim/inet_ipv4_binding.py",
    "sim/inet_icmpv6_binding.py",
    "sim/inet_ipv6_binding.py",
    "sim/host_app_composition.py",
    "sim/physical_bindings.py",
    # Raw engine observations are interpreted by these two readers. Their
    # source versions must be pinned in each independently replayed run,
    # even when an older run manifest had no eventlog visualization.
    "sim/kernel_cable_hops.py",
    "sim/observed_timeline.py",
    "sim/run_observations.py",
    "sim/pcap.py",
    "sim/pcap_wifi.py",
    "sim/pcap_arp.py",
    "sim/pcap_icmp.py",
    "sim/pcap_ndp.py",
    "sim/pcap_ipv4_nat.py",
    "sim/pcap_ipv4_acl.py",
    "sim/pcap_udp.py",
    "sim/pcap_ospfv3.py",
    "sim/vendor_binding.py",
    "capabilities/vendor-execution-matrix-v1.json",
    "sim/inet_ospfv2_binding.py",
    "sim/inet_ospfv3_binding.py",
    "sim/inet_ipv4_nat_binding.py",
    "sim/inet_ipv4_acl_binding.py",
    "sim/inet_gpsr_binding.py",
    "sim/inet_gptp_binding.py",
    "sim/inet_mrp_binding.py",
    "sim/inet_stp_binding.py",
    "sim/inet_udp_echo_binding.py",
    "sim/inet_sctp_binding.py",
    "examples/aodv-wlan.json",
    "examples/cfm-continuity.json",
    "examples/dsdv-wlan.json",
    "examples/eigrp-transit.json",
    "examples/gpsr-wlan.json",
    "examples/gptp-chain.json",
    "examples/igmpv2-membership.json",
    "examples/mrp-ring.json",
    "examples/pim-dm-transit.json",
    "examples/pim-sm-transit.json",
    "examples/proxy-arp.json",
    "examples/ripng-transit.json",
    "examples/sctp-echo.json",
    "examples/ntp-clock.json",
    "examples/snmp-monitor.json",
    "examples/syslog-udp.json",
    "examples/tftp-read.json",
    "examples/stun-binding.json",
    "examples/http-get.json",
    "examples/telnet-session.json",
    "examples/ldap-search.json",
    "examples/ftp-retr.json",
    "examples/coap-get.json",
    "examples/modbus-read.json",
    "examples/mqtt-publish.json",
    "examples/smtp-send.json",
    "examples/sip-options.json",
    "examples/ipfix-flow.json",
    "examples/netflow9-rtp.json",
    "examples/rtcp-feedback.json",
    "examples/rtp-pcmu.json",
    "examples/mdns-lookup.json",
    "examples/llmnr-lookup.json",
    "examples/ssdp-search.json",
    "examples/bfd-session.json",
    "sim/inet_tcp_echo_binding.py",
    "sim/inet_link_failure_binding.py",
    "sim/inet_vlan_binding.py",
    "sim/inet_wireless_boundary.py",
    "sim/inet_wlan_interface_binding.py",
    "sim/inet_wlan_infrastructure_binding.py",
    "sim/engine_readiness.py",
    "sim/semantic_v3.py",
    "sim/source_semantic_contracts.py",
    "sim/fact_schema.py",
    "capabilities/fact-model-v3.json",
    "capabilities/engine-proof-coverage-v1.json",
    "sim/json_contract.py",
    "sim/processes.py",
    "sim/repair.py",
    "sim/sca.py",
    "sim/verified_arp_observation.py",
    "sim/verified_icmp_reply.py",
    "sim/verified_isolated_probe.py",
    # Evidence replay reconstructs source-bound candidates with these exact builders.
    "sim/icmp_probes.py",
    "sim/link_fault_probes.py",
    "sim/scenario_provenance.py",
    "sim/source_provenance.py",
    "sim/runner_protocol.py",
    "tools/run_engine_matrix.py",
    "tools/run_v3_scale_integration.py",
    "tools/run_v3_mixed_integration.py",
    "tools/run_v3_general_model_integration.py",
    # The proof harness and source fixtures themselves affect which raw
    # INET runs are claimed. Include the historical omission, not just
    # the runtime/compiler source modules.
    "tools/run_v3_compound_integration.py",
    "tools/run_v3_directed_integration.py",
    "tools/run_v3_ethernet_hub_integration.py",
    "tools/run_v3_ppp_integration.py",
    "tools/typed_v3_compound_fixture.py",
    "tools/run_v3_wireless_integration.py",
    "tools/run_v3_wlan_infrastructure_integration.py",
    "tools/typed_v3_wireless_fixture.py",
    "tools/typed_v3_dhcp_product_fixture.py",
    "tools/run_v3_dhcp_product_integration.py",
    "sim/inet_dhcp_binding.py",
    "sim/inet_dhcpv6_na_binding.py",
    "sim/observers/SimDhcpv6IaNa.ned",
    "sim/observers/SimIpv6NetworkLayer.ned",
    "sim/observers/SimIpv6NeighbourDiscovery.ned",
    "sim/observers/cpp/SimDhcpv6IaNa.cc",
    "sim/inet_dhcpv6_binding.py",
    "sim/pcap_dhcpv6.py",
    "tools/typed_v3_dhcpv6_fixture.py",
    "tools/run_v3_dhcpv6_integration.py",
    "tools/typed_v3_dns_fixture.py",
    "tools/run_v3_dns_integration.py",
    "tools/typed_v3_bgp_fixture.py",
    "tools/run_v3_bgp_integration.py",
    "tools/typed_v3_ospfv3_fixture.py",
    "tools/typed_v3_nat_fixture.py",
    "tools/typed_v3_acl_fixture.py",
    "tools/run_v3_acl_integration.py",
    "tools/run_v3_nat_integration.py",
    "tools/run_v3_ospfv3_integration.py",
    "tools/typed_v3_ripv2_fixture.py",
    "tools/run_v3_ripv2_integration.py",
    "sim/observers/SimDhcpv6Information.ned",
    "sim/observers/cpp/SimDhcpv6Information.cc",
    "sim/observers/cpp/CheckedDhcpServer.cc",
    "sim/observers/cpp/Rfc2131DhcpClient.cc",
    "sim/observers/CheckedDhcpServer.ned",
    "sim/observers/Rfc2131DhcpClient.ned",
    "tools/typed_v3_directed_fixture.py",
    "tools/typed_v3_ppp_fixture.py",
    "tools/audit_engine_coverage.py",
    "tools/run_v3_multiapp_integration.py",
    "tools/typed_v3_multiapp_fixture.py",
    "tools/run_v3_udp_integration.py",
    "tools/run_v3_tcp_integration.py",
    "tools/run_v3_fault_integration.py",
    "tools/typed_v3_fault_fixture.py",
    "tools/typed_v3_tcp_fixture.py",
    "tools/typed_v3_udp_fixture.py",
    "tools/typed_v3_mixed_fixture.py",
    "tools/run_scenario.py",
    "tools/run_probe_source_acceptance.py",
    "tools/build_product_extension.py",
    "tests/live_engine_acceptance.py",
    # These acceptance harnesses define expected behavior and resource evidence.
    "tests/ospf_carrier_acceptance.py",
    "tests/packaged_browser_acceptance.py",
    "tests/three_router_ospf_acceptance.py",
    "tools/run_v3_ipv4_integration.py",
    "tools/run_v3_ipv6_integration.py",
    "tools/typed_v3_ipv4_fixture.py",
    "tools/typed_v3_ipv6_fixture.py",
    "tools/run_v3_ospf_integration.py",
    "tools/run_v3_stp_integration.py",
    "tools/run_v3_vlan_integration.py",
    "tools/typed_v3_icmp_fixture.py",
    "tools/typed_v3_ospf_fixture.py",
    "tools/typed_v3_ospf_negative_fixture.py",
    "tools/typed_v3_stp_fixture.py",
    "tools/typed_v3_vlan_fixture.py",
    "tools/verify_evidence.py",
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _catalog_file(root: Path, relative: Any) -> tuple[str, Path] | None:
    if not isinstance(relative, str) or not relative:
        return None
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts or path.as_posix() != relative:
        return None
    try:
        resolved_root = root.resolve(strict=True)
        resolved_path = resolved_root / path
        if resolved_path.resolve(strict=True) != resolved_path:
            return None
    except (OSError, ValueError, RuntimeError):
        return None
    if not resolved_path.is_file():
        return None
    return path.as_posix(), resolved_path


def bind_scenario_sources(
    document_id: Any,
    source_document_sha256: Any,
    source_expectations_sha256: Any,
    *,
    root: Path,
) -> dict[str, str] | None:
    """Return the trusted reference/repair catalogue binding for these input bytes.

    A reference run must use the exact committed document and expectation files.
    A repair run may use a changed document with the same stable document ID, but
    its expectation bytes must match the catalogue's committed repair rubric.
    """
    if (
        not isinstance(document_id, str)
        or not document_id
        or not isinstance(source_document_sha256, str)
        or not _SHA256_RE.fullmatch(source_document_sha256)
        or not isinstance(source_expectations_sha256, str)
        or not _SHA256_RE.fullmatch(source_expectations_sha256)
    ):
        return None

    entry = _catalog_file(root, "capabilities/scenarios.json")
    if entry is None:
        return None

    def snapshot(path: Path) -> bytes:
        return read_bounded_regular_bytes(path, 256 * 1024 * 1024)

    try:
        catalog = loads_strict(snapshot(entry[1]).decode("utf-8"))
    except (OSError, ValueError):
        return None
    scenarios = catalog.get("scenarios") if isinstance(catalog, dict) else None
    if not isinstance(scenarios, list):
        return None
    ids = set()
    for row in scenarios:
        if (not isinstance(row, dict) or not isinstance(row.get("id"), str)
                or not row["id"] or row["id"] in ids):
            return None
        ids.add(row["id"])

    matches: list[dict[str, str]] = []
    for scenario in scenarios:
        document_file = _catalog_file(root, scenario.get("document"))
        expectation_file = _catalog_file(root, scenario.get("expectations"))
        if document_file is None or expectation_file is None:
            continue
        document_name, document_path = document_file
        expectation_name, expectation_path = expectation_file
        try:
            baseline_bytes = snapshot(document_path)
            baseline = loads_strict(baseline_bytes.decode("utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(baseline, dict) or baseline.get("id") != document_id:
            continue

        try:
            expected_digest = hashlib.sha256(snapshot(expectation_path)).hexdigest()
        except (OSError, ValueError):
            return None
        if (source_document_sha256 == hashlib.sha256(baseline_bytes).hexdigest()
                and source_expectations_sha256 == expected_digest):
            matches.append({
                "catalogId": scenario["id"],
                "document": document_name,
                "expectations": expectation_name,
                "mode": "REFERENCE",
            })
            continue

        repair_file = _catalog_file(root, scenario.get("repairExpectations"))
        if repair_file is not None:
            repair_name, repair_path = repair_file
            try:
                repair_digest = hashlib.sha256(snapshot(repair_path)).hexdigest()
            except (OSError, ValueError):
                return None
            if source_expectations_sha256 == repair_digest:
                matches.append({
                    "catalogId": scenario["id"],
                    "document": document_name,
                    "expectations": repair_name,
                    "mode": "REPAIR",
                })

    if len(matches) != 1:
        return None
    return matches[0]


def bind_verified_status(assertion_status: str, scenario_binding: dict[str, str] | None) -> str:
    """Keep catalogue, custom assertion, and raw engine outcomes distinct."""
    # Passing a repair rubric is evidence of an observed outcome, NOT proof
    # that the intended fault was diagnosed and causally repaired. This status
    # remains distinct from reference scenario verification even with an
    # otherwise trusted catalogue-bound repair rubric.
    if scenario_binding is not None and scenario_binding.get("mode") == "REPAIR":
        return {"SCENARIO_VERIFIED": "REPAIR_OUTCOME_PASSED",
                "SCENARIO_REJECTED": "REPAIR_OUTCOME_FAILED"}.get(assertion_status, assertion_status)
    if assertion_status == "SCENARIO_VERIFIED" and scenario_binding is None:
        return "CUSTOM_ASSERTIONS_PASSED"
    if assertion_status == "SCENARIO_REJECTED" and scenario_binding is None:
        return "CUSTOM_ASSERTIONS_FAILED"
    return assertion_status
