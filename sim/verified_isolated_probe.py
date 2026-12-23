"""Shared identity and engine-source checks for an isolated ICMP probe.

Both ICMP application counts and ARP node counters use this same validated
run candidate and exact native .sca source. A valid claim for either protocol
does not require a measurement from the other protocol.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping

from .compiler import compile_document
from .domain import validate_document
from .json_contract import same_json_value
from .icmp_probes import prepare_icmp_probe
from .inet_link_failure_binding import SCENARIO_TYPE
from .link_fault_probes import prepare_link_fault_probe
from .sca import parse_scalars, parse_scalars_bytes


MAX_PROBE_SOURCE_BYTES = 32 * 1024 * 1024


def _normalize_probe_candidate(candidate: dict[str, Any], kind: str) -> dict[str, Any]:
    """Erase only the documented random IDs introduced by a probe transform."""
    normalized = copy.deepcopy(candidate)
    if kind == "ICMP":
        probes = [fact for fact in normalized["facts"]
                  if fact["kind"] == "network.traffic.icmp"
                  and fact["kindVersion"] == 2]
        if len(probes) != 1 or not re.fullmatch(r"ui-probe-[a-f0-9]{16}", probes[0]["id"]):
            raise ValueError("isolated ICMP candidate has no unique generated probe identity")
        probes[0]["id"] = "__sim_generated_icmp_probe__"
    elif kind == "LINK_FAULT":
        expected = {
            "network.fault.link-down": "__sim_generated_link_down__",
            "network.fault.link-up": "__sim_generated_link_up__",
        }
        seen: set[str] = set()
        for fact in normalized["facts"]:
            if fact["kind"] in expected:
                prefix = "break" if fact["kind"] == "network.fault.link-down" else "restore"
                if fact["kind"] in seen or not re.fullmatch(
                        rf"ui-link-{prefix}-[a-f0-9]{{16}}", fact["id"]):
                    raise ValueError("link-fault candidate has ambiguous generated fault identity")
                seen.add(fact["kind"])
                fact["id"] = expected[fact["kind"]]
        managers = [
            element for element in normalized["elements"]
            if element["kind"] == "network.device"
            and element.get("properties", {}).get("binding", {}).get("nedType") == SCENARIO_TYPE
            and element["id"].startswith("ui-link-scenario-")
        ]
        if len(managers) > 1:
            raise ValueError("link-fault candidate has multiple generated ScenarioManagers")
        for manager in managers:
            if not re.fullmatch(r"ui-link-scenario-[a-f0-9]{16}", manager["id"]):
                raise ValueError("link-fault ScenarioManager identity is malformed")
            manager["id"] = "__sim_generated_scenario_manager__"
    else:
        raise ValueError("unsupported source-bound probe kind")
    return normalized


def match_probe_bindings(
    manifest_binding: Any, journal_binding: Any,
) -> dict[str, Any]:
    """Reject a recovered journal receipt that differs from independent evidence."""
    if (not isinstance(manifest_binding, dict)
            or not isinstance(journal_binding, dict)
            or not same_json_value(manifest_binding, journal_binding)):
        raise ValueError("run journal source binding differs from independent evidence replay")
    return manifest_binding


def validate_probe_source_binding(
    source_candidate: dict[str, Any], engine_candidate: dict[str, Any],
    inventory: Mapping[str, Any], binding: Mapping[str, Any],
) -> dict[str, Any]:
    """Recreate a private probe transform from archived source and typed receipt."""
    if not isinstance(binding, Mapping):
        raise ValueError("probe source transformation receipt is missing")
    kind = binding.get("kind")
    if kind not in {"ICMP", "LINK_FAULT"}:
        raise ValueError("probe source transformation kind is unsupported")
    source = validate_document(source_candidate, inventory)
    candidate = validate_document(engine_candidate, inventory)
    fingerprint = hashlib.sha256(json.dumps(
        source, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")).hexdigest()
    if (binding.get("sourceDocumentId") != source["id"]
            or not same_json_value(binding.get("sourceRevision"), source["revision"])
            or binding.get("sourceDocumentSha256") != fingerprint):
        raise ValueError("probe source archive differs from its typed source identity")
    if binding.get("kernelEventlogRequested") is not True:
        raise ValueError("probe candidate lacks the required native eventlog receipt")
    pcap_requested = binding.get("pcapCaptureRequested")
    if type(pcap_requested) is not bool:
        raise ValueError("probe PCAP request receipt must be a boolean")

    if kind == "ICMP":
        request = {
            "document": source,
            "sourceInterfaceId": binding.get("probeSourceInterfaceId"),
            "sourceIPv4": binding.get("probeSourceIPv4"),
            "destinationIPv4": binding.get("probeDestinationIPv4"),
            # TTLs are explicitly acknowledged as unbound and do not alter
            # this candidate's authored traffic fact.
            "requestTtl": 1, "replyTtl": 1,
            "acknowledgeUnboundTtl": True,
            "captureEthernetPcap": pcap_requested,
        }
        expected, receipt = prepare_icmp_probe(request, inventory)
        if pcap_requested != receipt["captureEthernetPcapRequested"]:
            raise ValueError("probe PCAP request differs from the recomputed receipt")
        receipt_fields = (
            "sourceDocumentId", "sourceRevision", "sourceDocumentSha256",
            "probeSourceId", "probeSourceInterfaceId", "probeSourceIPv4",
            "probeDestinationIPv4", "excludedExistingTrafficFacts", "ttlApplied",
            "packetPathObservable", "claim",
        )
    else:
        if pcap_requested:
            raise ValueError("link-fault probes cannot claim ICMP PCAP capture")
        request = {
            "document": source, "linkId": binding.get("linkId"),
            "downAt": binding.get("downAt"), "restoreAt": binding.get("restoreAt"),
        }
        expected, receipt = prepare_link_fault_probe(request, inventory)
        receipt_fields = (
            "sourceDocumentId", "sourceRevision", "sourceDocumentSha256",
            "linkId", "sourcePortId", "targetPortId", "downAt", "restoreAt",
            "temporaryScenarioManagerAdded", "originalNetworkModified",
            "physicalTransitionObserved", "packetLossObserved", "recoveryVerified",
            "claim",
        )

    expected_binding_keys = set(receipt_fields) | {
        "kind", "kernelEventlogRequested", "pcapCaptureRequested",
    }
    if set(binding) != expected_binding_keys:
        raise ValueError("probe source transformation receipt has missing or unknown fields")
    if any(
        type(binding.get(field)) is not type(receipt.get(field))
        or binding.get(field) != receipt.get(field)
        for field in receipt_fields
    ):
        raise ValueError("probe source transformation receipt differs from the original document")
    if not same_json_value(_normalize_probe_candidate(expected, kind),
                           _normalize_probe_candidate(candidate, kind)):
        raise ValueError("engine candidate cannot be reproduced from the archived probe source")
    return {
        "sourceDocument": source, "engineCandidate": candidate,
        "sourceDocumentSha256": fingerprint, "receipt": dict(binding),
    }


def validate_isolated_probe_source(
    candidate: dict[str, Any], inventory: Mapping[str, Any],
    binding: Mapping[str, Any],
) -> dict[str, Any]:
    """Require one typed ICMP probe, exact v3 source port/IP and destination.

    Shared by native scalar and PCAP observers; claims remain independent.
    """
    if binding.get("kind") != "ICMP":
        raise ValueError("PingApp summary requires an isolated ICMP source binding")
    document = validate_document(candidate, inventory)
    if document["schemaVersion"] != 3:
        raise ValueError("PingApp summary needs NetworkDocument v3")
    if (binding.get("sourceDocumentId") != document["id"] or
            not same_json_value(binding.get("sourceRevision"), document["revision"])):
        raise ValueError("engine document identity differs from probe source")
    source_id = binding.get("probeSourceId")
    port_id = binding.get("probeSourceInterfaceId")
    source_ipv4 = binding.get("probeSourceIPv4")
    dest_ipv4 = binding.get("probeDestinationIPv4")
    elements = {entry["id"]: entry for entry in document["elements"]}
    port = elements.get(port_id)
    if (not isinstance(source_id, str)
            or not port or port["kind"] != "network.interface"
            or port.get("parentId") != source_id):
        raise ValueError("probe source port is not bound to the PingApp host")
    source_node = elements.get(source_id)
    if (not source_node or source_node["kind"] != "network.device"
            or source_node.get("properties", {}).get("binding", {}).get("nedType")
            != "inet.node.inet.StandardHost"):
        raise ValueError("isolated PingApp source is not a bound INET StandardHost")
    # prepare_icmp_probe requires exactly one IPv4 on the *whole host*.
    # Re-check the same invariant from the archived candidate. Checking
    # only the selected source port would accept another live source IP
    # and wrongly attribute the PingApp's egress to this particular port.
    source_ports = {
        e["id"] for e in document["elements"]
        if e["kind"] == "network.interface" and e.get("parentId") == source_id
    }
    addresses = [
        f for f in document["facts"] if
        f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1
        and f["ownerId"] in source_ports
    ]
    if (len(addresses) != 1 or addresses[0]["ownerId"] != port_id
            or addresses[0]["data"]["address"] != source_ipv4):
        raise ValueError("isolated PingApp host needs exactly one source IPv4 on the bound port")
    ping_facts = [f for f in document["facts"] if
                  f["kind"] == "network.traffic.icmp" and f["kindVersion"] == 2]
    all_traffic = [f for f in document["facts"] if f["kind"].startswith("network.traffic.")]
    if (len(ping_facts) != 1 or len(all_traffic) != 1
            or ping_facts[0]["ownerId"] != source_id
            or ping_facts[0]["data"]["destinationAddress"] != dest_ipv4):
        raise ValueError("isolated PingApp candidate has extra or mismatched traffic")
    # The destination reference must point to the ONE different device
    # that actually owns the declared IPv4 address. A syntactically valid
    # PingApp fact with a misleading destination reference (or ambiguous
    # duplicate IPv4) must not be certified by an unrelated .sca counter.
    destination_references = ping_facts[0]["references"]
    if (len(destination_references) != 1
            or destination_references[0]["role"] != "destination"):
        raise ValueError("isolated PingApp has no unique destination reference")
    target_id = destination_references[0]["targetId"]
    destinations = []
    for fact in document["facts"]:
        if (fact["kind"] != "network.ipv4.address"
                or fact["kindVersion"] != 1
                or fact["data"]["address"] != dest_ipv4):
            continue
        target_port = elements.get(fact["ownerId"])
        if not target_port or target_port["kind"] != "network.interface":
            continue
        target = elements.get(target_port.get("parentId"))
        if target and target["kind"] == "network.device":
            destinations.append(target["id"])
    if (len(destinations) != 1 or destinations[0] != target_id
            or target_id == source_id):
        raise ValueError("isolated PingApp destination reference is not the unique IPv4 owner")
    return {
        "document": document,
        "source_id": source_id,
        "port_id": port_id,
        "source_ipv4": source_ipv4,
        "dest_ipv4": dest_ipv4,
    }


def read_isolated_probe_scalars(
    candidate: dict[str, Any], inventory: Mapping[str, Any],
    binding: Mapping[str, Any], scalar_path: Path,
) -> dict[str, Any]:
    """Validate provenance of a prepared isolated probe before any counters."""
    source = validate_isolated_probe_source(candidate, inventory, binding)
    document = source["document"]
    source_id = source["source_id"]
    port_id = source["port_id"]
    source_ipv4 = source["source_ipv4"]
    dest_ipv4 = source["dest_ipv4"]
    generated = compile_document(document, inventory, record_eventlog=True)
    name = generated.module_names.get(source_id)
    if not name:
        raise ValueError("source PingApp has no compiled INET module")
    # OMNeT++ records fully qualified module paths in .sca. Comparing only a
    # suffix could attribute another (possibly nested) application's scalars
    # to this probe when the intended PingApp has no observable results.
    # Require the exact generated network + scoped NED module + app[0].
    expected_suffix = "." + name + ".app[0]"
    # OMNeT++ .sca uses the root network *instance* name, not the
    # package-qualified NED type (e.g. SimNetwork_hash, not
    # sim.generated.SimNetwork_hash). Checked against real pinned INET .sca.
    expected_module = generated.network_type.rsplit(".", 1)[-1] + expected_suffix
    expected_ping_setting = f'*.{name}.app[0].typename = "PingApp"'
    if generated.ini_source.splitlines().count(expected_ping_setting) != 1:
        raise ValueError("isolated probe did not compile to exactly one source PingApp at app[0]")
    # The HTTP boundary passes the SHA-256 checked raw bytes. Only standalone
    # source-level tests may inspect a Path directly; avoid a second disk read.
    records = (parse_scalars_bytes(scalar_path) if isinstance(scalar_path, bytes)
               else parse_scalars(scalar_path))
    return {
        "document": document,
        "generated": generated,
        "records": records,
        "source_id": source_id,
        "port_id": port_id,
        "source_ipv4": source_ipv4,
        "dest_ipv4": dest_ipv4,
        "app_suffix": expected_suffix,
        "app_module": expected_module,
    }
