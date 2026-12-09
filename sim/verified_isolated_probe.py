"""Shared identity and engine-source checks for an isolated ICMP probe.

Both ICMP application counts and ARP node counters use this same validated
run candidate and exact native .sca source. A valid claim for either protocol
does not require a measurement from the other protocol.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from .compiler import compile_document
from .domain import validate_document
from .sca import parse_scalars, parse_scalars_bytes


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
            binding.get("sourceRevision") != document["revision"]):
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
