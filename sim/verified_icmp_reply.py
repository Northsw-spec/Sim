"""Source-bound real INET PingApp echo reply counter, not a simulated ping.

Only an independently verified engine .sca file is eligible. This parser does
not infer a route, a request/reply packet pairing, TTL, RTT, or any missing data.
No scalar means NOT OBSERVABLE, not zero replies.
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

from .compiler import compile_document
from .domain import validate_document
from .sca import parse_scalars
from .verified_arp_observation import summarize_arp_observations

_MAX_PINGS = 1_000_000_000


def _count(record: dict[str, Any], label: str) -> int:
    text = record.get("rawValue")
    try:
        value = Decimal(text)
    except (InvalidOperation, ValueError, TypeError) as error:
        raise ValueError(label + " is not a numeric INET scalar") from error
    if not value.is_finite() or value < 0 or value != value.to_integral_value() or value > _MAX_PINGS:
        raise ValueError(label + " is not a bounded nonnegative integer count")
    return int(value)


def summarize_verified_ping_app(
    candidate: dict[str, Any], inventory: Mapping[str, Any],
    binding: Mapping[str, Any], scalar_path: Path,
) -> dict[str, Any]:
    """Summarize exactly one real v3 PingApp and its two original scalar records."""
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
    addresses = [
        f for f in document["facts"] if
        f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1
        and f["ownerId"] == port_id
    ]
    if len(addresses) != 1 or addresses[0]["data"]["address"] != source_ipv4:
        raise ValueError("probe source IP does not match the typed source interface")
    ping_facts = [f for f in document["facts"] if
                  f["kind"] == "network.traffic.icmp" and f["kindVersion"] == 2]
    all_traffic = [f for f in document["facts"] if f["kind"].startswith("network.traffic.")]
    if (len(ping_facts) != 1 or len(all_traffic) != 1
            or ping_facts[0]["ownerId"] != source_id
            or ping_facts[0]["data"]["destinationAddress"] != dest_ipv4):
        raise ValueError("isolated PingApp candidate has extra or mismatched traffic")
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
    records = parse_scalars(scalar_path)
    def unique_scalar(scalar: str) -> dict[str, Any]:
        matches = [entry for entry in records
                   if entry["module"] == expected_module
                   and entry["name"] == scalar]
        if len(matches) != 1:
            raise ValueError(
                "PingApp scalar " + scalar + " has " + str(len(matches)) +
                " matches for the exact compiled source host; result is unobservable"
            )
        return matches[0]
    sent_record = unique_scalar("Pings sent")
    reply_record = unique_scalar("pingRxSeq:count")
    sent = _count(sent_record, "Pings sent")
    received = _count(reply_record, "pingRxSeq:count")
    if received > sent:
        raise ValueError("received PingApp count exceeds observed source transmissions")
    return {
        "claim": "REAL_INET_PINGAPP_REPLY_COUNTS_ONLY",
        "sourceModuleId": source_id,
        "sourceInterfaceId": port_id,
        "sourceIPv4": source_ipv4,
        "destinationIPv4": dest_ipv4,
        "sourceAppModuleSuffix": expected_suffix,
        "sourceAppModule": expected_module,
        "pingRequestsSent": sent,
        "pingRepliesObserved": received,
        "arpObservations": summarize_arp_observations(document, binding, generated, records),
        "somePingRepliesObserved": received > 0,
        "sourceScalarLines": {
            "Pings sent": sent_record["line"],
            "pingRxSeq:count": reply_record["line"],
        },
        "packetPathVerified": False,
        "allPacketsDelivered": False,
        "perRequestReplyMatched": False,
        "rttVerified": False,
        "ttlApplied": False,
    }
