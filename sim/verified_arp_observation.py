"""Evidence-scoped INET IPv4 ARP counters, not a reconstructed ARP exchange.

The caller supplies independently verified, hashed scalar results, a validated
isolated ICMP source document, and its exactly compiled model. This module has
no network protocol implementation and infers no request/reply sessions.
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

from .verified_isolated_probe import read_isolated_probe_scalars

COUNTER_NAMES = (
    "arpResolutionInitiated:count",
    "arpResolutionCompleted:count",
    "arpResolutionFailed:count",
    "arpRequestSent:count",
    "arpReplySent:count",
)
MAX_ARP_COUNTS = 1_000_000_000


def _count(record: Mapping[str, Any], name: str) -> int:
    raw = record.get("rawValue")
    try:
        count = Decimal(raw)
    except (InvalidOperation, ValueError, TypeError) as error:
        raise ValueError(f"{name} is not a numeric native INET scalar") from error
    if (not count.is_finite() or count < 0 or count != count.to_integral_value()
            or count > MAX_ARP_COUNTS):
        raise ValueError(f"{name} is not a bounded nonnegative integer")
    return int(count)


def _endpoint(node_id: str, generated: Any, records: list[dict[str, Any]]) -> dict[str, Any]:
    module_path = generated.module_names.get(node_id)
    if not isinstance(module_path, str) or not module_path:
        raise ValueError("ARP endpoint lacks an exact compiled INET node")
    module = generated.network_type.rsplit(".", 1)[-1] + "." + module_path + ".ipv4.arp"
    counters: dict[str, int] = {}
    source_lines: dict[str, int] = {}
    missing: list[str] = []
    for name in COUNTER_NAMES:
        entries = [r for r in records if r["module"] == module and r["name"] == name]
        if len(entries) > 1:
            raise ValueError(f"duplicate native ARP scalar {name} on {module}")
        if not entries:
            missing.append(name)
            continue
        counters[name] = _count(entries[0], name)
        source_lines[name] = entries[0]["line"]
    result = {"sourceModuleId": node_id, "engineModule": module}
    if len(missing) == len(COUNTER_NAMES):
        return {**result, "status": "NOT_OBSERVABLE"}
    if missing:
        raise ValueError("incomplete native ARP counter set on " + module)
    return {**result, "status": "OBSERVED", "counters": counters,
            "sourceScalarLines": source_lines}


def summarize_arp_observations(
    document: Mapping[str, Any], binding: Mapping[str, Any],
    generated: Any, records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Report exact endpoint ARP counters from the same verified ICMP .sca.

    Endpoint source and target are selected exclusively from typed document
    ownership/references. No MAC, neighbor, interface or per-packet correlation
    is inferred from these global per-node ARP counters.
    """
    if binding.get("kind") != "ICMP":
        raise ValueError("ARP observation requires an isolated ICMP probe")
    probes = [f for f in document["facts"] if
              f["kind"] == "network.traffic.icmp" and f["kindVersion"] == 2]
    if len(probes) != 1 or probes[0]["ownerId"] != binding.get("probeSourceId"):
        raise ValueError("ARP observation requires one source-owned ICMP probe")
    references = [r["targetId"] for r in probes[0]["references"]
                  if r["role"] == "destination"]
    if len(references) != 1 or references[0] == probes[0]["ownerId"]:
        raise ValueError("ARP endpoint is not an unambiguous distinct destination")
    if probes[0]["data"]["destinationAddress"] != binding.get("probeDestinationIPv4"):
        raise ValueError("ARP destination differs from the verified probe")
    source = _endpoint(probes[0]["ownerId"], generated, records)
    destination = _endpoint(references[0], generated, records)
    return {
        "claim": "REAL_INET_ARP_ENDPOINT_COUNTERS_ONLY",
        "source": source, "destination": destination,
        "arpSessionVerified": False, "requestReplyPaired": False,
        "neighborMappingVerified": False, "perInterfaceArpVerified": False,
        "packetPathVerified": False,
    }


def summarize_verified_arp_counters(
    candidate: dict[str, Any], inventory: Mapping[str, Any],
    binding: Mapping[str, Any], scalar_path: Path,
) -> dict[str, Any]:
    """Independently read ARP endpoint counters from a verified isolated run.

    Validation and run hash checks are shared with PingApp. This never requires
    any PingApp measurement, nor can a rejected ARP observation erase an ICMP
    application result.
    """
    context = read_isolated_probe_scalars(candidate, inventory, binding, scalar_path)
    return summarize_arp_observations(
        context["document"], binding, context["generated"], context["records"]
    )
