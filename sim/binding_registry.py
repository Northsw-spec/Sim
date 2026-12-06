"""Single versioned semantic-to-INET binding registry.

New protocol support must enter through an explicit adapter that owns its
fact kinds and observes real-engine acceptance separately. Discovery of
upstream NED declarations never grants an executable protocol binding.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from .domain import DocumentError, validate_document
from .inet_ipv4_binding import (
    BINDING_ID as IPV4_BINDING_ID,
    ETHERNET_NODE_TYPES, INET_VERSION, CONFIGURATOR,
    has_legacy_configurator_config, project_ipv4_to_inet,
)

FACT_KINDS = (
    "ipv4Addresses", "staticRoutes", "vlans", "ospfInstances",
    "services", "traffic", "faults",
)


@dataclass(frozen=True)
class BindingContract:
    id: str
    inet_version: str
    facts: tuple[str, ...]
    nodes: frozenset[str]
    gate_mapping: str
    renderer: Callable[[dict[str, Any], dict[str, Any], Mapping[str, Any]], dict[str, Any]]


BINDINGS = (
    BindingContract(
        id=IPV4_BINDING_ID, inet_version=INET_VERSION,
        facts=("ipv4Addresses", "staticRoutes"),
        nodes=ETHERNET_NODE_TYPES, gate_mapping="ethg[index] -> eth{index}",
        renderer=project_ipv4_to_inet,
    ),
)

bound_facts = [fact for binding in BINDINGS for fact in binding.facts]
if len(bound_facts) != len(set(bound_facts)) or not set(bound_facts).issubset(FACT_KINDS):
    raise RuntimeError("semantic INET binding registry has overlapping or unknown fact ownership")


def describe_binding_contracts() -> list[dict[str, Any]]:
    """Source-level descriptions; never decorate a binding as motor-verified."""
    return [{
        "id": item.id, "inetVersion": item.inet_version,
        "facts": list(item.facts), "nodeTypes": sorted(item.nodes),
        "gateFamily": item.gate_mapping, "sourceStatus": "BINDING_IMPLEMENTED",
        "engineStatus": "ENGINE_REVALIDATION_REQUIRED",
        "statusNote": "Source compilation is not proof of actual protocol execution on this HEAD.",
    } for item in BINDINGS]


def project_v2_network(
    document: dict[str, Any],
    legacy: dict[str, Any],
    inventory: Mapping[str, Any],
    *,
    require_engine_bindings: bool = False,
) -> dict[str, Any]:
    """Fail closed on any fact lacking an explicit versioned adapter."""
    if any(item["adminState"] != "up" for item in document["interfaces"]):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "interface adminState=down has no verified INET adapter")
    owners = {fact for item in BINDINGS for fact in item.facts}
    unbound = [fact for fact in FACT_KINDS if fact not in owners and document[fact]]
    if unbound:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "no versioned INET adapter owns typed facts: " + ", ".join(sorted(unbound)))
    has_owned_network_facts = any(document[fact] for item in BINDINGS for fact in item.facts)
    if require_engine_bindings and not has_owned_network_facts and any(
        has_legacy_configurator_config(legacy, item["id"])
        for item in legacy["modules"] if item["nedType"] == CONFIGURATOR
    ):
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "NetworkDocument v2 cannot execute legacy configurator XML; migrate its addresses and routes to typed facts",
        )
    for item in BINDINGS:
        if any(document[fact] for fact in item.facts):
            if inventory.get("inet", {}).get("version") != item.inet_version:
                raise DocumentError("UNSUPPORTED_BINDING", item.id + " requires its pinned INET version")
            legacy = item.renderer(document, legacy, inventory)
    return validate_document(legacy, inventory)
