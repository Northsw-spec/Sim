"""Single versioned semantic-to-INET binding registry.

New protocol support must enter through an explicit adapter that owns its
fact kinds and observes real-engine acceptance separately. Discovery of
upstream NED declarations never grants an executable protocol binding.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from .domain import DocumentError, validate_document
from .engine_ir import EngineIR, validate_engine_ir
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


# Protocol-neutral v3: adapters own fact families and emit engine configuration.
# The central graph validator does not branch on protocol types.
from .inet_ipv4_binding import project_v3_ipv4_to_ir
from .inet_icmp_traffic_binding import (BINDING_ID as ICMP_BINDING_ID,
                                      project_v3_icmp_to_ir)
from .inet_ospfv2_binding import (BINDING_ID as OSPF_BINDING_ID,
                                KINDS as OSPF_KINDS, project_v3_ospfv2_to_ir)
from .inet_stp_binding import BINDING_ID as STP_BINDING_ID, project_v3_stp_to_ir
from .inet_vlan_binding import BINDING_ID as VLAN_BINDING_ID, project_v3_vlan_to_ir

@dataclass(frozen=True)
class GraphBindingContract:
    id: str
    inet_version: str
    kinds: frozenset[str]
    renderer: Callable[[dict[str, Any], EngineIR, Mapping[str, Any]], EngineIR]


GRAPH_BINDINGS = (
    GraphBindingContract(
        id=IPV4_BINDING_ID,
        inet_version=INET_VERSION,
        kinds=frozenset({"network.ipv4.address@1", "network.ipv4.static-route@1"}),
        renderer=project_v3_ipv4_to_ir,
    ),
    GraphBindingContract(
        id=ICMP_BINDING_ID,
        inet_version=INET_VERSION,
        kinds=frozenset({"network.traffic.icmp@2"}),
        renderer=project_v3_icmp_to_ir,
    ),
    GraphBindingContract(
        id=OSPF_BINDING_ID,
        inet_version=INET_VERSION,
        kinds=OSPF_KINDS,
        renderer=project_v3_ospfv2_to_ir,
    ),
    GraphBindingContract(
        id=STP_BINDING_ID,
        inet_version=INET_VERSION,
        kinds=frozenset({"network.layer2.stp.instance@1"}),
        renderer=project_v3_stp_to_ir,
    ),
    GraphBindingContract(
        id=VLAN_BINDING_ID,
        inet_version=INET_VERSION,
        kinds=frozenset({"network.layer2.vlan.policy@1"}),
        renderer=project_v3_vlan_to_ir,
    ),
)
all_graph_kinds = [kind for binding in GRAPH_BINDINGS for kind in binding.kinds]
if len(all_graph_kinds) != len(set(all_graph_kinds)):
    raise RuntimeError("graph binding registry has ambiguous fact ownership")


def project_v3_network(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
) -> EngineIR:
    """Fail closed for unsupported graph entities, relations, and facts."""
    for element in document["elements"]:
        if element["kind"] not in {"network.device", "network.interface"}:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "graph entity has no INET adapter: " + element["kind"])
        if element["kind"] == "network.device" and "binding" not in element["properties"]:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "graph device has no explicit engine binding")
        if element["kind"] == "network.interface":
            props = element["properties"]
            binding = props.get("binding")
            if binding is None or props["adminState"] != "up":
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "interface has no verified physical engine binding")
            expected_media = "network.ethernet" if binding["gate"] == "ethg" else "network.other"
            if props["mediaKind"] != expected_media:
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "physical media kind disagrees with bound engine gate")
    for relation in document["relations"]:
        if relation["kind"] != "network.physical-link":
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "graph relation has no INET adapter: " + relation["kind"])
    owned = set(all_graph_kinds)
    unbound = sorted({fact["kind"] + "@" + str(fact["kindVersion"])
                      for fact in document["facts"]} - owned)
    if unbound:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "no verified INET adapter for " + ", ".join(unbound))
    if not document["facts"] and any(
        has_legacy_configurator_config(
            {"modules": [n.legacy_fingerprint() for n in plan.nodes],
             "settings": [s.legacy_fingerprint() for s in plan.settings]}, item.identity)
        for item in plan.nodes if item.ned_type == CONFIGURATOR
    ):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "legacy network XML requires typed network facts")
    for binding in GRAPH_BINDINGS:
        if any(fact["kind"] + "@" + str(fact["kindVersion"]) in binding.kinds
               for fact in document["facts"]):
            if inventory.get("inet", {}).get("version") != binding.inet_version:
                raise DocumentError("UNSUPPORTED_BINDING", "INET version mismatch for " + binding.id)
            plan = binding.renderer(document, plan, inventory)
    return validate_engine_ir(plan, inventory)
