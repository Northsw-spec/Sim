"""Single versioned semantic-to-INET binding registry.

New protocol support must enter through an explicit adapter that owns its
fact kinds and observes real-engine acceptance separately. Discovery of
upstream NED declarations never grants an executable protocol binding.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import json
from typing import Any, Callable, Mapping, Sequence

from .domain import DocumentError, validate_document
from .engine_ir import (
    EngineIR,
)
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
from .inet_ipv4_binding import project_v3_ipv4_to_ir, source_ipv4_ini_contract
from .inet_icmp_traffic_binding import (BINDING_ID as ICMP_BINDING_ID,
                                      project_v3_icmp_to_ir, source_icmp_app_contract)
from .inet_ospfv2_binding import (BINDING_ID as OSPF_BINDING_ID,
                                KINDS as OSPF_KINDS, project_v3_ospfv2_to_ir,
                                source_ospfv2_ini_contract)
from .inet_stp_binding import (BINDING_ID as STP_BINDING_ID,
                               project_v3_stp_to_ir, source_stp_node_contract)
from .inet_vlan_binding import (BINDING_ID as VLAN_BINDING_ID,
                                project_v3_vlan_to_ir, source_vlan_ini_contract)
from .inet_udp_echo_binding import (BINDING_ID as UDP_ECHO_BINDING_ID,
                                   KINDS as UDP_ECHO_KINDS, project_v3_udp_echo_to_ir,
                                   source_udp_app_contract)
from .inet_tcp_echo_binding import (BINDING_ID as TCP_ECHO_BINDING_ID,
                                   KINDS as TCP_ECHO_KINDS, project_v3_tcp_session_to_ir,
                                   source_tcp_app_contract)
from .inet_dhcp_binding import (
    BINDING_ID as DHCP_BINDING_ID, KINDS as DHCP_KINDS,
    PRODUCT_NED_TYPES as DHCP_PRODUCT_TYPES, project_v3_dhcp_to_ir,
    source_dhcp_app_contract,
)
from .inet_link_failure_binding import (
    BINDING_ID as LINK_FAILURE_BINDING_ID,
    FACT_KIND as LINK_FAILURE_KIND,
    RECOVERY_KIND as LINK_RECOVERY_KIND,
    SCENARIO_TYPE as SCENARIO_MANAGER_NED,
    project_v3_link_failure_to_ir, source_link_transition_ini_contract,
)

from .inet_wlan_infrastructure_binding import (
    BINDING_ID as WLAN_BINDING_ID, CLAIMS as WLAN_CLAIMS, KINDS as WLAN_KINDS,
    project_wlan_infrastructure, source_wlan_infrastructure_settings,
)
from .inet_wireless_boundary import (
    SCALAR_MEDIUM as WLAN_SCALAR_MEDIUM,
    WIRELESS_NODES as WLAN_SOURCE_NODES,
    validate_wireless_source,
)

from .protocol_contracts import (
    GraphBindingContract, plan_graph_bindings as _plan_graph_bindings,
    describe_protocol_capabilities as _describe_protocol_capabilities,
    validate_registered_source_contracts as _validate_registered_source_contracts,
)
from .protocol_projection import (
    lower_protocol_graph, _strict_ir_equal, _require_exact_json_tree,
    _freeze_source_expectation, _verify_node_source_effects,
    _assert_adapter_effects,
)

GRAPH_BINDINGS = (
    GraphBindingContract(
        id=WLAN_BINDING_ID, inet_version=INET_VERSION,
        kinds=WLAN_KINDS, renderer=project_wlan_infrastructure,
        setting_claims=WLAN_CLAIMS,
        setting_source_contract=source_wlan_infrastructure_settings,
        allowed_setting_scopes=frozenset({"module"}),
        source_node_types=WLAN_SOURCE_NODES | {WLAN_SCALAR_MEDIUM},
        source_validator=validate_wireless_source,
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=IPV4_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({"network.ipv4.address@1", "network.ipv4.static-route@1"}),
        renderer=project_v3_ipv4_to_ir,
        setting_claims=frozenset({"config", "addStaticRoutes", "assignAddresses",
                                  "addManualRoutes",
                                  "ipv4.configurator.networkConfiguratorModule"}),
        setting_source_contract=source_ipv4_ini_contract,
    ),
    GraphBindingContract(
        id=DHCP_BINDING_ID, inet_version=INET_VERSION,
        kinds=DHCP_KINDS,
        renderer=project_v3_dhcp_to_ir,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}),
        setting_prefixes=frozenset({"app["}),
        emits_host_apps=True,
        app_source_contract=source_dhcp_app_contract,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
        product_types=DHCP_PRODUCT_TYPES,
    ),
    GraphBindingContract(
        id=ICMP_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({"network.traffic.icmp@2"}),
        renderer=project_v3_icmp_to_ir,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}),
        setting_prefixes=frozenset({"app["}),
        emits_host_apps=True,
        app_source_contract=source_icmp_app_contract,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=OSPF_BINDING_ID, inet_version=INET_VERSION,
        kinds=OSPF_KINDS, renderer=project_v3_ospfv2_to_ir,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"ospf.ospfConfig"}),
        setting_source_contract=source_ospfv2_ini_contract,
        allowed_setting_scopes=frozenset({"pattern"}),
        allowed_setting_patterns=frozenset({"**"}),
    ),
    GraphBindingContract(
        id=STP_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({"network.layer2.stp.instance@1"}),
        renderer=project_v3_stp_to_ir,
        node_parameter_claims=frozenset({"hasStp", "spanningTreeProtocol"}),
        node_source_contract=source_stp_node_contract,
    ),
    GraphBindingContract(
        id=VLAN_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({"network.layer2.vlan.policy@1"}),
        renderer=project_v3_vlan_to_ir,
        setting_prefixes=frozenset({"bridging.vlanPolicy."}),
        setting_source_contract=source_vlan_ini_contract,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=UDP_ECHO_BINDING_ID, inet_version=INET_VERSION,
        kinds=UDP_ECHO_KINDS,
        renderer=project_v3_udp_echo_to_ir,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}),
        setting_prefixes=frozenset({"app["}),
        emits_host_apps=True,
        app_source_contract=source_udp_app_contract,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=LINK_FAILURE_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({LINK_FAILURE_KIND, LINK_RECOVERY_KIND}),
        renderer=project_v3_link_failure_to_ir,
        setting_claims=frozenset({"script"}),
        setting_source_contract=source_link_transition_ini_contract,
        allowed_setting_scopes=frozenset({"module"}),
        allowed_setting_node_types=frozenset({SCENARIO_MANAGER_NED}),
    ),
    GraphBindingContract(
        id=TCP_ECHO_BINDING_ID, inet_version=INET_VERSION,
        kinds=TCP_ECHO_KINDS,
        renderer=project_v3_tcp_session_to_ir,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}),
        setting_prefixes=frozenset({"app["}),
        emits_host_apps=True,
        app_source_contract=source_tcp_app_contract,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
    ),

)



def plan_graph_bindings(
    document: Mapping[str, Any],
    bindings: Sequence[GraphBindingContract] = GRAPH_BINDINGS,
) -> tuple[GraphBindingContract, ...]:
    """Plan versioned protocol dependencies, validating all registered effects."""
    return _plan_graph_bindings(document, bindings)


def describe_graph_capabilities(
    bindings: Sequence[GraphBindingContract] = GRAPH_BINDINGS,
) -> list[dict[str, Any]]:
    """Stable machine-readable source capability catalogue, not native proof."""
    return _describe_protocol_capabilities(bindings)


def validate_source_contracts(
    plan: EngineIR, inventory: Mapping[str, Any],
    bindings: Sequence[GraphBindingContract] = GRAPH_BINDINGS,
) -> None:
    """Apply registered model-specific source constraints deterministically."""
    _validate_registered_source_contracts(plan, inventory, bindings)


def project_v3_network(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
    *, bindings: Sequence[GraphBindingContract] | None = None,
) -> EngineIR:
    """Compatibility facade: validation and protocol-neutral v3 lowering."""
    if bindings is None:
        bindings = GRAPH_BINDINGS
    # V3 source facts must replace legacy, unowned INET configurator XML.
    # This migration boundary belongs to the IPv4 registration, not to
    # the protocol-neutral engine projection.
    if not document["facts"] and any(
        has_legacy_configurator_config(
            {"modules": [n.legacy_fingerprint() for n in plan.nodes],
             "settings": [s.legacy_fingerprint() for s in plan.settings]}, item.identity)
        for item in plan.nodes if item.ned_type == CONFIGURATOR
    ):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "legacy network XML requires typed network facts")
    return lower_protocol_graph(document, plan, inventory, bindings=bindings)
