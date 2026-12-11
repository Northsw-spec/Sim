"""Single versioned semantic-to-INET binding registry.

New protocol support must enter through an explicit adapter that owns its
fact kinds and observes real-engine acceptance separately. Discovery of
upstream NED declarations never grants an executable protocol binding.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, fields, is_dataclass
import json
from typing import Any, Callable, Mapping, Sequence

from .domain import DocumentError, validate_document
from .engine_ir import (
    EngineIR, EngineConnection, EngineNode, EngineSetting, validate_engine_ir,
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

@dataclass(frozen=True)
class GraphBindingContract:
    """Versioned, owned effects of one trusted, source-controlled adapter.

    Registration is source-controlled. User-provided or downloaded Python
    plug-ins are never executed by the graph compiler.
    """
    id: str
    inet_version: str
    kinds: frozenset[str]
    renderer: Callable[[dict[str, Any], EngineIR, Mapping[str, Any]], EngineIR]
    requires: frozenset[str] = frozenset()
    setting_claims: frozenset[str] = frozenset()
    setting_prefixes: frozenset[str] = frozenset()
    node_parameter_claims: frozenset[str] = frozenset()
    setting_source_contract: Callable[
        [Mapping[str, Any], EngineIR, Mapping[str, Any]], Sequence[EngineSetting],
    ] | None = None
    node_source_contract: Callable[
        [Mapping[str, Any]], Mapping[str, Mapping[str, Any]],
    ] | None = None
    # INET also has network-level configurators, radio media, environments
    # and coordinators. A source-owned adapter may append *complete* NED
    # modules, not just configure nodes already present in the graph.
    # This independent projection is computed before any renderer runs.
    module_source_contract: Callable[
        [Mapping[str, Any], EngineIR, Mapping[str, Any]], Sequence[EngineNode],
    ] | None = None
    # Derived subgraphs also require cables or directed NED gate connections.
    # These are explicit, independently source-accounted IR contributions.
    connection_source_contract: Callable[
        [Mapping[str, Any], EngineIR, Mapping[str, Any]], Sequence[EngineConnection],
    ] | None = None
    emits_host_apps: bool = False
    app_source_contract: Callable[
        [Mapping[str, Any]], Mapping[str, Sequence[Mapping[str, Any]]],
    ] | None = None
    allowed_setting_scopes: frozenset[str] = frozenset()
    allowed_setting_patterns: frozenset[str] = frozenset()
    module_targets_must_own_facts: bool = False
    allowed_setting_node_types: frozenset[str] = frozenset()
    # Compiled product NED app classes required for executable source facts.
    product_types: frozenset[str] = frozenset()


GRAPH_BINDINGS = (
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
    """Deterministic dependency DAG; never infer protocol enablement.

    Dependencies and declared effects travel with independently registered
    adapters, not with the canonical graph schema or runner.
    """
    registrations = tuple(bindings)
    ids = [item.id for item in registrations]
    kinds = [kind for item in registrations for kind in item.kinds]
    if (len(ids) != len(set(ids)) or len(kinds) != len(set(kinds))
            or any(not item.id or not item.kinds for item in registrations)):
        raise DocumentError("INVALID_BINDING_REGISTRY",
                            "duplicate adapter ID, fact ownership or empty adapter")
    # A registered effect is not a trusted implementation merely because
    # its INI paths or node parameter names are whitelisted. Require the
    # independent, source-authored oracle at the registration boundary,
    # including for adapters that are not active in this particular document.
    for item in registrations:
        owned_ini = bool(item.setting_claims or item.setting_prefixes)
        if item.emits_host_apps and item.app_source_contract is None:
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " emits host apps without a source app contract",
            )
        if (owned_ini and not item.emits_host_apps
                and item.setting_source_contract is None):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " owns INI fields without an exact source contract",
            )
        if (item.emits_host_apps
                and (item.setting_claims - {"numApps"}
                     or item.setting_prefixes - {"app["})
                and item.setting_source_contract is None):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " owns non-app INI fields without a source contract",
            )
        if item.node_parameter_claims and item.node_source_contract is None:
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " owns NED node fields without a source contract",
            )
        if (item.module_source_contract is not None
                and not callable(item.module_source_contract)):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " has an invalid source-created module contract",
            )
        if (item.connection_source_contract is not None
                and not callable(item.connection_source_contract)):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " has an invalid source-created connection contract",
            )
        if (item.setting_source_contract is not None and not owned_ini
                or item.node_source_contract is not None
                and not item.node_parameter_claims
                or item.app_source_contract is not None
                and not item.emits_host_apps):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " registered an unowned or inactive source contract",
            )
    # A source oracle proves what one renderer emits; it does not confer
    # exclusive ownership when two different adapters declare the *same*
    # INI field or overlapping path prefixes. Detect those conflicts even
    # for currently inactive protocol families, before any renderer runs.
    #
    # Only the host-application namespace is intentionally shared between
    # app-producing adapters. Its numApps/app[i] effects are accounted for,
    # individually checked, and assigned final slots by the separate
    # source-bound host app compositor.
    def shared_app_claim(owner: GraphBindingContract, key: str) -> bool:
        return (owner.emits_host_apps
                and key in {"numApps", "app["})

    def overlaps(a: GraphBindingContract, b: GraphBindingContract) -> bool:
        for name in a.setting_claims:
            if (name in b.setting_claims
                    and not (shared_app_claim(a, name)
                             and shared_app_claim(b, name))):
                return True
            if any(name.startswith(prefix) for prefix in b.setting_prefixes):
                return True
        for name in b.setting_claims:
            if any(name.startswith(prefix) for prefix in a.setting_prefixes):
                return True
        for left in a.setting_prefixes:
            for right in b.setting_prefixes:
                if (left.startswith(right) or right.startswith(left)):
                    if not (left == right == "app["
                            and a.emits_host_apps and b.emits_host_apps):
                        return True
        return False

    # OMNeT++ fixes a non-default parameter assigned in NED before
    # looking at omnetpp.ini. A source-correct INI adapter can therefore
    # become a silent no-op if another adapter owns the same NED field.
    # This registry has no type-scoped cross-channel composition mechanism:
    # conservatively reject overlapping NED/INI authority even when the
    # source fact families are currently inactive or mutually exclusive.
    def ini_covers_node_field(writer: GraphBindingContract, field: str) -> bool:
        return (field in writer.setting_claims
                or any(field.startswith(prefix)
                       for prefix in writer.setting_prefixes))

    for item in registrations:
        if (any(type(name) is not str or not name
                for name in item.setting_claims)
                or any(type(prefix) is not str or not prefix
                       for prefix in item.setting_prefixes)
                or any(type(name) is not str or not name
                       for name in item.node_parameter_claims)):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " declared an empty or malformed parameter ownership key",
            )
        if any(ini_covers_node_field(item, field)
               for field in item.node_parameter_claims):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " owns a parameter in both NED and INI channels",
            )
    for index, owner in enumerate(registrations):
        for other in registrations[index + 1:]:
            if overlaps(owner, other):
                raise DocumentError(
                    "INVALID_BINDING_REGISTRY",
                    owner.id + " and " + other.id
                    + " declare overlapping INI parameter authority",
                )
            # No generic cross-adapter NED-node parameter compositor exists.
            # Even dormant or mutually exclusive source kinds must not claim
            # identical node fields and silently depend on scheduling order.
            shared_nodes = owner.node_parameter_claims & other.node_parameter_claims
            if shared_nodes:
                raise DocumentError(
                    "INVALID_BINDING_REGISTRY",
                    owner.id + " and " + other.id
                    + " claim the same NED node fields: "
                    + ", ".join(sorted(shared_nodes)),
                )
            if (any(ini_covers_node_field(owner, field)
                    for field in other.node_parameter_claims)
                    or any(ini_covers_node_field(other, field)
                           for field in owner.node_parameter_claims)):
                raise DocumentError(
                    "INVALID_BINDING_REGISTRY",
                    owner.id + " and " + other.id
                    + " claim the same NED/INI parameter through separate channels",
                )
    owners = {kind: item for item in registrations for kind in item.kinds}
    facts = {fact["kind"] + "@" + str(fact["kindVersion"]) for fact in document["facts"]}
    unknown = facts - owners.keys()
    if unknown:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "no verified INET adapter for " + ", ".join(sorted(unknown)))
    active = {owners[kind].id: owners[kind] for kind in facts}
    ready: list[GraphBindingContract] = []
    remaining = dict(active)
    while remaining:
        eligible = sorted(
            (item for item in remaining.values()
             if item.requires.issubset({done.id for done in ready})),
            key=lambda item: item.id,
        )
        if not eligible:
            missing = sorted({dep for item in remaining.values()
                              for dep in item.requires if dep not in active})
            raise DocumentError(
                "MISSING_BINDING" if missing else "CYCLIC_BINDING_DEPENDENCY",
                "protocol adapter dependencies are not satisfied: "
                + ", ".join(missing or sorted(remaining)),
            )
        item = eligible[0]
        ready.append(item)
        del remaining[item.id]
    return tuple(ready)


def _strict_ir_equal(before: Any, after: Any) -> bool:
    """Compare immutable IR contracts without Python numeric type coercion.

    The engine IR contains dataclasses, mappings and JSON-like values. Normal
    Python equality treats True == 1 and 1.0 == 1 as equal; neither conversion
    is permitted when checking ownership of existing NED/INI declarations.
    """
    if type(before) is not type(after):
        return False
    if is_dataclass(before) and not isinstance(before, type):
        return all(_strict_ir_equal(getattr(before, field.name),
                                    getattr(after, field.name))
                   for field in fields(before))
    if isinstance(before, Mapping):
        return (before.keys() == after.keys()
                and all(_strict_ir_equal(value, after[key])
                        for key, value in before.items()))
    if isinstance(before, (tuple, list)):
        return (len(before) == len(after)
                and all(_strict_ir_equal(left, right)
                        for left, right in zip(before, after)))
    return before == after


def _require_exact_json_tree(value: Any) -> None:
    """Reject values that json.dumps silently coerces away from their type.

    JSON object members must have string keys, and JSON arrays are lists.
    Python's encoder also accepts numeric/bool mapping keys and tuples,
    silently rewriting their types. That would make source-oracle or pinned
    inventory signatures non-injective: {"1": v} and {1: v} serialize
    identically. Call json.dumps first to detect circular/non-finite data.
    """
    if type(value) is dict:
        for key, child in value.items():
            if type(key) is not str:
                raise TypeError("JSON object key is not a string")
            _require_exact_json_tree(child)
    elif type(value) is list:
        for child in value:
            _require_exact_json_tree(child)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise TypeError("value would be coerced or is not a JSON value")


def _freeze_source_expectation(
    binding: GraphBindingContract, kind: str, evaluate: Callable[[], Any],
) -> Any:
    """Bound and freeze source oracle results before any renderer is invoked.

    An independent source oracle is still trusted Python. Contract bugs must
    not escape as raw TypeError/KeyError, nor allow cyclic, non-JSON, or
    structurally invalid predictions into the generic verifier.
    """
    try:
        result = evaluate()
        if kind == "settings":
            if not isinstance(result, (tuple, list)):
                raise TypeError("setting source contract must return a sequence")
            if any(not isinstance(item, EngineSetting)
                   or type(item.path) is not str
                   or type(item.scope) is not str
                   or (item.module_id is not None and type(item.module_id) is not str)
                   or (item.pattern is not None and type(item.pattern) is not str)
                   for item in result):
                raise TypeError("setting source contract returned malformed EngineSetting")
            result = tuple(result)
            json_value = [
                {"scope": item.scope, "path": item.path, "value": item.value,
                 "moduleId": item.module_id, "pattern": item.pattern}
                for item in result
            ]
        elif kind == "nodes":
            if not isinstance(result, Mapping) or any(
                    type(owner) is not str
                    or not isinstance(parameters, Mapping)
                    or any(type(name) is not str for name in parameters)
                    for owner, parameters in result.items()):
                raise TypeError("node source contract must map owner IDs to parameter maps")
            json_value = result
        elif kind == "modules":
            if not isinstance(result, (tuple, list)) or any(
                    not isinstance(node, EngineNode)
                    or type(node.identity) is not str
                    or type(node.ned_type) is not str
                    or not isinstance(node.parameters, Mapping)
                    or not isinstance(node.gate_sizes, Mapping)
                    for node in result):
                raise TypeError("module source contract must return EngineNode objects")
            result = tuple(result)
            json_value = [node.legacy_fingerprint() for node in result]
        elif kind == "connections":
            if not isinstance(result, (tuple, list)) or any(
                    not isinstance(connection, EngineConnection)
                    or type(connection.identity) is not str
                    or not isinstance(connection.channel_parameters, Mapping)
                    for connection in result):
                raise TypeError("connection source contract must return EngineConnection objects")
            result = tuple(result)
            json_value = [connection.legacy_fingerprint() for connection in result]
        elif kind == "apps":
            if not isinstance(result, Mapping) or any(
                    type(owner) is not str
                    or not isinstance(apps, (tuple, list))
                    or not apps
                    or any(not isinstance(parameters, Mapping)
                           or any(type(name) is not str for name in parameters)
                           for parameters in apps)
                    for owner, apps in result.items()):
                raise TypeError("app source contract must map owners to nonempty app lists")
            json_value = result
        else:
            raise ValueError("unrecognized source contract family")
        # json.dumps permits integer/bool object keys and tuples, silently
        # coercing them to strings/arrays. Verify the *original* tree as
        # well, so signatures and source oracles cannot hide type changes.
        json.dumps(json_value, sort_keys=True, allow_nan=False)
        _require_exact_json_tree(json_value)
        return deepcopy(result)
    except DocumentError:
        # Valid source-specific diagnostics retain the original error code.
        raise
    except Exception as error:
        raise DocumentError(
            "INVALID_BINDING_SOURCE_CONTRACT",
            binding.id + " has an invalid " + kind
            + " source contract: " + type(error).__name__,
        ) from error


def _verify_node_source_effects(
    binding: GraphBindingContract, before: EngineIR, after: EngineIR,
    expected: Mapping[str, Mapping[str, Any]],
) -> None:
    """Fail closed on omitted, fabricated, or semantically wrong node fields.

    Only adapter-registered source projections know protocol-specific
    parameters. This audit remains protocol-neutral and matches the
    *exact newly added fields* per owner, rather than total node state.
    """
    if len(before.nodes) > len(after.nodes):
        raise DocumentError("UNSAFE_BINDING_EFFECT",
                            binding.id + " removed existing nodes")
    observed: dict[str, dict[str, Any]] = {}
    for previous, current in zip(before.nodes, after.nodes):
        delta = {
            name: value for name, value in current.parameters.items()
            if name not in previous.parameters
        }
        if delta:
            observed[previous.identity] = delta
    if not _strict_ir_equal(observed, dict(expected)):
        raise DocumentError(
            "INVALID_NODE_SEMANTICS",
            binding.id + " omitted or corrupted source-authored node parameters",
        )


def _assert_adapter_effects(
    binding: GraphBindingContract, before: EngineIR, after: EngineIR,
    document: Mapping[str, Any] | None = None,
) -> None:
    """A protocol adapter may only append owned INI settings or node params.

    It must not remove a prior adapter's writes or mutate time, seed,
    topology, identity or source provenance. Controls apply before merging.
    """
    if not isinstance(after, EngineIR):
        raise DocumentError("UNSAFE_BINDING_EFFECT", binding.id + " returned non-EngineIR")
    # EngineIR is a frozen dataclass, but its annotations do not enforce
    # runtime field types. A defective renderer can return None, a list,
    # or a malformed EngineSetting/EngineNode. Check the boundary shape
    # before accessing .path, .parameters or tuple slices, so the public
    # compiler fails closed with a stable DocumentError rather than an
    # uncontrolled AttributeError/TypeError.
    if (type(after.connections) is not tuple
            or any(not isinstance(link, EngineConnection)
                   for link in after.connections)
            or type(after.settings) is not tuple
            or any(not isinstance(row, EngineSetting)
                   or not isinstance(row.path, str)
                   for row in after.settings)
            or type(after.nodes) is not tuple
            or any(not isinstance(node, EngineNode)
                   or not isinstance(node.parameters, Mapping)
                   for node in after.nodes)
            or type(after.groups) is not tuple):
        raise DocumentError(
            "UNSAFE_BINDING_EFFECT",
            binding.id + " returned malformed EngineIR fields",
        )
    owned_ids = {
        fact.get("ownerId") for fact in (document or {}).get("facts", ())
        if fact["kind"] + "@" + str(fact["kindVersion"]) in binding.kinds
    }
    owned_ids.discard(None)
    # A fact may author an INET infrastructure module that does not exist in
    # the source graph. The same adapter may configure that newly created
    # module by INI, provided both emissions pass independent source oracles.
    if binding.module_source_contract is not None:
        owned_ids.update(node.identity for node in after.nodes[len(before.nodes):])
    stable_fields = ("identity", "revision", "seed", "time_limit",
                     "provenance", "naming_policy")
    if any(not _strict_ir_equal(getattr(before, field), getattr(after, field))
           for field in stable_fields):
        raise DocumentError("UNSAFE_BINDING_EFFECT", binding.id + " altered network identity or topology")
    if (len(after.connections) < len(before.connections)
            or not _strict_ir_equal(
                after.connections[:len(before.connections)], before.connections)
            or (len(after.connections) > len(before.connections)
                and binding.connection_source_contract is None)):
        raise DocumentError(
            "UNSAFE_BINDING_EFFECT",
            binding.id + " rewrote source topology or added connections without a source contract",
        )
    if not _strict_ir_equal(after.settings[:len(before.settings)], before.settings):
        raise DocumentError("UNSAFE_BINDING_EFFECT", binding.id + " rewrote existing INI settings")
    for setting in after.settings[len(before.settings):]:
        if not (
            setting.path in binding.setting_claims
            or any(setting.path.startswith(prefix) for prefix in binding.setting_prefixes)
        ):
            raise DocumentError("UNSAFE_BINDING_EFFECT",
                                binding.id + " emitted an unowned INI parameter: " + setting.path)
        if binding.allowed_setting_scopes and setting.scope not in binding.allowed_setting_scopes:
            raise DocumentError("UNSAFE_BINDING_EFFECT",
                                binding.id + " wrote INI setting in an unowned scope")
        if (setting.scope == "pattern" and binding.allowed_setting_patterns
                and setting.pattern not in binding.allowed_setting_patterns):
            raise DocumentError("UNSAFE_BINDING_EFFECT",
                                binding.id + " used an unregistered INI wildcard")
        if (document is not None and binding.module_targets_must_own_facts
                and (setting.scope != "module" or setting.module_id not in owned_ids)):
            raise DocumentError("UNSAFE_BINDING_EFFECT",
                                binding.id + " changed a module with no matching owned fact")
        if binding.allowed_setting_node_types and (
            setting.scope != "module" or not any(
                n.identity == setting.module_id
                and n.ned_type in binding.allowed_setting_node_types
                for n in after.nodes
            )
        ):
            raise DocumentError("UNSAFE_BINDING_EFFECT",
                                binding.id + " emitted an INI setting on an unowned NED type")
    if (len(after.nodes) < len(before.nodes)
            or (len(after.nodes) > len(before.nodes)
                and binding.module_source_contract is None)
            or not _strict_ir_equal(before.groups, after.groups)):
        raise DocumentError("UNSAFE_BINDING_EFFECT",
                            binding.id + " changed engine modules without a source module contract")
    # Existing nodes form an immutable ordered prefix. Newly source-authored
    # modules are checked independently against the frozen module oracle;
    # neither replacing nor reordering existing nodes is a module append.
    for original, updated in zip(before.nodes, after.nodes[:len(before.nodes)]):
        if (
            original.identity != updated.identity
            or original.ned_type != updated.ned_type
            or original.ned_name != updated.ned_name
            or not _strict_ir_equal(original.gate_sizes, updated.gate_sizes)
            or not _strict_ir_equal(original.scalar_gates, updated.scalar_gates)
            or original.parent_group != updated.parent_group
            or not _strict_ir_equal(original.ned_position, updated.ned_position)
            or original.gate_sizes_present != updated.gate_sizes_present
            or original.parameters_present != updated.parameters_present
            or any(name not in updated.parameters
                   or not _strict_ir_equal(value, updated.parameters[name])
                   for name, value in original.parameters.items())
            or set(updated.parameters) - set(original.parameters)
               - binding.node_parameter_claims
            or (document is not None
                and bool(set(updated.parameters) - set(original.parameters))
                and original.identity not in owned_ids)
        ):
            raise DocumentError("UNSAFE_BINDING_EFFECT",
                                binding.id + " changed physical devices or unowned NED parameters")


def project_v3_network(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
    *, bindings: Sequence[GraphBindingContract] | None = None,
) -> EngineIR:
    """Protocol-neutral validation and deterministic, isolated adapter lowering."""
    if bindings is None:
        bindings = GRAPH_BINDINGS
    for element in document["elements"]:
        if element["kind"] not in {"network.device", "network.module", "network.interface", "network.gate", "network.group"}:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "graph entity has no INET adapter: " + element["kind"])
        if element["kind"] == "network.group":
            # A generated compound type, not an arbitrary INET NED instance.
            # The hierarchy boundary is real and kept in the EngineIR.
            if element["properties"] or (
                    element.get("parentId") is not None and
                    not any(item["id"] == element["parentId"] and item["kind"] == "network.group"
                            for item in document["elements"])):
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "generated compound groups must have only an optional group parent")
        if element["kind"] in {"network.device", "network.module"}:
            parent = element.get("parentId")
            # A generated compound directly owns both functional and physical
            # INET submodules. It does NOT allow nesting inside an existing INET
            # device or create implicit gates between separate groups. The
            # EngineIR boundary check rejects every cross-group connection.
            if parent is not None and not any(
                    item["id"] == parent and item["kind"] == "network.group"
                    for item in document["elements"]):
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "bound modules may only be nested in generated compound groups")
            if "binding" not in element["properties"]:
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "graph module has no explicit engine binding")
        if element["kind"] == "network.gate":
            if "binding" not in element["properties"]:
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "scalar gate has no explicit NED binding")
        if element["kind"] == "network.interface":
            props = element["properties"]
            binding = props.get("binding")
            if binding is None or props["adminState"] != "up":
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "interface has no verified physical engine binding")
    # Physical media/gate ownership and manufacturer behavior are separate
    # adapter gates; the protocol-independent graph must never infer either.
    from .physical_bindings import validate_physical_execution
    from .vendor_binding import validate_vendor_execution
    validate_physical_execution(document, inventory)
    validate_vendor_execution(document, inventory)
    schedule = plan_graph_bindings(document, bindings)
    # A supported fact and a supported protocol do not automatically form
    # a supported runtime interaction; keep known engine bugs fail-closed.
    from .runtime_interactions import require_verified_compositions
    require_verified_compositions(document, plan, inventory)
    if not document["facts"] and any(
        has_legacy_configurator_config(
            {"modules": [n.legacy_fingerprint() for n in plan.nodes],
             "settings": [s.legacy_fingerprint() for s in plan.settings]}, item.identity)
        for item in plan.nodes if item.ned_type == CONFIGURATOR
    ):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "legacy network XML requires typed network facts")
    from .host_app_composition import (
        capture_host_app_bundles, compose_host_app_bundles, host_app_expectations,
        verify_host_app_emissions,
    )
    # Every source-authored host app, including singleton hosts, is owed
    # exactly one emitted slot by its registered adapter.
    expected_app_facts = host_app_expectations(document, schedule)
    # Host applications and node parameter projections depend only on the
    # immutable source document; freeze their independent expectations before
    # any renderer runs. INI contracts are different: they may reference
    # modules or connections generated by earlier versioned adapters, or by
    # the current adapter's own independently validated topology oracle.
    # Therefore INI source expectations are frozen per adapter immediately
    # before *its* renderer, against that verified source-derived IR.
    expected_app_fields = {}
    expected_node_fields = {}
    expected_ini_fields = {}
    expected_module_fields = {}
    expected_connection_fields = {}
    for item in schedule:
        if item.node_parameter_claims:
            if item.node_source_contract is None:
                raise DocumentError(
                    "INVALID_BINDING_REGISTRY",
                    item.id + " has no independent source node field contract",
                )
            expected_node_fields[item.id] = _freeze_source_expectation(
                item, "nodes",
                lambda: item.node_source_contract(deepcopy(document)),
            )
        if item.emits_host_apps:
            if item.app_source_contract is None:
                raise DocumentError(
                    "INVALID_BINDING_REGISTRY",
                    item.id + " has no independent source app field contract",
                )
            expected_app_fields[item.id] = _freeze_source_expectation(
                item, "apps",
                lambda: item.app_source_contract(deepcopy(document)),
            )
    multi_expected_app_facts = {
        host: owners for host, owners in expected_app_facts.items()
        if sum(owners.values()) > 1
    }
    multi_hosts = frozenset(multi_expected_app_facts)
    all_app_hosts = frozenset(expected_app_facts)
    app_bundles = []
    for item in schedule:
        if inventory.get("inet", {}).get("version") != item.inet_version:
            raise DocumentError("UNSUPPORTED_BINDING", "INET version mismatch for " + item.id)
        # Frozen dataclasses are not deeply immutable. Isolate source,
        # EngineIR and the pinned NED inventory for each adapter. In
        # particular, passing the shared inventory directly would allow a
        # faulty renderer to rewrite the very declarations used by the final
        # compiler validation, or affect subsequent adapter behavior.
        before = deepcopy(plan)
        inventory_baseline = deepcopy(dict(inventory))
        adapter_inventory = deepcopy(inventory_baseline)
        # Derive topology contributions from the already *verified* output of
        # prior dependency adapters, not the original empty network. Their
        # independent oracle is still frozen BEFORE this adapter's renderer.
        # This allows a dependent binding to wire an earlier adapter's
        # generated INET module without a controller/compiler special case.
        if item.module_source_contract is not None:
            expected_module_fields[item.id] = _freeze_source_expectation(
                item, "modules",
                lambda: item.module_source_contract(
                    deepcopy(document), deepcopy(before),
                    deepcopy(inventory_baseline),
                ),
            )
        if item.connection_source_contract is not None:
            expected_connection_fields[item.id] = _freeze_source_expectation(
                item, "connections",
                lambda: item.connection_source_contract(
                    deepcopy(document), deepcopy(before),
                    deepcopy(inventory_baseline),
                ),
            )
        # The source-based projection is NOT the renderer's output. It is an
        # independent, validated context containing any new NED modules and
        # gates that the current binding is already obligated to emit.
        # This allows a single future IPv6/DHCP/radio adapter to author its
        # own infrastructure module and configure it without editing the
        # central compiler, while dependencies see verified prior effects.
        source_context = before
        if (item.module_source_contract is not None
                or item.connection_source_contract is not None):
            source_context = EngineIR(
                before.identity, before.revision, before.seed, before.time_limit,
                before.nodes + expected_module_fields.get(item.id, ()),
                before.connections + expected_connection_fields.get(item.id, ()),
                before.settings, before.provenance,
                before.naming_policy, before.groups,
            )
            # Syntax/types and NED module existence are checked before
            # reviewing the narrower version-pinned gate signatures, so
            # malformed vector lengths retain their precise diagnostics.
            validate_engine_ir(source_context, inventory_baseline)
            if item.module_source_contract is not None:
                from .physical_bindings import validate_source_created_gate_signatures
                validate_source_created_gate_signatures(
                    expected_module_fields[item.id], inventory_baseline,
                )
        if item.setting_source_contract is not None:
            expected_ini_fields[item.id] = _freeze_source_expectation(
                item, "settings",
                lambda: item.setting_source_contract(
                    deepcopy(document), deepcopy(source_context),
                    deepcopy(inventory_baseline),
                ),
            )
        # Check type/interface decisions against reviewed NED declarations
        # while their source-oracle effects are still independent of renderers.
        from .ned_model_contracts import validate_profiled_module_effects
        validate_profiled_module_effects(
            expected_module_fields.get(item.id, ()),
            expected_ini_fields.get(item.id, ()),
            source_context.nodes, inventory_baseline,
            prior_settings=source_context.settings,
        )
        # Catch unexpected implementation failures at the trusted adapter
        # boundary. Deliberate domain diagnostics must remain unchanged;
        # programming defects must not leak as uncaught API exceptions.
        try:
            next_plan = item.renderer(
                deepcopy(document), deepcopy(plan), adapter_inventory,
            )
        except DocumentError:
            raise
        except Exception as error:
            raise DocumentError(
                "INVALID_BINDING_EXECUTION",
                item.id + " raised an unexpected adapter implementation error: "
                + type(error).__name__,
            ) from error
        # Compare JSON encodings rather than Python dict equality: 1 == True
        # would otherwise hide an unauthorized NED inventory type mutation.
        def inventory_signature(value: Mapping[str, Any]) -> str:
            # Even the *integrity checker* must fail closed if an adapter
            # inserts NaN, a circular reference or a non-JSON object. This
            # is different from the normal mismatch check: json.dumps
            # would otherwise raise ValueError/TypeError to the API.
            try:
                encoded = json.dumps(
                    value, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False, allow_nan=False,
                )
                _require_exact_json_tree(value)
                return encoded
            except (TypeError, ValueError, OverflowError, RecursionError) as error:
                raise DocumentError(
                    "UNSAFE_BINDING_EFFECT",
                    item.id + " corrupted the pinned NED inventory structure",
                ) from error
        frozen_signature = inventory_signature(inventory_baseline)
        if (inventory_signature(adapter_inventory) != frozen_signature
                or inventory_signature(dict(inventory)) != frozen_signature):
            raise DocumentError(
                "UNSAFE_BINDING_EFFECT",
                item.id + " mutated the pinned engine NED inventory",
            )
        _assert_adapter_effects(item, before, next_plan, document)
        if item.module_source_contract is not None and not _strict_ir_equal(
                next_plan.nodes[len(before.nodes):], expected_module_fields[item.id]):
            raise DocumentError(
                "INVALID_MODULE_SEMANTICS",
                item.id + " omitted, added or altered source-authored INET modules",
            )
        if item.connection_source_contract is not None and not _strict_ir_equal(
                next_plan.connections[len(before.connections):],
                expected_connection_fields[item.id]):
            raise DocumentError(
                "INVALID_CONNECTION_SEMANTICS",
                item.id + " omitted, added or rewired source-authored INET connections",
            )
        if item.setting_source_contract is not None:
            emitted_settings = next_plan.settings[len(before.settings):]
            if not _strict_ir_equal(
                    emitted_settings, expected_ini_fields[item.id]):
                raise DocumentError(
                    "INVALID_SETTING_SEMANTICS",
                    item.id + " generated mismatched source-authored INI settings",
                )
        if item.node_parameter_claims:
            _verify_node_source_effects(
                item, before, next_plan, expected_node_fields[item.id],
            )
        # Every active source fact needs observable, owned engine effects.
        # A registered adapter that simply returns the unchanged IR is NOT
        # an implemented protocol binding. Host-app omissions are checked
        # more precisely by the source-app inventory gate below.
        if (not item.emits_host_apps
                and _strict_ir_equal(before, next_plan)):
            raise DocumentError(
                "MISSING_BINDING_EFFECT",
                item.id + " produced no engine configuration for authored facts",
            )
        if item.emits_host_apps:
            verify_host_app_emissions(
                before, next_plan, item.id,
                {host: owners[item.id] for host, owners in expected_app_facts.items()
                 if item.id in owners},
                all_app_hosts,
                expected_app_fields[item.id],
            )
            if multi_hosts:
                next_plan, emitted = capture_host_app_bundles(
                    before, next_plan, item.id, multi_hosts,
                )
                app_bundles.extend(emitted)
        plan = next_plan
    plan = compose_host_app_bundles(
        plan, multi_hosts, app_bundles, multi_expected_app_facts,
    )
    from .host_app_composition import validate_composed_host_app_vectors
    validate_composed_host_app_vectors(plan, expected_app_facts, inventory)
    return validate_engine_ir(plan, inventory)
