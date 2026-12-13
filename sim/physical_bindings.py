"""Explicit pinned INET physical port/media binding registry.

Device discovery alone does not grant physical-port fidelity. All source
topology objects remain protocol neutral, and execution uses this separately
versioned adapter registry. This module never simulates packets.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .domain import DocumentError
from .reviewed_ned_gate_shapes import require_reviewed_ned_gate_shape

INET_VERSION = "4.7.0"


@dataclass(frozen=True)
class DirectedGateContract:
    id: str
    inet_version: str
    module_type: str
    gate: str
    direction: str
    vector: bool = False


# Declarative pinned INET gate signatures, not a per-protocol compiler branch.
# A further gate signature requires source review AND an actual engine test.
DIRECTED_GATES: tuple[DirectedGateContract, ...] = (
    DirectedGateContract(
        "inet-4.7.0-active-packet-source-out-v1", INET_VERSION,
        "inet.queueing.source.ActivePacketSource", "out", "output",
    ),
    DirectedGateContract(
        "inet-4.7.0-passive-packet-sink-in-v1", INET_VERSION,
        "inet.queueing.sink.PassivePacketSink", "in", "input",
    ),
    DirectedGateContract(
        "inet-4.7.0-packet-multiplexer-in-vector-v1", INET_VERSION,
        "inet.queueing.common.PacketMultiplexer", "in", "input", True,
    ),
    DirectedGateContract(
        "inet-4.7.0-packet-multiplexer-out-scalar-v1", INET_VERSION,
        "inet.queueing.common.PacketMultiplexer", "out", "output",
    ),
)


def resolve_directed_gate(
    module_type: str, gate: str, direction: str,
    inventory: Mapping[str, Any],
    *, indexed: bool = False,
    contracts: Sequence[DirectedGateContract] = DIRECTED_GATES,
) -> DirectedGateContract:
    keys = [(item.module_type, item.gate, item.direction) for item in contracts]
    if len(keys) != len(set(keys)) or any(not item.id for item in contracts):
        raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING", "duplicate or invalid scalar NED gate contract")
    matches = [
        item for item in contracts
        if (item.module_type, item.gate, item.direction)
        == (module_type, gate, direction)
    ]
    if len(matches) != 1:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "unverified directed NED gate: " + module_type + " " + gate + " " + direction)
    if inventory.get("inet", {}).get("version") != matches[0].inet_version:
        raise DocumentError("UNSUPPORTED_BINDING", "directed gate requires pinned INET version")
    if matches[0].vector != indexed:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "declared scalar/vector port shape contradicts versioned INET NED gate")
    # Positive, hash-reviewed NED source gate shapes are an independent
    # constraint on the versioned adapter, never a substitute for it.
    require_reviewed_ned_gate_shape(
        module_type, gate, direction, indexed=indexed,
    )
    return matches[0]


@dataclass(frozen=True)
class PhysicalPortContract:
    id: str
    inet_version: str
    module_types: frozenset[str]
    gate: str
    media_kind: str
    inet_interface_prefix: str
    # None is reserved for an adapter whose channel mapping is independently
    # proven unrestricted. Ethernet and PPP use explicit pinned profiles;
    # upstream NED channel existence alone is not a media compatibility proof.
    channel_types: frozenset[str] | None = None
    required_channel_parameters: tuple[tuple[str, str], ...] = ()


PHYSICAL_PORTS: tuple[PhysicalPortContract, ...] = (
    PhysicalPortContract(
        id="inet-4.7.0-ethernet-ethg-v1", inet_version=INET_VERSION,
        module_types=frozenset({
            "inet.node.inet.StandardHost",
            "inet.node.inet.Router",
            "inet.node.ospfv2.OspfRouter",
            "inet.node.ethernet.EthernetSwitch",
            # INET 4.7.0 AccessPoint owns an actual ethg[] NED gate.
            # A verified product bridge must establish its radio->LAN path;
            # this is NOT a WLAN cable or a wireless physical port mapping.
            "inet.node.wireless.AccessPoint",
        }),
        gate="ethg", media_kind="network.ethernet",
        inet_interface_prefix="eth",
        # Eth100M and Eth1G are exercised by the pinned IPv4/VLAN/OSPF
        # and RSTP native scenario matrix. An INET channel type that merely
        # exists in the source inventory has no automatic Ethernet approval.
        channel_types=frozenset({
            "inet.node.ethernet.Eth100M",
            "inet.node.ethernet.Eth1G",
        }),
    ),
    PhysicalPortContract(
        id="inet-4.7.0-ppp-pppg-v1", inet_version=INET_VERSION,
        module_types=frozenset({
            "inet.node.inet.StandardHost",
            "inet.node.inet.Router",
            "inet.node.ospfv2.OspfRouter",
        }),
        gate="pppg", media_kind="network.ppp",
        inet_interface_prefix="ppp",
        channel_types=frozenset({"inet.common.Cable"}),
        required_channel_parameters=(
            ("datarate", "quantity"),
            ("delay", "duration"),
        ),
    ),
    PhysicalPortContract(
        id="inet-4.7.0-ethernet-hub-ethg-v1", inet_version=INET_VERSION,
        # EthernetHub is a physical-layer WireJunction, not an IPv4 host.
        # Its NED ethg[] vector is directly source-reviewed; native ICMP
        # through two hub ports must be proven independently.
        module_types=frozenset({"inet.node.ethernet.EthernetHub"}),
        gate="ethg", media_kind="network.ethernet",
        inet_interface_prefix="",
        channel_types=frozenset({
            "inet.node.ethernet.Eth100M",
            "inet.node.ethernet.Eth1G",
        }),
    ),
)


def direct_gate_media(inventory: Mapping[str, Any]) -> dict[str, str]:
    """Legacy direct links have only gate names to identify a medium."""
    families: dict[str, str] = {}
    for port in PHYSICAL_PORTS:
        if port.inet_version != inventory.get("inet", {}).get("version"):
            raise DocumentError("UNSUPPORTED_BINDING", "physical registry requires pinned INET")
        if families.setdefault(port.gate, port.media_kind) != port.media_kind:
            raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING",
                                "direct gate has conflicting media: " + port.gate)
    return families


def resolve_port(
    owner_type: str, gate: str, medium: str,
    inventory: Mapping[str, Any],
    *, contracts: Sequence[PhysicalPortContract] = PHYSICAL_PORTS,
) -> PhysicalPortContract:
    """Return one exact physical adapter, never a guessed INET gate mapping."""
    seen: set[tuple[str, str, str]] = set()
    for contract in contracts:
        for module in contract.module_types:
            key = (module, contract.gate, contract.media_kind)
            if key in seen:
                raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING",
                                    "physical port gate/media is owned by multiple adapters")
            seen.add(key)
    matches = [
        c for c in contracts
        if owner_type in c.module_types and gate == c.gate
        and medium == c.media_kind
    ]
    if len(matches) != 1:
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "no verified physical INET port adapter for "
            + owner_type + " " + gate + " " + medium,
        )
    contract = matches[0]
    if inventory.get("inet", {}).get("version") != contract.inet_version:
        raise DocumentError("UNSUPPORTED_BINDING", "physical port binding requires pinned INET")
    require_reviewed_ned_gate_shape(
        owner_type, gate, "inout", indexed=True,
    )
    return contract


def validate_source_created_gate_signatures(
    nodes: Sequence[Any],
    inventory: Mapping[str, Any],
    *,
    directed_contracts: Sequence[DirectedGateContract] = DIRECTED_GATES,
    physical_contracts: Sequence[PhysicalPortContract] = PHYSICAL_PORTS,
) -> None:
    """Check declared ports of derived NED nodes against pinned gate adapters.

    The upstream declaration inventory lists NED types, not inherited gate
    schemas. Do not equate 'type exists' with 'this gate/direction exists'.
    This is deliberately limited to explicit, source-reviewed signatures;
    extending INET support adds contracts here, not protocol branches in IR.
    """
    for node in nodes:
        # validate_engine_ir has already checked a modelContract node against
        # the complete, hash-matched source AST. It needs no second adapter
        # whitelist; that source shape still does not grant physical media.
        if node.model_contract is not None:
            continue
        # A functional input/output gate may be scalar or vector. One exact
        # versioned signature must match BOTH direction and vector shape.
        scalar_gates = node.scalar_gates or {}
        for gate, direction in scalar_gates.items():
            resolve_directed_gate(
                node.ned_type, gate, direction, inventory,
                indexed=gate in node.gate_sizes, contracts=directed_contracts,
            )
        # Device inout gate vectors are validated by a separate physical
        # media contract. Source modules may legitimately have no gates,
        # e.g. global network configurators or radio media modules.
        for gate in node.gate_sizes:
            if gate in scalar_gates:
                continue
            candidates = [
                contract for contract in physical_contracts
                if node.ned_type in contract.module_types
                and contract.gate == gate
                and contract.inet_version == inventory.get("inet", {}).get("version")
            ]
            if len(candidates) != 1:
                raise DocumentError(
                    "NOT_SEMANTICALLY_BOUND",
                    "source-created INET module has no pinned NED gate "
                    "signature: " + node.ned_type + " " + gate,
                )
            # Derived nodes must satisfy the exact reviewed NED gate shape
            # as well as an existing versioned adapter; a merely indexed
            # user field cannot claim a scalar or directional NED gate.
            require_reviewed_ned_gate_shape(
                node.ned_type, gate, "inout", indexed=True,
            )


def validate_physical_execution(
    document: Mapping[str, Any], inventory: Mapping[str, Any],
    *, contracts: Sequence[PhysicalPortContract] = PHYSICAL_PORTS,
) -> None:
    """Prove every executable port and connection has one explicit media mapping."""
    elements = {item["id"]: item for item in document["elements"]}
    media: dict[str, str] = {}
    scalar: set[str] = set()
    from .inet_wlan_infrastructure_binding import KIND as INFRASTRUCTURE_KIND
    infrastructure_owners = {fact["ownerId"] for fact in document["facts"]
                             if fact["kind"] == INFRASTRUCTURE_KIND and fact["kindVersion"] == 1}
    resolved_ports: dict[str, PhysicalPortContract] = {}
    for item in document["elements"]:
        if item["kind"] == "network.gate":
            props = item["properties"]
            binding = props.get("binding")
            owner = elements[item["parentId"]]
            if owner["kind"] == "network.group":
                # These gates are generated from the source document, rather
                # than claims about an arbitrary INET model's port inventory.
                # EngineIR validates the declared gate's shape, side, scope
                # and complete inside/outside connection pair.
                direction = props.get("direction")
                if not isinstance(binding, dict):
                    raise DocumentError("INVALID_BOUNDARY_GATE", "generated group gate missing binding")
                if direction == "inout":
                    if (set(binding) != {"gate", "mediaKind"}
                            or not isinstance(binding.get("mediaKind"), str)):
                        raise DocumentError("INVALID_BOUNDARY_GATE",
                                            "generated physical gate must declare a namespaced medium")
                    family = [contract for contract in contracts
                              if contract.media_kind == binding["mediaKind"]
                              and contract.inet_version == inventory.get("inet", {}).get("version")]
                    if not family:
                        raise DocumentError(
                            "NOT_SEMANTICALLY_BOUND",
                            "no pinned physical-media adapter for " + binding["mediaKind"],
                        )
                    # All registered adapters for one physical medium must
                    # agree on their channel requirements; do not infer a
                    # contract from a neighboring host's model.
                    policies = {(c.channel_types, c.required_channel_parameters) for c in family}
                    if len(policies) != 1:
                        raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING",
                                            "no unique pinned boundary media policy")
                    media[item["id"]] = binding["mediaKind"]
                    resolved_ports[item["id"]] = family[0]
                elif set(binding) == {"gate"} and direction in {"input", "output"}:
                    scalar.add(item["id"])
                else:
                    raise DocumentError("INVALID_BOUNDARY_GATE",
                                        "unbound generated compound gate")
                continue
            parent_binding = owner["properties"].get("binding")
            if not isinstance(binding, dict) or not isinstance(parent_binding, dict):
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "scalar gate needs an explicit parent module and NED gate")
            from .ned_source_classification import (
                CONTRACT_ID, validate_generic_model_gate,
            )
            if parent_binding.get("modelContract") == CONTRACT_ID:
                validate_generic_model_gate(
                    parent_binding["nedType"], binding["gate"],
                    props["direction"], indexed="index" in binding,
                    inventory=inventory,
                )
            else:
                resolve_directed_gate(
                    parent_binding["nedType"], binding["gate"], props["direction"],
                    inventory, indexed="index" in binding,
                )
            if "index" in binding:
                size = parent_binding.get("gateSizes", {}).get(binding["gate"])
                if type(size) is not int or not 0 <= binding["index"] < size:
                    raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                        "indexed functional gate is not declared by the module")
            elif binding["gate"] in parent_binding.get("gateSizes", {}):
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "scalar gate cannot masquerade as an indexed vector")
            scalar.add(item["id"])
            continue
        if item["kind"] != "network.interface":
            continue
        props = item["properties"]
        binding = props.get("binding")
        if not isinstance(binding, dict) or props.get("adminState") != "up":
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "interface lacks an active explicit physical INET binding")
        parent = elements[item["parentId"]]
        parent_binding = parent["properties"].get("binding")
        if not isinstance(parent_binding, dict):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "physical port parent has no declared NED model")
        if props["mediaKind"] == "network.wlan":
            from .inet_wlan_interface_binding import ADHOC_HOST, resolve_wlan_interface
            if parent_binding["nedType"] != ADHOC_HOST:
                if parent["id"] not in infrastructure_owners:
                    raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                        "infrastructure WLAN port requires its explicit configuration fact")
            resolve_wlan_interface(parent_binding["nedType"], binding,
                                   parent_binding, inventory)
            # No physical cable/gate is created by a logical wlan[index].
            media[item["id"]] = "network.wlan"
            continue
        resolved_ports[item["id"]] = resolve_port(
            parent_binding["nedType"], binding["gate"], props["mediaKind"],
            inventory, contracts=contracts,
        )
        media[item["id"]] = props["mediaKind"]
    for relation in document["relations"]:
        if relation["kind"] == "network.directed-connection":
            # Physical network links remain separate from directed functional
            # packet-processing arcs. No inferred Ethernet or cable.
            props = relation["properties"]
            group_boundary = any(
                elements[port]["kind"] == "network.gate"
                and elements[elements[port]["parentId"]]["kind"] == "network.group"
                for port in (relation["sourceId"], relation["targetId"])
            )
            allowed = {"scopeGroupId"} if group_boundary else set()
            if "channelModelContract" in props:
                from .ned_source_classification import (
                    CONTRACT_ID, validate_generic_channel_values,
                )
                if props["channelModelContract"] != CONTRACT_ID:
                    raise DocumentError("INVALID_CHANNEL_CONTRACT",
                                        "unsupported generic NED channel contract")
                allowed.update({"channelModelContract", "channelType", "channelParameters"})
                if "channelType" not in props:
                    raise DocumentError("MISSING_CHANNEL_TYPE",
                                        "generic channel contract requires channelType")
                validate_generic_channel_values(
                    props["channelType"], props.get("channelParameters", {}), inventory,
                )
            if (relation["sourceId"] not in scalar
                    or relation["targetId"] not in scalar
                    or set(props) - allowed
                    or (group_boundary and "scopeGroupId" not in props)):
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "directed connection requires verified gates and explicit boundary scope")
            continue
        if relation["kind"] != "network.physical-link":
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "graph relation has no physical INET adapter")
        source = media.get(relation["sourceId"])
        target = media.get(relation["targetId"])
        if source == "network.wlan" or target == "network.wlan":
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "802.11 logical WLAN interfaces must never become physical NED cables")
        if source is None or target is None or source != target:
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "physical link ends have different or unbound media families",
            )
        # Different physical adapters can require specific, independently
        # reviewed channels and source-provided parameters. Never synthesize
        # PPP speed/delay from a plausible network convention or a NED default.
        props = relation["properties"]
        values = props.get("channelParameters", {})
        if not isinstance(values, Mapping):
            raise DocumentError("INVALID_PARAMETER", "channel parameters must be an object")
        # Group gates are transparent NED passage points, not extra
        # physical transmitters. A path through multiple generated compound
        # scopes may have exactly ONE transmission (datarate) channel.
        # Channel-less segments are allowed only at an explicitly declared
        # inout boundary and only when a verified channel exists elsewhere
        # on that same end-to-end physical path.
        boundary_segment = any(
            elements[port]["kind"] == "network.gate"
            for port in (relation["sourceId"], relation["targetId"])
        )
        if boundary_segment and props.get("channelType") is None:
            if values:
                raise DocumentError("INVALID_CHANNEL_PATH",
                                    "transparent compound arc cannot have channel parameters")
            continue
        for port_id in (relation["sourceId"], relation["targetId"]):
            contract = resolved_ports[port_id]
            if contract.channel_types is not None and props.get("channelType") not in contract.channel_types:
                raise DocumentError(
                    "NOT_SEMANTICALLY_BOUND",
                    contract.id + " requires an explicitly verified INET channel type",
                )
            for field, typed_kind in contract.required_channel_parameters:
                value = values.get(field)
                if (not isinstance(value, Mapping) or set(value) != {"type", "value"}
                        or value.get("type") != typed_kind):
                    raise DocumentError(
                        "NOT_SEMANTICALLY_BOUND",
                        contract.id + " requires explicit " + typed_kind + " channel parameter " + field,
                    )
        # The channel's NED type and two typed field names are not enough:
        # no invented Ethernet datarate/length and no zero/byte-valued PPP
        # rate may be emitted. Only the exact native-tested source profiles
        # are executable; save/edit remains governed by validate_v3().
        from .channel_parameter_contracts import require_channel_parameter_profile
        require_channel_parameter_profile(
            props.get("channelType"), source, values,
            inet_version=inventory.get("inet", {}).get("version"),
        )

    # A generated compound gate is a transparent inout pair. Collapse these
    # source-identified passage ports to reconstruct each end-to-end physical
    # NED connection path. NED's kernel permits at most ONE datarate channel
    # along such a path. Require that channel to match the endpoint media
    # adapters' declared contracts instead of switching on family names here.
    cables = [item for item in document["relations"]
              if item["kind"] == "network.physical-link"]
    by_port: dict[str, list[dict]] = {}
    for cable in cables:
        for port in (cable["sourceId"], cable["targetId"]):
            by_port.setdefault(port, []).append(cable)
    visited: set[str] = set()
    for cable in cables:
        if cable["id"] in visited:
            continue
        stack = [cable]
        component: list[dict] = []
        ports: set[str] = set()
        while stack:
            segment = stack.pop()
            if segment["id"] in visited:
                continue
            visited.add(segment["id"])
            component.append(segment)
            for port in (segment["sourceId"], segment["targetId"]):
                ports.add(port)
                stack.extend(by_port[port])
        if not any(elements[port]["kind"] == "network.gate" for port in ports):
            continue  # preserve existing flat, direct physical channel policy
        terminals = [port for port in ports
                     if elements[port]["kind"] == "network.interface"]
        if len(terminals) != 2:
            raise DocumentError("INVALID_CHANNEL_PATH",
                                "physical compound path needs exactly two real device interfaces")
        family = media[terminals[0]]
        if family != media[terminals[1]]:
            raise DocumentError("INVALID_CHANNEL_PATH",
                                "physical compound path crosses media families")
        carrying = [segment for segment in component
                    if segment["properties"].get("channelType") is not None]
        boundary_contracts = [resolved_ports[port] for port in ports if port in resolved_ports]
        channel_type = carrying[0]["properties"]["channelType"] if len(carrying) == 1 else None
        if (len(carrying) != 1 or not boundary_contracts
                or any(contract.channel_types is not None
                       and channel_type not in contract.channel_types
                       for contract in boundary_contracts)):
            raise DocumentError("INVALID_CHANNEL_PATH",
                                "exactly one version-verified datarate channel is required per NED path")
