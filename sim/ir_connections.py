"""Validate scoped NED arcs, exclusive gate occupancy and channel contracts."""
from __future__ import annotations

from typing import Any, Mapping

from .domain import DocumentError, GATE_RE, ID_RE, NED_TYPE_RE, PARAMETER_RE, validate_ini_value
from .engine_ir import EngineIR, EngineNode, EngineGroup, EngineConnection, EngineEndpoint

_Groups = Mapping[str, EngineGroup]
_Nodes = Mapping[str, EngineNode]
_GateSide = tuple[str, str, int | None, str]
_Models = dict[str, Mapping[str, Any]]


def _connection_scope(link: EngineConnection, nodes: _Nodes, groups: _Groups,
                      path: str) -> str | None:
    left, right = link.source, link.target
    if link.direction not in {"bidirectional", "directed"}:
        raise DocumentError("INVALID_LINK", "unknown NED connection direction", path)
    if left == right:
        raise DocumentError("SELF_LINK", "connection endpoints must be distinct", path)
    # A link's NED scope must be precisely the owning compound of
    # BOTH endpoints. Boundary gates have one inside and one outside
    # resource and must use an explicit scopeGroupId, even for root.
    group_endpoint = left.node_id in groups or right.node_id in groups
    if group_endpoint and not link.scope_declared:
        raise DocumentError("HIERARCHY_BOUNDARY",
                            "group boundary links require explicit scopeGroupId", path)
    if link.scope_declared:
        if (not group_endpoint
                or (link.scope_group is not None and link.scope_group not in groups)):
            raise DocumentError("INVALID_LINK_SCOPE", "unexpected or unknown NED link scope", path)
        scope = link.scope_group
    else:
        if link.scope_group is not None:
            raise DocumentError("INVALID_LINK_SCOPE", "undeclared NED scope", path)
        first = nodes.get(left.node_id)
        if first is None:
            raise DocumentError("MISSING_REFERENCE", "link source module does not exist", path)
        scope = first.parent_group
    return scope


def _gate_side(
    endpoint: EngineEndpoint, expected_direction: str, link: EngineConnection,
    nodes: _Nodes, groups: _Groups, scope: str | None, path: str,
) -> _GateSide:
    node = nodes.get(endpoint.node_id)
    group = groups.get(endpoint.node_id)
    if node is None and group is None:
        raise DocumentError("MISSING_REFERENCE", "link references absent NED module", path)
    if not isinstance(endpoint.gate, str) or not GATE_RE.fullmatch(endpoint.gate):
        raise DocumentError("INVALID_GATE", "link gate is invalid", path)
    if group is not None:
        if scope == group.identity:
            side = "inside"
            # Inside a compound, its output gate is an input and
            # its input gate is an output (NED boundary inversion).
            required = "input" if expected_direction == "output" else "output"
        elif scope == group.parent_group:
            side = "outside"
            required = expected_direction
        else:
            raise DocumentError("HIERARCHY_BOUNDARY",
                                "NED connection would skip an owning compound", path)
        if link.direction == "bidirectional":
            required = "inout"
        if (not group.scalar_gates or group.scalar_gates.get(endpoint.gate) != required
                or endpoint.index is not None):
            raise DocumentError("INVALID_GATE_DIRECTION",
                                "compound boundary port has incorrect direction/shape", path)
        key = (endpoint.node_id, endpoint.gate, None, side)
    else:
        if node.parent_group != scope:
            raise DocumentError("HIERARCHY_BOUNDARY",
                                "NED connection would skip a compound module", path)
        if link.direction == "directed":
            if (not node.scalar_gates or
                    node.scalar_gates.get(endpoint.gate) != expected_direction):
                raise DocumentError("INVALID_GATE_DIRECTION",
                                    "directed connection requires output -> input gates", path)
            if endpoint.gate in node.gate_sizes:
                if (type(endpoint.index) is not int or endpoint.index < 0
                        or endpoint.index >= node.gate_sizes[endpoint.gate]):
                    raise DocumentError("GATE_OUT_OF_RANGE",
                                        "directed gate vector index out of bounds", path)
            elif endpoint.index is not None:
                raise DocumentError("INVALID_GATE_DIRECTION",
                                    "scalar NED gate must not have a vector index", path)
        elif (type(endpoint.index) is not int or endpoint.index < 0 or
              endpoint.gate not in node.gate_sizes or
              endpoint.index >= node.gate_sizes[endpoint.gate]):
            raise DocumentError("GATE_OUT_OF_RANGE", "link endpoint is not a declared gate", path)
        key = (endpoint.node_id, endpoint.gate, endpoint.index, "module")
    return key


def _validate_channel(
    link: EngineConnection, path: str, inventory: Mapping[str, Any] | None,
    kinds: Mapping[str, str], source_index: _Models, verified_generic_channels: _Models,
) -> None:
    if link.channel_type is not None:
        if not isinstance(link.channel_type, str) or not NED_TYPE_RE.fullmatch(link.channel_type):
            raise DocumentError("INVALID_CHANNEL_TYPE", "invalid NED channel type", path)
        if inventory is not None:
            if link.channel_type not in kinds:
                raise DocumentError("UNSUPPORTED_CHANNEL", "channel is absent from inventory", path)
            if kinds[link.channel_type] != "channel":
                raise DocumentError("INVALID_CHANNEL_TYPE", "NED declaration is not a channel", path)
    elif link.channel_parameters:
        raise DocumentError("MISSING_CHANNEL_TYPE", "channel parameters require a NED channel type", path)
    if not isinstance(link.channel_parameters, Mapping):
        raise DocumentError("INVALID_PARAMETER", "channel parameters must be an object", path)
    for param, value in link.channel_parameters.items():
        if not isinstance(param, str) or not PARAMETER_RE.fullmatch(param):
            raise DocumentError("INVALID_PARAMETER", "invalid channel parameter", path)
        validate_ini_value(value, path + ".channelParameters." + param)
    if link.channel_model_contract is not None:
        if inventory is None:
            raise DocumentError("INVALID_CHANNEL_CONTRACT",
                                "generic channel contract requires the pinned inventory", path)
        from .ned_source_classification import validate_generic_channel_connection
        verified_channel = validate_generic_channel_connection(
            link, inventory, path, source_index=source_index,
            _source_verified_model=verified_generic_channels.get(link.channel_type),
        )
        verified_generic_channels[link.channel_type] = verified_channel
    elif link.channel_source_contract_sha256 is not None:
        raise DocumentError("INVALID_CHANNEL_CONTRACT",
                            "channel source hash requires a generic NED contract", path)


def validate_connections(
    plan: EngineIR, nodes: _Nodes, groups: _Groups, inventory: Mapping[str, Any] | None,
    kinds: Mapping[str, str], source_index: _Models,
) -> None:
    verified_generic_channels: dict[str, Mapping[str, Any]] = {}
    # Each source-declared boundary gate has independent inside and outside
    # connection resources. Ordinary module gates have only one side.
    occupied: set[tuple[str, str, int | None, str]] = set()
    links: set[str] = set()
    legacy_ids: set[str] = set()
    for index, link in enumerate(plan.connections):
        path = f"$.relations[{index}]"
        if not ID_RE.fullmatch(link.identity) or link.identity in links:
            raise DocumentError("DUPLICATE_ID", "invalid or repeated connection ID", path)
        links.add(link.identity)
        legacy_id = link.legacy_identity or link.identity
        if legacy_id in legacy_ids:
            raise DocumentError("DUPLICATE_SOURCE_IDENTITY", "duplicate legacy link identity", path)
        legacy_ids.add(legacy_id)
        scope = _connection_scope(link, nodes, groups, path)
        left, right = link.source, link.target
        for endpoint, expected_direction in ((left, "output"), (right, "input")):
            key = _gate_side(endpoint, expected_direction, link, nodes, groups, scope, path)
            if key in occupied:
                raise DocumentError("GATE_ALREADY_CONNECTED", "NED gate side already connected", path)
            occupied.add(key)
        if link.direction == "bidirectional":
            # Source v3 and the physical adapter also validate individual
            # device interfaces; here IR directly rejects mismatched media
            # whenever both endpoints are generated inout group gates.
            left_group, right_group = groups.get(left.node_id), groups.get(right.node_id)
            if (left_group is not None and right_group is not None
                    and left_group.physical_gate_media[left.gate]
                        != right_group.physical_gate_media[right.gate]):
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "compound physical boundary media mismatch", path)
        _validate_channel(link, path, inventory, kinds, source_index, verified_generic_channels)

    # A boundary gate must form a complete path: no ghost/floating gates
    # that quietly connect only on one side of a compound.
    for group in plan.groups:
        for gate in group.scalar_gates or {}:
            for side in ("inside", "outside"):
                if (group.identity, gate, None, side) not in occupied:
                    raise DocumentError("UNBOUND_BOUNDARY_GATE",
                                        "generated compound gate is disconnected on " + side)
