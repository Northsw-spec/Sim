"""Final native EngineIR validation separated from its typed data model.

This validates one source-owned NED/INI graph against the pinned model
inventory and physical constraints. It creates no packets or simulation
events. The public EngineIR.validate_engine_ir ingress delegates here.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from .engine_ir import EngineIR, EngineNode, EngineGroup


def validate_engine_ir(
    plan: EngineIR,
    inventory: Mapping[str, Any] | None = None,
    *,
    enforce_gate_size_authority: bool = True,
) -> EngineIR:
    """Validate physical NED/INI contracts without projecting through schema v1.

    Both the v3 graph ingress and the final post-adapter IR pass this gate.
    This checks syntax, inventory types, connectivity, scoped overrides, safety
    and resource bounds. It is not a declaration of protocol engine support.
    """
    import re
    from .domain import (
        DocumentError, GATE_RE, ID_RE, MAX_DOCUMENT_DEVICES,
        MAX_DOCUMENT_INTERFACES, MAX_DOCUMENT_LINKS, MAX_DOCUMENT_SETTINGS,
        MODULE_REF_RE, NED_NAME_RE, NED_TYPE_RE, PARAMETER_PATH_RE,
        PARAMETER_RE, PATTERN_RE, UNSAFE_INI_PATH_PARTS,
        _scalar, validate_ini_value,
    )

    if plan.naming_policy not in {"legacy-ordered-v1", "canonical-v3"}:
        raise DocumentError("INVALID_NAMING_POLICY", "unknown versioned NED identity policy")
    if len(plan.nodes) + len(plan.groups) > MAX_DOCUMENT_DEVICES or len(plan.connections) > MAX_DOCUMENT_LINKS:
        raise DocumentError("RESOURCE_LIMIT", "too many physical devices, compound groups or links")
    if len(plan.settings) > MAX_DOCUMENT_SETTINGS:
        raise DocumentError("RESOURCE_LIMIT", "too many INI settings")
    kinds: dict[str, str] = {}
    if inventory is not None:
        try:
            kinds.update((entry["type"], entry["kind"]) for entry in inventory["declarations"])
            kinds.update((entry["type"], entry["kind"]) for entry in inventory.get("productModules", []))
        except (KeyError, TypeError) as error:
            raise DocumentError("INVALID_INVENTORY", "invalid NED declarations inventory") from error

    if plan.native_root is not None:
        root = plan.native_root
        if plan.nodes or plan.groups or plan.connections or plan.settings:
            raise DocumentError("ROOT_GRAPH_CONFLICT",
                                "native network root cannot own generated graph or INI overrides")
        if (not isinstance(root.ned_type, str)
                or not NED_TYPE_RE.fullmatch(root.ned_type)):
            raise DocumentError("INVALID_ROOT_TYPE", "native root NED name is invalid")
        from .ned_source_classification import (
            CONTRACT_ID, get_generic_model_contract, _validate_generic_parameters,
        )
        if root.model_contract != CONTRACT_ID:
            raise DocumentError("INVALID_MODEL_CONTRACT", "native root contract ID is invalid")
        if not isinstance(root.parameters, Mapping):
            raise DocumentError("INVALID_PARAMETER", "native root parameters must be a mapping")
        # No root-level capture controls may bypass runner-owned output policy.
        for key, value in root.parameters.items():
            if (not isinstance(key, str) or not PARAMETER_RE.fullmatch(key)):
                raise DocumentError("INVALID_NED_PARAMETER", "invalid native root parameter name")
            if key.casefold() in {"recordpcap", "numpcaprecorders"}:
                raise DocumentError("UNSAFE_NATIVE_ROOT_PARAMETER",
                                    "packet recording is controlled exclusively by the runner")
            validate_ini_value(value, "$.simulation.nativeRoot.parameters." + key)
        if inventory is not None:
            model = get_generic_model_contract(root.ned_type, inventory)
            if model["kind"] != "network":
                raise DocumentError("INVALID_ROOT_TYPE", "native root requires a NED network type")
            if root.source_contract_sha256 != model["genericSourceContractSha256"]:
                raise DocumentError("MODEL_SOURCE_DRIFT", "native root source lineage has changed")
            _validate_generic_parameters(model, root.parameters)

    groups: dict[str, EngineGroup] = {}
    for group in plan.groups:
        if not isinstance(group.identity, str) or not ID_RE.fullmatch(group.identity) or group.identity in groups:
            raise DocumentError("DUPLICATE_ID", "invalid or repeated generated compound group ID")
        groups[group.identity] = group
    for group in plan.groups:
        if group.parent_group is not None and group.parent_group not in groups:
            raise DocumentError("MISSING_REFERENCE", "compound group parent does not exist")
        if group.scalar_gates is not None:
            if not isinstance(group.scalar_gates, Mapping):
                raise DocumentError("INVALID_BOUNDARY_GATE", "group gates must be a mapping")
            for gate, direction in group.scalar_gates.items():
                if (not isinstance(gate, str) or not GATE_RE.fullmatch(gate)
                        or direction not in {"input", "output", "inout"}):
                    raise DocumentError("INVALID_BOUNDARY_GATE",
                                        "only explicit scalar input/output/inout group gates are supported")
        if group.physical_gate_media is not None and not isinstance(group.physical_gate_media, Mapping):
            raise DocumentError("INVALID_BOUNDARY_GATE", "physical boundary media must be a mapping")
        media = group.physical_gate_media or {}
        if (set(media) != {gate for gate, direction in (group.scalar_gates or {}).items()
                           if direction == "inout"}
                or any(kind not in {"network.ethernet", "network.ppp"}
                       for kind in media.values())):
            raise DocumentError("INVALID_BOUNDARY_GATE",
                                "each physical inout boundary needs one verified media family")
        visited: set[str] = set()
        current: str | None = group.identity
        while current is not None:
            if current in visited:
                raise DocumentError("CYCLIC_PARENT", "compound module hierarchy is cyclic")
            visited.add(current)
            if len(visited) > 8:
                raise DocumentError("RESOURCE_LIMIT", "compound nesting exceeds eight levels")
            current = groups[current].parent_group
    nodes: dict[str, EngineNode] = {}
    # OMNeT++ resolves both generated compound instances and functional /
    # physical modules in ONE local namespace per containing NED compound.
    # Check the final projected names, not merely explicit nedName fields:
    # an explicit name can shadow an automatically hashed module or group.
    names: set[tuple[str | None, str]] = set()
    for group in plan.groups:
        projected = "g_" + hashlib.sha256(
            group.identity.encode("utf-8")).hexdigest()[:12]
        scoped_name = (group.parent_group, projected)
        if scoped_name in names:
            raise DocumentError(
                "DUPLICATE_NED_NAME",
                "generated group instances collide within one NED scope")
        names.add(scoped_name)
    total_gates = sum(len(group.scalar_gates or {}) for group in plan.groups)
    if total_gates > MAX_DOCUMENT_INTERFACES:
        raise DocumentError("RESOURCE_LIMIT", "generated compound gate budget exceeded")
    for index, node in enumerate(plan.nodes):
        path = f"$.elements[{index}]"
        if not ID_RE.fullmatch(node.identity) or node.identity in nodes:
            raise DocumentError("DUPLICATE_ID", "invalid or repeated physical device ID", path)
        if not isinstance(node.ned_type, str) or not NED_TYPE_RE.fullmatch(node.ned_type):
            raise DocumentError("INVALID_NED_TYPE", "invalid fully qualified NED module type", path)
        if inventory is not None:
            if node.ned_type not in kinds:
                raise DocumentError("UNSUPPORTED_MODEL", "physical model is absent from INET inventory", path)
            if kinds[node.ned_type] not in {"module", "network", "simple"}:
                raise DocumentError("INVALID_MODULE_TYPE", "NED declaration is not instantiable", path)
        if node.ned_name is not None and (
                not isinstance(node.ned_name, str)
                or not NED_NAME_RE.fullmatch(node.ned_name)):
            raise DocumentError("INVALID_NED_NAME", "invalid bound module name", path)
        projected = node.ned_name or (
            "m_" + hashlib.sha256(node.identity.encode("utf-8")).hexdigest()[:12])
        scoped_name = (node.parent_group, projected)
        if scoped_name in names:
            raise DocumentError(
                "DUPLICATE_NED_NAME",
                "module or group projection name collides within one NED scope",
                path)
        names.add(scoped_name)
        if not isinstance(node.gate_sizes, Mapping):
            raise DocumentError("INVALID_GATE", "gateSizes must be a mapping", path)
        for gate, size in node.gate_sizes.items():
            if not isinstance(gate, str) or not GATE_RE.fullmatch(gate):
                raise DocumentError("INVALID_GATE", "invalid NED gate name", path)
            if type(size) is not int or size < 0:
                # A declared zero-sized NED gate vector is valid: no physical
                # interface exists at index 0, and any attempted connection to
                # it still fails the GATE_OUT_OF_RANGE check below.
                raise DocumentError("INVALID_GATE_SIZE", "gate size must be nonnegative", path)
            total_gates += size
            if total_gates > MAX_DOCUMENT_INTERFACES:
                raise DocumentError("RESOURCE_LIMIT", "physical gate budget exceeded", path)
        # The annotation is a *declared NED placement input*, not proof
        # of a distance, a wireless link or an INET mobility interpretation.
        # Reject NaN/floats/bools/negative and unbounded coordinates so NED
        # cannot receive arbitrary injected @display fragments.
        if node.ned_position is not None and (
            type(node.ned_position) is not tuple
            or len(node.ned_position) != 2
            or any(type(value) is not int or not (0 <= value <= 100000)
                   for value in node.ned_position)
        ):
            raise DocumentError("INVALID_NED_POSITION",
                                "explicit NED position requires two bounded integer coordinates", path)
        if not isinstance(node.parameters, Mapping):
            raise DocumentError("INVALID_PARAMETER", "NED parameters must be an object", path)
        for param, value in node.parameters.items():
            if not isinstance(param, str) or not PARAMETER_RE.fullmatch(param):
                raise DocumentError("INVALID_PARAMETER", "invalid NED parameter", path)
            # Typed physical quantities belong to the same explicit literal
            # grammar already used for INI settings. The NED renderer emits
            # 100Mbps/1ms unquoted; an ordinary string would be invalid.
            validate_ini_value(value, path + ".parameters." + param)
        if node.scalar_gates is not None:
            if not isinstance(node.scalar_gates, Mapping):
                raise DocumentError("INVALID_GATE", "scalar gates must be a mapping", path)
            for gate, direction in node.scalar_gates.items():
                if (not isinstance(gate, str) or not GATE_RE.fullmatch(gate)
                        or direction not in {"input", "output"}):
                    raise DocumentError("INVALID_GATE", "invalid functional NED gate/direction", path)
        # A final post-adapter NED gate contract is required as well:
        # source-authored nodes were checked by physical_bindings, but an
        # adapter also creates/changes EngineIR nodes. Guard their port
        # shape here before emitting a source NED gate size or connection.
        # Generic model-contract nodes use their exact source-hash-bound AST
        # schema; ordinary adapter nodes retain the narrower reviewed gate
        # contract and independent media/behavior checks.
        generic_model = None
        if node.model_contract is not None:
            if inventory is None:
                raise DocumentError("INVALID_MODEL_CONTRACT",
                                    "generic NED model contract requires the pinned inventory", path)
            from .ned_source_classification import validate_generic_model_node_schema
            generic_model = validate_generic_model_node_schema(node, inventory, path)
        if (generic_model is None and inventory is not None
                and inventory.get("inet", {}).get("version") == "4.7.0"):
            from .reviewed_ned_gate_shapes import require_reviewed_ned_gate_shape
            for gate in node.gate_sizes:
                require_reviewed_ned_gate_shape(
                    node.ned_type, gate,
                    (node.scalar_gates or {}).get(gate, "inout"),
                    indexed=True,
                )
            for gate, direction in (node.scalar_gates or {}).items():
                if gate not in node.gate_sizes:
                    require_reviewed_ned_gate_shape(
                        node.ned_type, gate, direction, indexed=False,
                    )
        if node.identity in groups:
            raise DocumentError("DUPLICATE_ID", "compound group ID collides with NED module")
        if node.parent_group is not None and node.parent_group not in groups:
            raise DocumentError("MISSING_REFERENCE", "module parent is not a generated compound group")
        # A functional module need not have gates (e.g. monitoring modules).
        # The execution registry, not the general source document validator,
        # owns the separate restriction on nesting real network.device nodes.
        nodes[node.identity] = node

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
        for endpoint, expected_direction in ((left, "output"), (right, "input")):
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
            if key in occupied:
                raise DocumentError("GATE_ALREADY_CONNECTED", "NED gate side already connected", path)
            occupied.add(key)
        if link.direction == "bidirectional" and group_endpoint:
            # Source v3 and the physical adapter also validate individual
            # device interfaces; here IR directly rejects mismatched media
            # whenever both endpoints are generated inout group gates.
            left_group, right_group = groups.get(left.node_id), groups.get(right.node_id)
            if (left_group is not None and right_group is not None
                    and left_group.physical_gate_media[left.gate]
                        != right_group.physical_gate_media[right.gate]):
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "compound physical boundary media mismatch", path)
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
            validate_generic_channel_connection(link, inventory, path)
        elif link.channel_source_contract_sha256 is not None:
            raise DocumentError("INVALID_CHANNEL_CONTRACT",
                                "channel source hash requires a generic NED contract", path)

    # A boundary gate must form a complete path: no ghost/floating gates
    # that quietly connect only on one side of a compound.
    for group in plan.groups:
        for gate in group.scalar_gates or {}:
            for side in ("inside", "outside"):
                if (group.identity, gate, None, side) not in occupied:
                    raise DocumentError("UNBOUND_BOUNDARY_GATE",
                                        "generated compound gate is disconnected on " + side)
    seen_settings: set[tuple[str, str, str]] = set()
    for index, setting in enumerate(plan.settings):
        path = f"$.settings[{index}]"
        if setting.scope == "module":
            if not isinstance(setting.module_id, str) or setting.module_id not in nodes:
                raise DocumentError("MISSING_REFERENCE", "INI module target is missing", path)
            target = setting.module_id
        elif setting.scope == "pattern":
            target = setting.pattern
            if not isinstance(target, str) or not PATTERN_RE.fullmatch(target):
                raise DocumentError("INVALID_PATTERN", "invalid INI pattern", path)
        elif setting.scope == "global":
            target = ""
        else:
            raise DocumentError("UNSUPPORTED_SCOPE", "invalid INI setting scope", path)
        if not isinstance(setting.path, str) or not PARAMETER_PATH_RE.fullmatch(setting.path):
            raise DocumentError("INVALID_PARAMETER_PATH", "invalid INI option path", path)
        parts = {piece.casefold() for piece in re.split(r"[.\[\]]", setting.path) if piece}
        if setting.scope == "global" and parts & UNSAFE_INI_PATH_PARTS:
            raise DocumentError("UNSAFE_INI_SETTING", "application-owned INI option cannot be set", path)
        key = setting.scope, target, setting.path
        if key in seen_settings:
            raise DocumentError("DUPLICATE_SETTING", "INI setting is defined more than once", path)
        seen_settings.add(key)
        validate_ini_value(setting.value, path + ".value")
        # A *conflicting* direct module assignment is verifiably ineffective:
        # a non-default NED assignment is fixed before INI resolution.
        # Existing pinned IPv4 fixtures intentionally write an identical
        # addStaticRoutes=false value in both channels; do not break those
        # working source documents or mistake agreement for a contradiction.
        # Compare JSON encodings AND leaf type: Python considers True == 1.
        # Only exact per-module root paths are checked. Matching arbitrary
        # OMNeT++ wildcard selectors here would overreach without a pinned
        # engine pattern resolver; that needs separate native evidence.
        if (setting.scope == "module"
                and setting.path in nodes[setting.module_id].parameters):
            fixed = nodes[setting.module_id].parameters[setting.path]
            if (type(fixed) is not type(setting.value)
                    or json.dumps(fixed, sort_keys=True, allow_nan=False)
                    != json.dumps(setting.value, sort_keys=True, allow_nan=False)):
                raise DocumentError(
                    "DUPLICATE_SEMANTIC_AUTHORITY",
                    "INI assignment contradicts a fixed NED node parameter",
                    path,
                )
        if isinstance(setting.value, Mapping) and setting.value.get("type") == "xml":
            for ref in MODULE_REF_RE.findall(setting.value["value"]):
                if ref not in nodes:
                    raise DocumentError("MISSING_REFERENCE", "XML module target is missing", path)

    # v3 document SAVE validates the physical source structure but must
    # preserve user-authored contradictory execution authority as document
    # facts. The final IR after all adapters (and legacy compiler ingress)
    # MUST enforce it. This switch cannot grant new protocol/model support;
    # all other structural validations above are unconditional.
    if enforce_gate_size_authority:
        from .gate_size_authority import validate_authored_gate_size_authorities
        validate_authored_gate_size_authorities(
            plan.nodes, plan.settings,
            inventory.get("inet", {}).get("version") if inventory is not None else None,
        )
    return plan
