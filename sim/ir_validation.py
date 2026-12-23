"""Final native EngineIR validation separated from its typed data model.

This validates one source-owned NED/INI graph against the pinned model
inventory and physical constraints. It creates no packets or simulation
events. The public EngineIR.validate_engine_ir ingress delegates here.
"""
from __future__ import annotations

import hashlib
import re
import json
from typing import Any, Mapping

from .engine_ir import EngineIR, EngineNode, EngineGroup
from .domain import (
    DocumentError, GATE_RE, ID_RE, MAX_DOCUMENT_DEVICES,
    MAX_DOCUMENT_INTERFACES, MAX_DOCUMENT_LINKS, MAX_DOCUMENT_SETTINGS,
    MODULE_REF_RE, NED_NAME_RE, NED_TYPE_RE, PARAMETER_PATH_RE,
    PARAMETER_RE, PATTERN_RE, UNSAFE_INI_PATH_PARTS,
    validate_ini_value,
)
from .ir_connections import validate_connections
from .render_literals import _canonical_json
from .v3_structure import _kind

_Inventory = Mapping[str, Any]
_Models = dict[str, Mapping[str, Any]]


def _validate_limits(plan: EngineIR) -> None:
    if plan.naming_policy != "canonical-v3":
        raise DocumentError("INVALID_NAMING_POLICY", "unknown versioned NED identity policy")
    if len(plan.nodes) + len(plan.groups) > MAX_DOCUMENT_DEVICES or len(plan.connections) > MAX_DOCUMENT_LINKS:
        raise DocumentError("RESOURCE_LIMIT", "too many physical devices, compound groups or links")
    if len(plan.settings) > MAX_DOCUMENT_SETTINGS:
        raise DocumentError("RESOURCE_LIMIT", "too many INI settings")


def _index_inventory(inventory: _Inventory | None) -> tuple[dict[str, str], _Models]:
    kinds: dict[str, str] = {}
    source_index: dict[str, Mapping[str, Any]] = {}
    if inventory is not None:
        try:
            for entry in inventory["declarations"]:
                name = entry["type"]
                if name in source_index:
                    raise DocumentError("INVALID_INVENTORY",
                                        "duplicate pinned NED declaration: " + name)
                source_index[name] = entry
                kinds[name] = entry["kind"]
            kinds.update((entry["type"], entry["kind"])
                         for entry in inventory.get("productModules", []))
        except (KeyError, TypeError) as error:
            raise DocumentError("INVALID_INVENTORY", "invalid NED declarations inventory") from error
    return kinds, source_index


def _validate_root(plan: EngineIR, inventory: _Inventory | None) -> None:
    if plan.native_root is not None:
        if (plan.nodes or plan.groups or plan.connections
                or any(setting.scope != "native-root-module"
                       for setting in plan.settings)):
            raise DocumentError("ROOT_GRAPH_CONFLICT",
                                "native network root cannot own generated graph or free INI overrides")
        from .native_root_contract import validate_native_root_ir
        validate_native_root_ir(plan.native_root, inventory)


def _validate_groups(plan: EngineIR) -> dict[str, EngineGroup]:
    groups: dict[str, EngineGroup] = {}
    for group in plan.groups:
        if not isinstance(group.identity, str) or not ID_RE.fullmatch(group.identity) or group.identity in groups:
            raise DocumentError("DUPLICATE_ID", "invalid or repeated generated compound group ID")
        groups[group.identity] = group
    for group in plan.groups:
        if group.parent_group is not None and (
                not isinstance(group.parent_group, str) or group.parent_group not in groups):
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
                or any(not isinstance(kind, str) or not kind for kind in media.values())):
            raise DocumentError("INVALID_BOUNDARY_GATE",
                                "each physical inout boundary needs one explicit media family")
        for gate, kind in media.items():
            _kind(kind, "$.groups." + group.identity + ".physicalGateMedia." + gate)
        visited: set[str] = set()
        current: str | None = group.identity
        while current is not None:
            if not isinstance(current, str) or current not in groups:
                raise DocumentError("MISSING_REFERENCE", "compound group parent does not exist")
            if current in visited:
                raise DocumentError("CYCLIC_PARENT", "compound module hierarchy is cyclic")
            visited.add(current)
            if len(visited) > 8:
                raise DocumentError("RESOURCE_LIMIT", "compound nesting exceeds eight levels")
            current = groups[current].parent_group
    return groups


def _validate_node_fields(node: EngineNode, path: str, total_gates: int) -> int:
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
    return total_gates


def _validate_node_contract(
    node: EngineNode, path: str, inventory: _Inventory | None,
    source_index: _Models, verified_generic_models: _Models,
) -> None:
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
        generic_model = validate_generic_model_node_schema(
            node, inventory, path, source_index=source_index,
            _source_verified_model=verified_generic_models.get(node.ned_type),
        )
        verified_generic_models[node.ned_type] = generic_model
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


def _validate_nodes(
    plan: EngineIR, groups: Mapping[str, EngineGroup], inventory: _Inventory | None,
    kinds: Mapping[str, str], source_index: _Models,
) -> dict[str, EngineNode]:
    verified_generic_models: dict[str, Mapping[str, Any]] = {}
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
        total_gates = _validate_node_fields(node, path, total_gates)
        _validate_node_contract(node, path, inventory, source_index, verified_generic_models)
        if node.identity in groups:
            raise DocumentError("DUPLICATE_ID", "compound group ID collides with NED module")
        if node.parent_group is not None and node.parent_group not in groups:
            raise DocumentError("MISSING_REFERENCE", "module parent is not a generated compound group")
        # A functional module need not have gates (e.g. monitoring modules).
        # The execution registry, not the general source document validator,
        # owns the separate restriction on nesting real network.device nodes.
        nodes[node.identity] = node
    return nodes


def _matches_ini_module_pattern(pattern: str, module_path: str) -> bool:
    """Full-string matching for the * / ** subset accepted by PATTERN_RE.

    OMNeT++ dotted-path * excludes dots and ** includes dots. Use a
    bounded dynamic program, not backtracking regexes or approximations
    of other OMNeT++ pattern features that the input schema disallows.
    """
    matches = bytearray(len(module_path) + 1)
    matches[0] = 1
    i = 0
    while i < len(pattern):
        many = pattern.startswith("**", i)
        star = many or pattern[i] == "*"
        following = bytearray(len(module_path) + 1)
        if star:
            for j in range(len(following)):
                following[j] = matches[j] or (j > 0 and following[j - 1]
                                             and (many or module_path[j - 1] != "."))
            i += 2 if many else 1
        else:
            for j in range(1, len(following)):
                following[j] = matches[j - 1] and module_path[j - 1] == pattern[i]
            i += 1
        matches = following
    return bool(matches[-1])


def _check_fixed_ned_override(setting: Any, nodes: Mapping[str, EngineNode],
                              qualified_paths: Mapping[str, str], path: str) -> None:
    """Reject contradictions for every selector match against an authored NED value.

    Only * and ** module selectors admitted by PATTERN_RE are interpreted.
    No unreviewed dynamic submodule parameter is inferred from this check.
    """
    if setting.scope == "module":
        candidates = (nodes[setting.module_id],)
    elif setting.scope == "pattern":
        candidates = (node for node in nodes.values()
                      if setting.path in node.parameters
                      and _matches_ini_module_pattern(
                          setting.pattern, qualified_paths[node.identity]))
    else:
        return
    for node in candidates:
        if setting.path not in node.parameters:
            continue
        fixed = node.parameters[setting.path]
        if (type(fixed) is not type(setting.value)
                or json.dumps(fixed, sort_keys=True, allow_nan=False)
                != json.dumps(setting.value, sort_keys=True, allow_nan=False)):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "INI assignment contradicts a fixed NED node parameter", path,
            )


def _validate_native_root_setting(setting: Any, plan: EngineIR, path: str) -> str:
    if plan.native_root is None or not isinstance(setting.module_id, str):
        raise DocumentError(
            "MISSING_REFERENCE",
            "native-root INI setting requires an explicit native root module path",
            path,
        )
    from .native_root_contract import resolve_native_module_path
    authored_bindings = {
        binding.slot: binding.parameters
        for binding in plan.native_root.module_bindings
    }
    resolve_native_module_path(
        plan.native_root.ned_type, setting.module_id,
        root_parameters=plan.native_root.parameters,
        module_parameters=authored_bindings,
    )
    return setting.module_id


def _validate_pattern_authority(
    setting: Any, index: int, direct_bindings: set[tuple[str | None, str]],
    qualified_paths: Mapping[str, str],
    pattern_bindings: dict[tuple[str, str], tuple[tuple[type, str], int]],
    path: str,
) -> None:
    if setting.scope != "pattern" or setting.pattern == "**":
        return
    signature = type(setting.value), _canonical_json(setting.value)
    for node_id, qualified in qualified_paths.items():
        binding = node_id, setting.path
        if (binding in direct_bindings
                or not _matches_ini_module_pattern(setting.pattern, qualified)):
            continue
        earlier = pattern_bindings.get(binding)
        if earlier is not None and earlier[0] != signature:
            raise DocumentError(
                "AMBIGUOUS_INI_AUTHORITY",
                "overlapping INI patterns assign different values "
                + "to the same source node/parameter (earlier at "
                + f"$.settings[{earlier[1]}])", path,
            )
        pattern_bindings[binding] = signature, index


def _validate_settings(plan: EngineIR, nodes: Mapping[str, EngineNode]) -> None:
    seen_settings: set[tuple[str, str, str]] = set()
    # Restrict overlap claims to actual source-declared node module paths.
    # No names of unbound runtime-created INET submodules are guessed.
    narrow_patterns = [s for s in plan.settings
                       if s.scope == "pattern" and s.pattern != "**"]
    pattern_bindings: dict[tuple[str, str], tuple[tuple[type, str], int]] = {}
    # Validate values before fingerprinting settings to derive resolved NED
    # paths. Malformed JSON-like input must fail as a controlled contract
    # error, never leak TypeError from json.dumps while building the digest.
    for index, setting in enumerate(plan.settings):
        validate_ini_value(setting.value, f"$.settings[{index}].value")
    # Explicit module INI settings are rendered ahead of every pattern,
    # so a pattern cannot change their effective value on that node.
    # Malformed targets/paths are diagnosed below before they can be used as
    # dictionary keys. Do not hash untrusted JSON arrays or objects here.
    direct_bindings = {(s.module_id, s.path) for s in plan.settings
                       if s.scope == "module" and isinstance(s.module_id, str)
                       and isinstance(s.path, str)}
    qualified_paths: dict[str, str] = {}
    if (any(s.scope == "pattern" for s in plan.settings)
            and (any(node.parameters for node in nodes.values())
                 or len(narrow_patterns) > 1)):
        # The generated root is computed from exactly the same canonical
        # EngineIR fingerprint used by the NED renderer.
        digest = hashlib.sha256(_canonical_json(plan.stable_fingerprint())
                                .encode("utf-8")).hexdigest()[:12]
        root = "SimNetwork_" + digest
        qualified_paths = {
            identity: root + "." + name
            for identity, name in plan.resolved_ned_names()[2].items()
        }
    for index, setting in enumerate(plan.settings):
        path = f"$.settings[{index}]"
        if setting.scope == "module":
            if not isinstance(setting.module_id, str) or setting.module_id not in nodes:
                raise DocumentError("MISSING_REFERENCE", "INI module target is missing", path)
            target = setting.module_id
        elif setting.scope == "native-root-module":
            target = _validate_native_root_setting(setting, plan, path)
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
        _validate_pattern_authority(
            setting, index, direct_bindings, qualified_paths,
            pattern_bindings, path,
        )
        _check_fixed_ned_override(setting, nodes, qualified_paths, path)
        if isinstance(setting.value, Mapping) and setting.value.get("type") == "xml":
            for ref in MODULE_REF_RE.findall(setting.value["value"]):
                if ref not in nodes:
                    raise DocumentError("MISSING_REFERENCE", "XML module target is missing", path)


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
    _validate_limits(plan)
    kinds, source_index = _index_inventory(inventory)
    _validate_root(plan, inventory)
    groups = _validate_groups(plan)
    nodes = _validate_nodes(plan, groups, inventory, kinds, source_index)
    validate_connections(plan, nodes, groups, inventory, kinds, source_index)
    _validate_settings(plan, nodes)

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
