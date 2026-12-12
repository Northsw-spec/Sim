"""Document-level ownership and field checks for a native network root."""
from __future__ import annotations

from typing import Any, Mapping

from .domain import NED_TYPE_RE, PARAMETER_RE, validate_ini_value
from .v3_structure import _error, _mapping, _shape


def validate_root_document(
    raw_root: Any, doc: Mapping[str, Any], inventory: Mapping[str, Any] | None,
) -> None:
    root = _mapping(raw_root, "$.simulation.nativeRoot")
    _shape(root, {"nedType", "modelContract"}, {"parameters", "moduleParameters", "icmpProbe", "icmpProbes"},
           "$.simulation.nativeRoot")
    from .ned_source_classification import (
        CONTRACT_ID, MAX_MODEL_PARAMETERS, _validate_generic_parameters,
        get_generic_model_contract,
    )
    if root["modelContract"] != CONTRACT_ID:
        _error("INVALID_MODEL_CONTRACT", "unknown pinned native root contract",
               "$.simulation.nativeRoot.modelContract")
    name = root["nedType"]
    if not isinstance(name, str) or not NED_TYPE_RE.fullmatch(name):
        _error("INVALID_ROOT_TYPE", "native root needs a qualified NED type",
               "$.simulation.nativeRoot.nedType")
    params = _mapping(root.get("parameters", {}), "$.simulation.nativeRoot.parameters")
    if len(params) > MAX_MODEL_PARAMETERS:
        _error("RESOURCE_LIMIT", "too many native root parameters")
    for key, value in params.items():
        if not isinstance(key, str) or not PARAMETER_RE.fullmatch(key):
            _error("INVALID_NED_PARAMETER", "native root parameter name is invalid")
        validate_ini_value(value, "$.simulation.nativeRoot.parameters." + key)
    # Submodule configuration is strictly source-owned. No path,
    # vector element or conditional child is inferred from a UI position.
    from .native_root_contract import (
        MAX_NATIVE_CHILDREN, MAX_NATIVE_CHILD_PARAMETERS, _PATH,
    )
    children = _mapping(root.get("moduleParameters", {}),
                        "$.simulation.nativeRoot.moduleParameters")
    if len(children) > MAX_NATIVE_CHILDREN:
        _error("RESOURCE_LIMIT", "too many native root submodules")
    for slot, raw in children.items():
        if not isinstance(slot, str) or not _PATH.fullmatch(slot):
            _error("INVALID_ROOT_CHILD",
                   "native module path must contain 1-4 scalar NED slots")
        child_params = _mapping(
            raw, "$.simulation.nativeRoot.moduleParameters." + slot)
        if len(child_params) > MAX_NATIVE_CHILD_PARAMETERS:
            _error("RESOURCE_LIMIT", "too many native submodule parameters")
        for key, value in child_params.items():
            if not isinstance(key, str) or not PARAMETER_RE.fullmatch(key):
                _error("INVALID_NED_PARAMETER", "native submodule parameter name is invalid")
            validate_ini_value(value, "$.simulation.nativeRoot.moduleParameters." + slot)
    if "icmpProbe" in root and "icmpProbes" in root:
        _error("DUPLICATE_SEMANTIC_AUTHORITY", "only one native ICMP contract may own the host apps")
    if "icmpProbe" in root:
        from .native_root_contract import validate_native_icmp_probe
        validate_native_icmp_probe(name, root["icmpProbe"], children)
    if "icmpProbes" in root:
        from .native_root_contract import validate_native_icmp_probes
        validate_native_icmp_probes(name, root["icmpProbes"], children)
    # Native NED already owns the complete internal hierarchy. Mixing
    # source-authored graph elements or free-form INI would invent an
    # unsupported attachment/ownership mechanism.
    if doc["elements"] or doc["relations"] or doc["facts"]:
        _error("ROOT_GRAPH_CONFLICT",
               "native root cannot be combined with generated graph resources")
    if doc["inetOverrides"]["settings"]:
        _error("UNOWNED_MODEL_OVERRIDE",
               "native root accepts typed parameters, not unrestricted INI overrides")
    if inventory is not None:
        model = get_generic_model_contract(name, inventory)
        if model["kind"] != "network":
            _error("INVALID_ROOT_TYPE", "native root must be a NED network declaration")
        _validate_generic_parameters(model, params)
