"""Pinned, source-verified direct submodule configuration of native NED roots.

No network topology is synthesized here: only explicit NED child slots and
proven literal default types can receive authored, typed configuration.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Mapping

from .domain import DocumentError, NED_TYPE_RE, PARAMETER_RE, validate_ini_value

MAX_NATIVE_CHILDREN = 64
MAX_NATIVE_CHILD_PARAMETERS = 256
MAX_NATIVE_PATH_DEPTH = 4
_PATH = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){0,3}\Z")
_SLOT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_LITERAL_TYPE = re.compile(r'"([A-Za-z_][A-Za-z0-9_]*)"\Z')
_CAPTURE_PARAMETERS = frozenset({"recordpcap", "numpcaprecorders"})


@dataclass(frozen=True)
class NativeRootModuleBinding:
    slot: str
    ned_type: str
    source_contract_sha256: str | None
    parameters: Mapping[str, Any]
    path_source_lineage: tuple[tuple[str, str, str | None], ...] = ()

    def fingerprint(self) -> dict[str, Any]:
        result = {
            "slot": self.slot,
            "nedType": self.ned_type,
            "modelSourceContractSha256": self.source_contract_sha256,
            "parameters": copy.deepcopy(self.parameters),
        }
        if self.path_source_lineage:
            result["pathSourceLineage"] = [
                {"slot": part, "nedType": model, "modelSourceContractSha256": digest}
                for part, model, digest in self.path_source_lineage
            ]
        return result

@dataclass(frozen=True)
class NativeRootApplication:
    """Protocol-neutral typed application claim attached to a native root."""
    identity: str
    kind: str
    kind_version: int
    module_path: str
    data: Mapping[str, Any]

    def fingerprint(self) -> dict[str, Any]:
        return {
            "id": self.identity,
            "kind": self.kind,
            "kindVersion": self.kind_version,
            "modulePath": self.module_path,
            "data": copy.deepcopy(self.data),
        }


@dataclass(frozen=True)
class EngineNativeRoot:
    ned_type: str
    model_contract: str
    source_contract_sha256: str | None
    parameters: Mapping[str, Any]
    module_bindings: tuple[NativeRootModuleBinding, ...] = ()
    applications: tuple[NativeRootApplication, ...] = ()

    def stable_fingerprint(self) -> dict[str, Any]:
        result = {
            "nedType": self.ned_type,
            "modelContract": self.model_contract,
            "modelSourceContractSha256": self.source_contract_sha256,
            "parameters": copy.deepcopy(self.parameters),
        }
        if self.module_bindings:
            result["moduleParameters"] = [
                binding.fingerprint()
                for binding in sorted(self.module_bindings, key=lambda x: x.slot)
            ]
        if self.applications:
            result["applications"] = [
                app.fingerprint() for app in sorted(self.applications, key=lambda x: x.identity)
            ]
        return result


@lru_cache(maxsize=1)
def _catalogue_models() -> dict[str, Mapping[str, Any]]:
    from .ned_source_classification import load_classification
    return {row["type"]: row for row in load_classification()["models"]}


def _resolve_native_slot(models: Mapping[str, Mapping[str, Any]],
                         parent_type: str, slot: str,
                         parent_parameters: Mapping[str, Any],
                         parent_declaration: Mapping[str, Any] | None,
                         ) -> tuple[str, Mapping[str, Any]]:
    """Resolve one NED child without evaluating runtime NED expressions."""
    parent = models.get(parent_type)
    if parent is None or parent.get("kind") not in {"module", "network"}:
        raise DocumentError("UNVERIFIED_ROOT_CHILD",
                            "native module path descends into a non-compound type")
    if not parent.get("sourceLineage"):
        raise DocumentError("UNVERIFIED_ROOT_CHILD",
                            "native module has no source-verified inheritance")
    for ancestor in parent["sourceLineage"]:
        owner = models.get(ancestor["type"])
        if owner is None:
            raise DocumentError("MODEL_SOURCE_DRIFT", "NED root ancestor is absent from the source catalog")
        children = [row for row in owner["direct"]["submodules"] if row["name"] == slot]
        if not children:
            continue
        if len(children) != 1:
            raise DocumentError("AMBIGUOUS_ROOT_CHILD", "duplicate native child declarations")
        child = children[0]
        if child["vectorSizeExpression"] is not None:
            raise DocumentError("UNVERIFIED_ROOT_CHILD",
                                "native child vector size is not source-proven")
        if child["condition"] is not None:
            condition = child["condition"]
            contract = parent["effective"]["parameters"].get(condition)
            if (not isinstance(condition, str) or not _SLOT.fullmatch(condition)
                    or not isinstance(parent_parameters, Mapping)
                    or parent_parameters.get(condition) is not True
                    or contract is None or contract["isPattern"]
                    or contract["type"] != "bool"
                    or (contract["declaredValue"] is not None
                        and not contract["isDefault"])):
                raise DocumentError("UNVERIFIED_ROOT_CHILD",
                                    "conditional child requires an explicit, overridable "
                                    "source-typed true parent boolean")
            # The declaring parent of this module instance may already have
            # fixed that boolean in the NED child-body; an INI assignment must
            # never be mistaken for authority to override a fixed NED value.
            if parent_declaration is not None and any(
                item.get("attributes", {}).get("name") == condition
                for item in parent_declaration.get("parameters", ())
            ):
                raise DocumentError("UNVERIFIED_ROOT_CHILD",
                                    "parent NED instance owns the conditional parameter")
        dependencies = [row for row in owner["submoduleDependencies"]
                        if row["slot"] == slot]
        if len(dependencies) != 1:
            raise DocumentError("UNVERIFIED_ROOT_CHILD", "native child type has no unique source dependency")
        dep = dependencies[0]
        if not dep["dynamic"] and child["type"] is not None:
            resolved = dep["resolvedType"]
            if resolved not in models or models[resolved]["kind"] not in {"module", "simple"}:
                raise DocumentError("UNVERIFIED_ROOT_CHILD", "native static child type is not instantiable")
            return resolved, child
        if (not dep["dynamic"] or child["type"] is not None
                or not child["typenameHasDefault"]):
            raise DocumentError("UNVERIFIED_ROOT_CHILD", "native child has no fixed default type")
        literal = _LITERAL_TYPE.fullmatch(child.get("likeExpression") or "")
        if literal is None:
            raise DocumentError("UNVERIFIED_ROOT_CHILD", "native dynamic type is not a literal default")
        matches = [row for row in models.values()
                   if row["type"].rsplit(".", 1)[-1] == literal.group(1)
                   and row["kind"] in {"module", "simple"}]
        if len(matches) != 1:
            raise DocumentError("AMBIGUOUS_ROOT_CHILD", "default child type is not uniquely resolved")
        candidate = matches[0]
        interface_type = dep["resolvedType"]
        interface = models.get(interface_type)
        if interface is None or interface["kind"] != "moduleinterface":
            raise DocumentError("UNVERIFIED_ROOT_CHILD", "native child interface is not source-bound")
        # A short interface name must identify this exact pinned interface,
        # not merely one of several same-named declarations.
        iface_short = interface_type.rsplit(".", 1)[-1]
        if sum(row["kind"] == "moduleinterface" and
               row["type"].rsplit(".", 1)[-1] == iface_short
               for row in models.values()) != 1:
            raise DocumentError("AMBIGUOUS_ROOT_CHILD", "native child interface is ambiguous")
        implements = [
            declared
            for source in candidate["sourceLineage"]
            for declared in models[source["type"]]["direct"]["implements"]
        ]
        if not any(item == interface_type or item == iface_short for item in implements):
            raise DocumentError("UNVERIFIED_ROOT_CHILD", "literal child does not implement native interface")
        return candidate["type"], child
    raise DocumentError("UNKNOWN_ROOT_CHILD", "native NED module does not declare this child")


def resolve_native_module_path(
    root_type: str, path: str, *,
    root_parameters: Mapping[str, Any] | None = None,
    module_parameters: Mapping[str, Mapping[str, Any]] | None = None,
) -> tuple[str, ...]:
    """Resolve bounded source-bound scalar slots; conditional booleans are explicit."""
    if not isinstance(path, str) or not _PATH.fullmatch(path):
        raise DocumentError("INVALID_ROOT_CHILD",
                            "native module path must contain 1-4 scalar NED slots")
    models = _catalogue_models()
    root = models.get(root_type)
    if root is None or root.get("kind") != "network":
        raise DocumentError("INVALID_ROOT_TYPE", "native root is not a pinned NED network")
    current = root_type
    result = []
    previous_declaration = None
    parent_path = ""
    for part in path.split("."):
        values = (root_parameters if not parent_path else
                  (module_parameters or {}).get(parent_path, {})) or {}
        current, previous_declaration = _resolve_native_slot(
            models, current, part, values, previous_declaration)
        result.append(current)
        parent_path = part if not parent_path else parent_path + "." + part
    return tuple(result)


def resolve_native_direct_child(root_type: str, slot: str) -> str:
    """Compatibility API restricted to one direct child, never a path."""
    if not isinstance(slot, str) or not _SLOT.fullmatch(slot):
        raise DocumentError("INVALID_ROOT_CHILD", "native root child must be a scalar NED name")
    return resolve_native_module_path(root_type, slot)[0]


def native_root_from_graph(
    simulation: Mapping[str, Any], source_hashes: Mapping[str, str],
) -> EngineNativeRoot | None:
    root = simulation.get("nativeRoot")
    if root is None:
        return None
    authored = root.get("moduleParameters", {})
    if not isinstance(authored, Mapping) or len(authored) > MAX_NATIVE_CHILDREN:
        raise DocumentError("INVALID_ROOT_CHILD", "invalid native root child configuration")
    bindings = []
    for slot, parameters in sorted(authored.items()):
        path_types = resolve_native_module_path(
            root["nedType"], slot, root_parameters=root.get("parameters", {}),
            module_parameters=authored,
        )
        model_type = path_types[-1]
        steps = tuple(
            (part, resolved, source_hashes.get(resolved))
            for part, resolved in zip(slot.split("."), path_types)
        ) if len(path_types) > 1 else ()
        bindings.append(NativeRootModuleBinding(
            slot, model_type, source_hashes.get(model_type),
            copy.deepcopy(parameters), steps,
        ))
    applications = tuple(NativeRootApplication(
        app["id"], app["kind"], app["kindVersion"], app["modulePath"],
        copy.deepcopy(app["data"]),
    ) for app in root.get("applications", ()))
    return EngineNativeRoot(
        root["nedType"], root["modelContract"],
        source_hashes.get(root["nedType"]),
        copy.deepcopy(root.get("parameters", {})), tuple(bindings), applications,
    )


def validate_native_root_ir(root: EngineNativeRoot, inventory: Mapping[str, Any] | None) -> None:
    """Validate all emitted NED parameter targets against pinned source."""
    from .ned_source_classification import (
        CONTRACT_ID, MAX_MODEL_PARAMETERS, _validate_generic_parameters,
        get_generic_model_contract,
    )
    if not isinstance(root.ned_type, str) or not NED_TYPE_RE.fullmatch(root.ned_type):
        raise DocumentError("INVALID_ROOT_TYPE", "invalid native network type")
    if root.model_contract != CONTRACT_ID:
        raise DocumentError("INVALID_MODEL_CONTRACT", "native root model contract mismatch")
    if not isinstance(root.parameters, Mapping) or len(root.parameters) > MAX_MODEL_PARAMETERS:
        raise DocumentError("INVALID_PARAMETER", "native root parameters must be bounded")
    for key, value in root.parameters.items():
        _validate_direct_parameter(key, value)
    if inventory is not None:
        model = get_generic_model_contract(root.ned_type, inventory)
        if model["kind"] != "network":
            raise DocumentError("INVALID_ROOT_TYPE", "native root must be a network")
        if root.source_contract_sha256 != model["genericSourceContractSha256"]:
            raise DocumentError("MODEL_SOURCE_DRIFT", "native network source lineage changed")
        _validate_generic_parameters(model, root.parameters)
    if len(root.module_bindings) > MAX_NATIVE_CHILDREN:
        raise DocumentError("RESOURCE_LIMIT", "too many native root child bindings")
    previous = set()
    authored_bindings = {binding.slot: binding.parameters
                        for binding in root.module_bindings}
    if len(authored_bindings) != len(root.module_bindings):
        raise DocumentError("DUPLICATE_ROOT_CHILD",
                            "duplicate native root module path")
    for binding in root.module_bindings:
        if binding.slot in previous:
            raise DocumentError("DUPLICATE_ROOT_CHILD", "native root child bound more than once")
        previous.add(binding.slot)
        path_types = resolve_native_module_path(
            root.ned_type, binding.slot, root_parameters=root.parameters,
            module_parameters=authored_bindings,
        )
        expected = path_types[-1]
        if expected != binding.ned_type:
            raise DocumentError("MODEL_SOURCE_DRIFT", "native child default model changed")
        recorded = tuple((part, model) for part, model, _digest
                         in binding.path_source_lineage)
        expected_steps = tuple(zip(binding.slot.split("."), path_types))
        if len(path_types) > 1:
            if recorded != expected_steps:
                raise DocumentError("MODEL_SOURCE_DRIFT",
                                    "native module path lineage changed")
            if inventory is not None:
                for _part, model_type, digest in binding.path_source_lineage:
                    model = get_generic_model_contract(model_type, inventory)
                    if digest != model["genericSourceContractSha256"]:
                        raise DocumentError("MODEL_SOURCE_DRIFT",
                                            "native module path source hash changed")
        elif binding.path_source_lineage:
            raise DocumentError("MODEL_SOURCE_DRIFT",
                                "direct native child cannot claim nested lineage")
        if (not isinstance(binding.parameters, Mapping) or
                len(binding.parameters) > MAX_NATIVE_CHILD_PARAMETERS):
            raise DocumentError("INVALID_PARAMETER", "native child parameters must be bounded")
        for key, value in binding.parameters.items():
            _validate_direct_parameter(key, value)
        if inventory is not None:
            model = get_generic_model_contract(expected, inventory)
            if binding.source_contract_sha256 != model["genericSourceContractSha256"]:
                raise DocumentError("MODEL_SOURCE_DRIFT", "native child source lineage changed")
            _validate_generic_parameters(model, binding.parameters)
    if type(root.applications) is not tuple or len(root.applications) > MAX_NATIVE_CHILDREN:
        raise DocumentError("INVALID_ROOT_APPLICATION", "native root applications must be immutable")
    from .v3_structure import _id, _kind
    from .json_contract import check_json_complexity
    application_ids: set[str] = set()
    for application in root.applications:
        if (not isinstance(application, NativeRootApplication)
                or type(application.kind_version) is not int
                or not 1 <= application.kind_version <= 65535
                or not isinstance(application.data, Mapping)
                or len(application.data) > 256):
            raise DocumentError("INVALID_ROOT_APPLICATION", "malformed native root application")
        _id(application.identity, "$.simulation.nativeRoot.applications.id")
        _kind(application.kind, "$.simulation.nativeRoot.applications.kind")
        try:
            check_json_complexity(application.data)
        except ValueError as error:
            raise DocumentError("INVALID_ROOT_APPLICATION",
                                "native root application data is not bounded JSON") from error
        if application.identity in application_ids:
            raise DocumentError("DUPLICATE_ID", "duplicate native root application identity")
        application_ids.add(application.identity)
        resolve_native_module_path(
            root.ned_type, application.module_path,
            root_parameters=root.parameters, module_parameters=authored_bindings,
        )


def _validate_direct_parameter(key: Any, value: Any) -> None:
    if not isinstance(key, str) or not PARAMETER_RE.fullmatch(key):
        raise DocumentError("INVALID_NED_PARAMETER", "invalid direct NED parameter name")
    if key.casefold() in _CAPTURE_PARAMETERS:
        raise DocumentError(
            "UNSAFE_NATIVE_ROOT_PARAMETER", "native capture parameters are runner-owned")
    validate_ini_value(value, "$.simulation.nativeRoot.moduleParameters")
