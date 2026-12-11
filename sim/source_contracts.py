"""Exact source-oracle value contracts for protocol-neutral adapters.

The source oracle freezes declarations independently from an adapter's
renderer. Values retain Python's exact JSON-compatible types rather than
relying on coercive numeric equality or serialization order.
This layer must not know any concrete protocol family.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import fields, is_dataclass
import json
from typing import Any, Callable, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineNode, EngineConnection, EngineSetting
from .protocol_contracts import GraphBindingContract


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


