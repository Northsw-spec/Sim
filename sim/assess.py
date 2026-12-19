"""Versioned, deterministic assertion contract for OMNeT++ scalar observations.

No network behavior is inferred here: only explicitly requested observables
are compared with raw values produced by the engine.
"""
from __future__ import annotations

import math
import re
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping

OPERATORS = frozenset({"=", "!=", "<", "<=", ">", ">="})
SUFFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\[\d+\])?(?:\.[A-Za-z_][A-Za-z0-9_]*(?:\[\d+\])?)*$")
MAX_ASSERTIONS = 200
MAX_LOG_FRAGMENTS = 20


def validate_expectations(data: Any) -> dict[str, Any]:
    """Fail closed on unknown fields, malformed assertions and invalid values."""
    if not isinstance(data, dict) or set(data) - {"schemaVersion", "assertions", "logContains"}:
        raise ValueError("expectations must be a supported object with no unknown fields")
    if (type(data.get("schemaVersion")) is not int
            or data["schemaVersion"] != 1
            or not isinstance(data.get("assertions"), list)):
        raise ValueError("expectations require schemaVersion 1 and an assertions list")
    assertions = data["assertions"]
    if len(assertions) > MAX_ASSERTIONS:
        raise ValueError("too many scalar assertions")
    for index, item in enumerate(assertions):
        if not isinstance(item, dict):
            raise ValueError(f"assertion {index} must be an object")
        required = {"moduleId", "scalar", "operator", "value"}
        if not required.issubset(item) or set(item) - (required | {"moduleSuffix"}):
            raise ValueError(f"assertion {index} has missing or unknown fields")
        if not isinstance(item["moduleId"], str) or not item["moduleId"] or len(item["moduleId"]) > 128:
            raise ValueError(f"assertion {index} has invalid moduleId")
        suffix = item.get("moduleSuffix", "")
        if not isinstance(suffix, str) or suffix and not SUFFIX_RE.fullmatch(suffix):
            raise ValueError(f"assertion {index} has invalid moduleSuffix")
        if not isinstance(item["scalar"], str) or not (1 <= len(item["scalar"]) <= 256):
            raise ValueError(f"assertion {index} has invalid scalar name")
        if not isinstance(item["operator"], str) or item["operator"] not in OPERATORS:
            raise ValueError(f"assertion {index} has unsupported operator")
        value = item["value"]
        if not isinstance(value, (str, int, float, bool)) or isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"assertion {index} has invalid expected value")
        if isinstance(value, str) and len(value) > 1024:
            raise ValueError(f"assertion {index} has excessively long expected value")
        if item["operator"] not in {"=", "!="}:
            try:
                bound = Decimal(str(value))
            except (InvalidOperation, ValueError) as error:
                raise ValueError(f"assertion {index} requires a numeric bound") from error
            if not bound.is_finite():
                raise ValueError(f"assertion {index} requires a finite bound")
    fragments = data.get("logContains", [])
    if not isinstance(fragments, list) or len(fragments) > MAX_LOG_FRAGMENTS:
        raise ValueError("logContains must be a bounded list")
    if any(not isinstance(fragment, str) or not fragment or len(fragment) > 1000 for fragment in fragments):
        raise ValueError("logContains must contain bounded non-empty strings")
    return data


def _compare(actual: str, operator: str, expected: Any) -> bool:
    if operator not in OPERATORS:
        raise ValueError("unsupported scalar comparison operator")
    if operator in {"=", "!="}:
        if type(expected) in {int, float}:
            try:
                left, right = Decimal(actual), Decimal(str(expected))
                # Reject NaN, infinity and malformed numbers even for "!=":
                # they are not valid counterexamples proving a network invariant.
                if not left.is_finite() or not right.is_finite():
                    return False
                equal = left == right
            except (InvalidOperation, ValueError):
                return False
        else:
            equal = actual == str(expected)
        return equal if operator == "=" else not equal
    try:
        left, right = Decimal(actual), Decimal(str(expected))
        if not left.is_finite() or not right.is_finite():
            return False
        return {"<": lambda: left < right, "<=": lambda: left <= right,
                ">": lambda: left > right, ">=": lambda: left >= right}[operator]()
    except (InvalidOperation, ValueError):
        return False


def evaluate_assertions(
    expectations: Mapping[str, Any],
    module_names: Mapping[str, str],
    scalars: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Evaluate scalar requirements once per evidence set, never accepting duplicates.

    The native .sca result can contain thousands of scalars. Index only the
    explicitly requested (complete module suffix, scalar name) pairs, so a
    broad rubric does not rescan all raw scalars for each requirement.
    The keys preserve the original endswith(".<module>") semantics exactly.
    """
    validate_expectations(expectations)
    requirements = []
    counts: dict[tuple[str, str], int] = {}
    unique: dict[tuple[str, str], dict[str, Any]] = {}
    suffix_lengths: dict[str, set[int]] = {}
    for index, assertion in enumerate(expectations["assertions"]):
        module_id = assertion["moduleId"]
        if module_id not in module_names:
            raise ValueError(f"assertion {index} references unknown module {module_id!r}")
        suffix = assertion.get("moduleSuffix", "")
        module_name = "." + module_names[module_id] + ("." + suffix if suffix else "")
        target = (module_name, assertion["scalar"])
        requirements.append((assertion, target))
        counts[target] = 0
        suffix_lengths.setdefault(target[1], set()).add(len(module_name))

    # Search only requested scalar names and exact suffix lengths. The
    # leading dot in each target preserves the module boundary. Retain one
    # observation per unambiguous key, even for millions of duplicate rows.
    if counts:
        for item in scalars:
            scalar = item["name"]
            for length in suffix_lengths.get(scalar, ()):
                module = item["module"]
                if len(module) < length:
                    continue
                key = (module[-length:], scalar)
                if key in counts:
                    counts[key] += 1
                    if counts[key] == 1:
                        unique[key] = item
                    else:
                        unique.pop(key, None)

    results: list[dict[str, Any]] = []
    for assertion, target in requirements:
        match = unique.get(target)
        actual = match["rawValue"] if match is not None else None
        results.append({
            "moduleId": assertion["moduleId"],
            "moduleSuffix": assertion.get("moduleSuffix", ""),
            "scalar": assertion["scalar"],
            "operator": assertion["operator"],
            "expected": assertion["value"],
            "actual": actual,
            "matches": counts[target],
            "sourceLine": match["line"] if match is not None else None,
            "passed": actual is not None and _compare(actual, assertion["operator"], assertion["value"]),
        })
    return results


def evaluate_log_assertions(expectations: Mapping[str, Any], log_text: str) -> list[dict[str, Any]]:
    validate_expectations(expectations)
    return [{"contains": fragment, "passed": fragment in log_text}
            for fragment in expectations.get("logContains", [])]


def classify_assertion_result(
    expectations: Mapping[str, Any],
    scalar_results: list[dict[str, Any]],
    log_results: list[dict[str, Any]],
) -> str:
    """A matching log line alone can never establish SCENARIO_VERIFIED."""
    validate_expectations(expectations)
    required_logs = expectations.get("logContains", [])
    if (len(scalar_results) != len(expectations["assertions"])
            or len(log_results) != len(required_logs)):
        return "NOT_OBSERVABLE"
    for requirement, item in zip(expectations["assertions"], scalar_results):
        if (not isinstance(item, Mapping)
                or type(item.get("matches")) is not int or item["matches"] != 1
                or item.get("actual") is None
                or item.get("moduleId") != requirement["moduleId"]
                or item.get("moduleSuffix") != requirement.get("moduleSuffix", "")
                or item.get("scalar") != requirement["scalar"]
                or item.get("operator") != requirement["operator"]
                or type(item.get("expected")) is not type(requirement["value"])
                or item.get("expected") != requirement["value"]):
            return "NOT_OBSERVABLE"
    for requirement, item in zip(required_logs, log_results):
        if not isinstance(item, Mapping) or item.get("contains") != requirement:
            return "NOT_OBSERVABLE"
    if not expectations["assertions"]:
        return "ENGINE_TESTED" if all(row.get("passed") is True for row in log_results) else "NOT_OBSERVABLE"
    if (all(item.get("passed") is True
            and _compare(item["actual"], requirement["operator"], requirement["value"])
            for requirement, item in zip(expectations["assertions"], scalar_results))
            and all(item.get("passed") is True for item in log_results)):
        return "SCENARIO_VERIFIED"
    return "SCENARIO_REJECTED"
