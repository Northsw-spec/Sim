"""Strict JSON decoding and bounded object complexity for untrusted input."""
from __future__ import annotations

import hashlib
import json
import math
from decimal import Decimal, InvalidOperation
from typing import Any

MAX_DOCUMENT_DEPTH = 48
MAX_DOCUMENT_ELEMENTS = 200_000


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field " + repr(key))
        result[key] = value
    return result


def reject_constant(value: str) -> None:
    raise ValueError("non-finite JSON value " + repr(value) + " is not permitted")


def parse_finite_json_float(raw: str) -> float:
    """Reject valid JSON exponents that round to infinity or silent zero.

    Python's json decoder rejects literal NaN through parse_constant but
    otherwise accepts 1e400 as float('inf') and 1e-4000 as 0.0. Neither
    can be treated as an accurately represented network source fact.
    """
    parsed = float(raw)
    if not math.isfinite(parsed):
        raise ValueError("JSON float is outside supported finite range")
    if parsed == 0.0:
        try:
            if Decimal(raw) != 0:
                raise ValueError("JSON float silently underflows to zero")
        except InvalidOperation as error:
            raise ValueError("JSON float is not a supported numeric value") from error
    return parsed


def check_json_complexity(
    value: Any, *, max_depth: int = MAX_DOCUMENT_DEPTH,
    max_elements: int = MAX_DOCUMENT_ELEMENTS,
) -> None:
    """Bound nesting, total nodes and cycles without recursion."""
    stack = [(value, 0, False)]
    active_ids: set[int] = set()
    seen_elements = 0
    while stack:
        item, depth, is_exit = stack.pop()
        if is_exit:
            active_ids.discard(id(item))
            continue
        seen_elements += 1
        if seen_elements > max_elements:
            raise ValueError("JSON document exceeds the element-count limit")
        if depth > max_depth:
            raise ValueError("JSON document exceeds the nesting-depth limit")
        if isinstance(item, (list, dict)):
            key = id(item)
            if key in active_ids:
                raise ValueError("JSON document contains a cyclic container")
            active_ids.add(key)
            stack.append((item, depth, True))
            children = item.values() if isinstance(item, dict) else item
            for child in children:
                stack.append((child, depth + 1, False))


def loads_strict(raw: bytes | str, *, validate_complexity: bool = True) -> Any:
    """Reject duplicate keys, NaN/Infinity, malformed and excessively deep JSON."""
    try:
        result = json.loads(raw, object_pairs_hook=unique_object,
                            parse_constant=reject_constant,
                            parse_float=parse_finite_json_float)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("invalid or excessively nested UTF-8 JSON") from error
    if validate_complexity:
        check_json_complexity(result)
    return result


def canonical_json_sha256(value: Any) -> str:
    """Content identity for parsed JSON, independent of object-key order and whitespace."""
    body = json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(body).hexdigest()
