"""Strict JSON decoding and bounded object complexity for untrusted input."""
from __future__ import annotations

import hashlib
import json
import math
import re
from decimal import Decimal, InvalidOperation
from typing import Any

MAX_DOCUMENT_DEPTH = 48
MAX_DOCUMENT_ELEMENTS = 200_000
_SURROGATE = re.compile("[\ud800-\udfff]")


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
    value: Any, *, max_depth: int | None = MAX_DOCUMENT_DEPTH,
    max_elements: int | None = MAX_DOCUMENT_ELEMENTS,
) -> None:
    """Bound nesting and nodes without queuing an entire wide container.

    Also reject unpaired Unicode surrogates, which cannot be encoded as UTF-8
    for canonical hashes, persistence, or HTTP responses.
    """
    stack = [(iter((value,)), 0, None)]
    active_ids: set[int] = set()
    seen_elements = 0
    while stack:
        children, depth, owner = stack[-1]
        try:
            item = next(children)
        except StopIteration:
            stack.pop()
            if owner is not None:
                active_ids.remove(owner)
            continue
        seen_elements += 1
        if max_elements is not None and seen_elements > max_elements:
            raise ValueError("JSON document exceeds the element-count limit")
        if max_depth is not None and depth > max_depth:
            raise ValueError("JSON document exceeds the nesting-depth limit")
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError("JSON numbers must be finite")
        if isinstance(item, str) and _SURROGATE.search(item):
            raise ValueError("JSON strings must contain valid Unicode scalar values")
        if isinstance(item, (list, dict)):
            key = id(item)
            if key in active_ids:
                raise ValueError("JSON document contains a cyclic container")
            if max_elements is not None and len(item) > max_elements - seen_elements:
                raise ValueError("JSON document exceeds the element-count limit")
            if isinstance(item, dict):
                for name in item:
                    if not isinstance(name, str) or _SURROGATE.search(name):
                        raise ValueError("JSON object keys must be valid Unicode strings")
                nested = iter(item.values())
            else:
                nested = iter(item)
            active_ids.add(key)
            stack.append((nested, depth + 1, key))


def same_json_value(left: Any, right: Any) -> bool:
    """Compare validated JSON values without treating booleans as numbers."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return (left.keys() == right.keys()
                and all(same_json_value(left[key], right[key]) for key in left))
    if isinstance(left, list):
        return len(left) == len(right) and all(
            same_json_value(a, b) for a, b in zip(left, right)
        )
    if isinstance(left, float):
        return left.hex() == right.hex()
    return left == right


def loads_strict(raw: bytes | str, *, validate_complexity: bool = True) -> Any:
    """Reject duplicate keys, NaN/Infinity, malformed and excessively deep JSON."""
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        result = json.loads(raw, object_pairs_hook=unique_object,
                            parse_constant=reject_constant,
                            parse_float=parse_finite_json_float)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("invalid or excessively nested UTF-8 JSON") from error
    if validate_complexity:
        check_json_complexity(result)
    else:
        check_json_complexity(result, max_depth=None, max_elements=None)
    return result


def canonical_json_sha256(value: Any) -> str:
    """Content identity for parsed JSON, independent of object-key order and whitespace."""
    body = json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(body).hexdigest()
