"""Source-scoped resolution of normal NED type references, not runtime bindings.

NED parametric typename string expressions use DIFFERENT lookup rules. Do not
use this resolver for like-expr/default typename candidates, which are selected
by interface compatibility independently of source imports.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

_IDENTIFIER = re.compile(r"^[A-Za-z_]\w*$")
_QUALIFIED = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$")
_IMPORT = re.compile(r"^[A-Za-z_*][A-Za-z_0-9*]*(?:\.[A-Za-z_*][A-Za-z_0-9*]*)*$")


def _glob(pattern: str) -> re.Pattern[str]:
    """NED's * matches within one package element, ** crosses dots."""
    if not _IMPORT.fullmatch(pattern):
        raise ValueError("invalid native NED import: " + repr(pattern))
    pieces = ["^"]
    index = 0
    while index < len(pattern):
        if pattern[index:index + 2] == "**":
            pieces.append(".*")
            index += 2
        elif pattern[index] == "*":
            pieces.append("[^.]*")
            index += 1
        else:
            pieces.append(re.escape(pattern[index]))
            index += 1
    pieces.append("$")
    return re.compile("".join(pieces))


def resolve_ned_reference(
    owner: Mapping[str, Any],
    name: str,
    declarations: Mapping[str, Mapping[str, Any]],
) -> str:
    """Resolve visible *top-level* normal NED type names, fail on uncertainty.

    For top-level normal NED types, imports take precedence over same-package
    lookup. NED inner types are not present in the current AST index and MUST
    NOT silently resolve by a coincidental global simple name. The owner
    originates from source-hash-verified native NEDXML, never user input.
    """
    if not isinstance(name, str) or not _QUALIFIED.fullmatch(name):
        raise ValueError("invalid ordinary NED type reference " + repr(name))
    declared = owner.get("type")
    imports = owner.get("imports")
    if (not isinstance(declared, str) or not _QUALIFIED.fullmatch(declared)
            or not isinstance(imports, list)
            or any(not isinstance(spec, str) or not _IMPORT.fullmatch(spec)
                   for spec in imports)):
        raise ValueError("owner lacks validated source-scoped NED imports")
    # Fully qualified names must exist exactly. Never basename-match them.
    if "." in name:
        if name not in declarations:
            raise ValueError("unknown fully qualified NED type " + name)
        return name

    # Source imports can be literal or wildcard, including nested '**'.
    explicit = {
        spec for spec in imports
        if "*" not in spec and spec.rsplit(".", 1)[-1] == name
        and spec in declarations
    }
    if len(explicit) > 1:
        raise ValueError("ambiguous explicit NED imports for " + name)
    if explicit:
        return next(iter(explicit))

    wildcard_patterns = [_glob(spec) for spec in imports if "*" in spec]
    wildcard = {
        candidate for candidate in declarations
        if candidate.rsplit(".", 1)[-1] == name
        and any(pattern.fullmatch(candidate) for pattern in wildcard_patterns)
    }
    if len(wildcard) > 1:
        raise ValueError("ambiguous wildcard NED imports for " + name)
    if wildcard:
        return next(iter(wildcard))

    package = declared.rpartition(".")[0]
    local = package + "." + name if package else name
    if local in declarations:
        return local
    raise ValueError(
        "unresolved scoped NED type " + name + " from " + declared
        + " (unindexed inner types are not guessed)"
    )
