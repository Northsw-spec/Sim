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


def _resolve_top_level(
    owner: Mapping[str, Any],
    name: str,
    declarations: Mapping[str, Mapping[str, Any]],
) -> str:
    """Resolve an ordinary NED name among indexed top-level types only."""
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
    # OMNeT++ ships executable NED built-ins in package `ned` even though
    # they are not files in the INET source tree. Callers may provide a
    # version-pinned declaration snapshot for those types; use it only after
    # source imports and same-package declarations have had precedence.
    builtin = "ned." + name
    if builtin in declarations:
        return builtin
    raise ValueError(
        "unresolved scoped NED type " + name + " from " + declared
        + " (unindexed inner types are not guessed)"
    )


def _inner_type_shadows(
    owner: Mapping[str, Any],
    simple_name: str,
    declarations: Mapping[str, Mapping[str, Any]],
    visited: frozenset[str],
) -> bool:
    """Check local and inherited inner-type scopes before ordinary imports.

    Inner NED types take precedence over imports and same-package names. We
    retain their identity and provenance, but do not attempt to instantiate
    or resolve inner declarations as reviewed executable model contracts.
    """
    owner_name = owner.get("type")
    if not isinstance(owner_name, str) or owner_name in visited:
        raise ValueError("invalid or cyclic NED owner ancestry")
    scoped = visited | frozenset({owner_name})
    inner = owner.get("innerTypes", [])
    if not isinstance(inner, list) or any(
        not isinstance(item, dict)
        or not isinstance(item.get("name"), str)
        or item.get("status") != "DISCOVERED_AST_NOT_EXECUTABLE"
        for item in inner
    ):
        raise ValueError("malformed native inner NED scope for " + owner_name)
    if any(item["name"] == simple_name for item in inner):
        return True
    parents = owner.get("extends", [])
    if not isinstance(parents, list) or any(
        not isinstance(item, str) for item in parents
    ):
        raise ValueError("invalid NED owner ancestry for " + owner_name)
    for reference in parents:
        # Even a parent reference may itself name a local inner type. Do
        # not silently traverse a coincidentally named global module.
        if "." not in reference and any(
            item["name"] == reference for item in inner
        ):
            raise ValueError("NED inner parent is not a top-level reviewed type")
        try:
            parent_name = _resolve_top_level(owner, reference, declarations)
        except ValueError as error:
            raise ValueError(
                "cannot exclude inherited inner type without resolved parent for "
                + owner_name
            ) from error
        parent = declarations.get(parent_name)
        if parent is None:
            raise ValueError("missing NED ancestor " + parent_name)
        if _inner_type_shadows(parent, simple_name, declarations, scoped):
            return True
    return False


def resolve_ned_reference(
    owner: Mapping[str, Any],
    name: str,
    declarations: Mapping[str, Mapping[str, Any]],
) -> str:
    """Resolve normal top-level NED references without inner-type shadowing.

    OMNeT++ resolves a simple name from the owner/ancestor inner types before
    imports and same-package declarations. A visible inner type is explicitly
    rejected here, because inner types are discovery-only and have no reviewed
    runtime adapter. Qualified top-level names still require an exact match.
    """
    if not isinstance(name, str) or not _QUALIFIED.fullmatch(name):
        raise ValueError("invalid ordinary NED type reference " + repr(name))
    if "." not in name and _inner_type_shadows(
        owner, name, declarations, frozenset()
    ):
        raise ValueError(
            "visible inner NED type shadows top-level reference: "
            + owner["type"] + "." + name
        )
    return _resolve_top_level(owner, name, declarations)
