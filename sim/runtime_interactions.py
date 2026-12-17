"""Protocol-neutral evaluation of adapter-owned composition guards.

This module evaluates declared cross-family restrictions. Concrete model
identities, engine hashes and narrowly supported profiles belong to the
versioned adapters that own them; the shared gate has no protocol branches.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from .domain import DocumentError
from .engine_ir import EngineIR
from .protocol_contracts import (
    RuntimeCompositionGuard, validate_runtime_composition_guards,
)


def require_verified_compositions(
    document: Mapping[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
    *, guards: Sequence[RuntimeCompositionGuard] = (),
) -> None:
    """Refuse declared unsafe interactions, except exact adapter-owned profiles."""
    validate_runtime_composition_guards(guards)
    inet_version = inventory.get("inet", {}).get("version")
    by_kind: dict[str, list[RuntimeCompositionGuard]] = {}
    for rule in guards:
        if rule.inet_version == inet_version:
            by_kind.setdefault(rule.event_kind, []).append(rule)
    if not by_kind:
        return

    node_types = {node.identity: node.ned_type for node in plan.nodes}
    elements = {item["id"]: item for item in document["elements"]}
    links = {item["id"]: item for item in document["relations"]
             if item["kind"] == "network.physical-link"}
    for fact in document["facts"]:
        kind = fact["kind"] + "@" + str(fact["kindVersion"])
        if kind not in by_kind:
            continue
        link = links.get(fact["ownerId"])
        if link is None:
            raise DocumentError("INVALID_FACT_OWNER",
                                "runtime link event references an unbound cable")
        endpoint_nodes = {
            elements[link["sourceId"]].get("parentId"),
            elements[link["targetId"]].get("parentId"),
        }
        for rule in by_kind[kind]:
            if not any(node_types.get(node_id) in rule.endpoint_ned_types
                       for node_id in endpoint_nodes):
                continue
            if rule.permitted_profile is not None:
                library_hash = inventory.get("engineArtifacts", {}).get(
                    "inetLibrarySha256",
                )
                if library_hash == rule.permitted_library_sha256:
                    try:
                        permitted = rule.permitted_profile(
                            document, link, node_types, elements,
                        )
                    except Exception as error:
                        raise DocumentError(
                            "INVALID_COMPOSITION_EXECUTION",
                            rule.identity + " source-profile validator raised "
                            + type(error).__name__,
                        ) from error
                    if type(permitted) is not bool:
                        raise DocumentError(
                            "INVALID_COMPOSITION_EXECUTION",
                            rule.identity + " source-profile validator must return bool",
                        )
                    if permitted:
                        continue
            raise DocumentError(
                "UNVERIFIED_PROTOCOL_COMPOSITION",
                rule.identity + ": " + rule.reason,
            )
