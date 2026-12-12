"""Version-neutral resolution of explicit NED model bindings.

The engine runner, UI service and extension selector must see exactly the
same pinned NED types. No guesswork from user-facing device names or protocol.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .domain import DocumentError


def model_types_for_document(document: Mapping[str, Any]) -> set[str]:
    version = document.get("schemaVersion")
    if version == 1:
        return {module["nedType"] for module in document["modules"]}
    if version == 2:
        return {device["binding"]["nedType"] for device in document["devices"]}
    if version == 3:
        return {
            entity["properties"]["binding"]["nedType"]
            for entity in document["elements"]
            if entity["kind"] in {"network.device", "network.module"} and "binding" in entity["properties"]
        }
    raise DocumentError("UNSUPPORTED_SCHEMA", "no NED module resolver for document version")


def executable_ned_types_for_document(document: Mapping[str, Any]) -> set[str]:
    """Resolve both graph nodes and source-owned compiled application classes.

    Pure source facts can invoke an INET app without adding a fake physical
    graph device. The native runner and app service must select exactly the
    same product extensions from the same trusted versioned binding registry.
    """
    required = model_types_for_document(document)
    if document.get("schemaVersion") == 3:
        from .binding_registry import GRAPH_BINDINGS
        authored = {
            fact["kind"] + "@" + str(fact["kindVersion"])
            for fact in document["facts"]
        }
        for binding in GRAPH_BINDINGS:
            if binding.kinds & authored:
                required.update(binding.product_types)
    return required
