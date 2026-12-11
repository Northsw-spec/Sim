"""Executable v3 graph constraints, independent of adapter scheduling.

Graph documents may preserve unknown source facts, but executable models
must have explicit bound devices, groups, interfaces, gates and media.
This preflight does not create physical links or simulate packets.
"""
from __future__ import annotations

from typing import Any, Mapping

from .domain import DocumentError


def validate_executable_graph(
    document: Mapping[str, Any], inventory: Mapping[str, Any],
) -> None:
    """Check that the canonical source graph can enter native projection."""
    # Materialize explicit compound ownership once. The previous nested
    # element scan was quadratic for large v3 graphs and imposed hidden
    # topology-size costs on every new protocol adapter.
    group_ids = frozenset(
        item["id"] for item in document["elements"]
        if item["kind"] == "network.group"
    )
    for element in document["elements"]:
        if element["kind"] not in {"network.device", "network.module", "network.interface", "network.gate", "network.group"}:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "graph entity has no INET adapter: " + element["kind"])
        if element["kind"] == "network.group":
            # A generated compound type, not an arbitrary INET NED instance.
            # The hierarchy boundary is real and kept in the EngineIR.
            if element["properties"] or (
                    element.get("parentId") is not None and
                    element["parentId"] not in group_ids):
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "generated compound groups must have only an optional group parent")
        if element["kind"] in {"network.device", "network.module"}:
            parent = element.get("parentId")
            # A generated compound directly owns both functional and physical
            # INET submodules. It does NOT allow nesting inside an existing INET
            # device or create implicit gates between separate groups. The
            # EngineIR boundary check rejects every cross-group connection.
            if parent is not None and parent not in group_ids:
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "bound modules may only be nested in generated compound groups")
            if "binding" not in element["properties"]:
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "graph module has no explicit engine binding")
        if element["kind"] == "network.gate":
            if "binding" not in element["properties"]:
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "scalar gate has no explicit NED binding")
        if element["kind"] == "network.interface":
            props = element["properties"]
            binding = props.get("binding")
            if binding is None or props["adminState"] != "up":
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "interface has no verified physical engine binding")
    from .inet_model_classification import validate_general_model_bindings
    validate_general_model_bindings(document, inventory)
    # Physical media/gate ownership and manufacturer behavior are separate
    # adapter gates; the protocol-independent graph must never infer either.
    from .physical_bindings import validate_physical_execution
    from .vendor_binding import validate_vendor_execution
    validate_physical_execution(document, inventory)
    validate_vendor_execution(document, inventory)
