"""Strict versioned STP/RSTP node configuration to pinned INET 4.7.0.

This adapter controls switch parameters; INET executes the protocol.
STP forwarding claims require the separately compiled real observer.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-stp-switch-configuration-v1"
KIND = "network.layer2.stp.instance"
VERSION = 1
SWITCH_TYPE = "inet.node.ethernet.EthernetSwitch"
L2_CONFIGURATOR = "inet.linklayer.configurator.common.L2NetworkConfigurator"


def source_stp_node_contract(
    document: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    """Project every explicit RSTP switch fact independently of rendering.

    The central compiler must not accept a missing enablement, disabled
    switch, or silently substituted protocol just because an adapter
    owns these NED parameter names.
    """
    expected: dict[str, dict[str, Any]] = {}
    for fact in document["facts"]:
        if fact["kind"] != KIND or fact["kindVersion"] != VERSION:
            continue
        owner = fact["ownerId"]
        if owner in expected:
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "duplicate source RSTP switch owner",
            )
        if fact["data"]["protocol"] != "rstp":
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "only explicitly authored RSTP has a pinned node contract",
            )
        expected[owner] = {
            "hasStp": True,
            "spanningTreeProtocol": "Rstp",
        }
    return expected


def project_v3_stp_to_ir(document: dict[str, Any], plan: EngineIR,
                       inventory: Mapping[str, Any]) -> EngineIR:
    facts = [fact for fact in document["facts"]
             if fact["kind"] == KIND and fact["kindVersion"] == VERSION]
    if not facts:
        return plan
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "STP adapter requires pinned INET 4.7.0")
    # INET's RSTP node-level L2NodeConfigurator relies on a named
    # network-level L2NetworkConfigurator. The official RSTP ring reference
    # declares it explicitly. A VLAN-only network must add it before RSTP.
    configurators = [n for n in plan.nodes if n.ned_type == L2_CONFIGURATOR]
    if (len(configurators) != 1
            or configurators[0].ned_name != "l2NetworkConfigurator"):
        raise DocumentError(
            "MISSING_BINDING",
            "RSTP requires one explicit named L2NetworkConfigurator",
        )
    # Replayed INET RSTP reference uses exactly one global explicit
    # "**.llc.typename = Ieee8022Llc". Merely omitting the VLAN-only
    # llc.typename="" is not enough: RSTP emits ieee8022llc service requests
    # that must have a registered provider. Constrain the known-pinned model.
    llc = [s for s in plan.settings if s.path.casefold() == "llc.typename"]
    if (len(llc) != 1 or llc[0].scope != "pattern"
            or llc[0].pattern != "**" or llc[0].value != "Ieee8022Llc"):
        raise DocumentError(
            "MISSING_BINDING",
            "RSTP requires one explicit **.llc.typename = Ieee8022Llc service",
        )
    declared: set[str] = set()
    for setting in plan.settings:
        if setting.path.casefold() in {"hasstp", "spanningtreeprotocol"}:
            if setting.scope != "module" or any(
                setting.module_id == f.get("ownerId") for f in facts
            ):
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "typed STP owns STP enablement and variant settings")
    by_id = {node.identity: node for node in plan.nodes}
    changes: dict[str, dict[str, Any]] = {}
    for fact in facts:
        owner = fact.get("ownerId")
        node = by_id.get(owner)
        if node is None or node.ned_type != SWITCH_TYPE:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "typed STP requires inet EthernetSwitch")
        if owner in declared:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "multiple typed STP facts for one switch")
        declared.add(owner)
        protocol = fact["data"]["protocol"]
        if protocol != "rstp":
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "only RSTP is bound to the pinned switch configuration")
        if "hasStp" in node.parameters or "spanningTreeProtocol" in node.parameters:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "typed STP conflicts with raw NED STP parameters")
        changes[owner] = {**node.parameters, "hasStp": True,
                          "spanningTreeProtocol": "Rstp"}
    return replace(plan, nodes=tuple(
        replace(node, parameters=changes[node.identity]) if node.identity in changes else node
        for node in plan.nodes
    ))
