"""Typed, gate-addressed physical link transitions in pinned INET ScenarioManager.

This is *not* a Python network simulator. The adapter only projects explicit
v3 relation-owned events into the genuine OMNeT++/INET 4.7.0 ScenarioManager
XML script. Exactly one controller must be represented in the source graph.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .duration_values import duration_seconds

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-timed-link-transitions-v2"
FACT_KIND = "network.fault.link-down@2"
RECOVERY_KIND = "network.fault.link-up@1"
SCENARIO_TYPE = "inet.common.scenario.ScenarioManager"


def source_link_transition_ini_contract(
    document: Mapping[str, Any], plan: EngineIR,
    inventory: Mapping[str, Any],
) -> tuple[EngineSetting, ...]:
    """Independently specify each authored ScenarioManager XML action.

    Literal event time, exact physical source gate and the declared
    channel for reconnects are derived from original facts/connections.
    Validity and event-state constraints stay with the runtime adapter;
    this projection audits its resulting INI effect against source.
    """
    events = [
        fact for fact in document["facts"]
        if (fact["kind"] == "network.fault.link-down"
            and fact["kindVersion"] == 2)
        or (fact["kind"] == "network.fault.link-up"
            and fact["kindVersion"] == 1)
    ]
    if not events:
        return ()
    controllers = [node.identity for node in plan.nodes
                   if node.ned_type == SCENARIO_TYPE]
    if len(controllers) != 1:
        raise DocumentError(
            "MISSING_BINDING",
            "source link transitions require exactly one ScenarioManager",
        )
    # Nonphysical directed module arcs share EngineIR but cannot own cable faults.
    links = {connection.identity: connection for connection in plan.connections
             if connection.direction == "bidirectional"}
    order = []
    for fact in events:
        owner = fact["ownerId"]
        if owner not in links:
            raise DocumentError(
                "INVALID_FACT_OWNER", "link transition refers to no physical cable",
            )
        operation = "connect" if fact["kind"] == "network.fault.link-up" else "disconnect"
        order.append((duration_seconds(fact["data"]["at"]), owner,
                      fact["id"], operation, fact["data"]["at"]))
    root = ET.Element("scenario")
    for _, owner, _, operation, at in sorted(order):
        link = links[owner]
        attrs = {
            "t": at,
            "src-module": "{{module:" + link.source.node_id + "}}",
            "src-gate": link.source.gate + "[" + str(link.source.index) + "]",
        }
        if operation == "connect":
            # Keep source-contract lowering fail-closed for unsupported
            # reconnection media; do not let ElementTree see channel=None
            # before the adapter raises its documented source error.
            if not link.channel_type or link.channel_parameters:
                raise DocumentError(
                    "NOT_SEMANTICALLY_BOUND",
                    "reconnection requires explicit restorable channel type",
                )
            attrs.update({
                "dest-module": "{{module:" + link.target.node_id + "}}",
                "dest-gate": link.target.gate + "[" + str(link.target.index) + "]",
                "channel-type": link.channel_type,
            })
        ET.SubElement(root, operation, attrs)
    return (EngineSetting(
        "module", "script",
        {"type": "xml", "value": ET.tostring(
            root, encoding="unicode", short_empty_elements=True)},
        module_id=controllers[0],
    ),)


def project_v3_link_failure_to_ir(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
) -> EngineIR:
    events = [fact for fact in document["facts"]
              if (fact["kind"], fact["kindVersion"]) in {("network.fault.link-down", 2), ("network.fault.link-up", 1)}]
    if not events:
        return plan
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "timed link faults require pinned INET 4.7.0")
    controllers = [node for node in plan.nodes if node.ned_type == SCENARIO_TYPE]
    if len(controllers) != 1:
        raise DocumentError("MISSING_BINDING",
                            "timed link faults require exactly one explicitly bound ScenarioManager")
    controller = controllers[0]
    if "script" in controller.parameters:
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                            "typed link events own the ScenarioManager script")
    for setting in plan.settings:
        if setting.path.casefold() == "script" and (
            setting.scope != "module" or setting.module_id == controller.identity
        ):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "raw and typed ScenarioManager scripts may not coexist")

    elements = {item["id"]: item for item in document["elements"]}
    links = {item["id"]: item for item in document["relations"]
             if item["kind"] == "network.physical-link"}
    # Match physical-link source relations against physical EngineIR only:
    # independent directed functional arcs must never disable Ethernet events.
    engine_links = {item.identity: item for item in plan.connections
                    if item.direction == "bidirectional"}
    affected_link_ids = {fact["ownerId"] for fact in events}
    # A *different*, unaffected cable may legitimately pass through a
    # generated compound boundary. Reject only an event directed at the
    # boundary itself: ScenarioManager's gate-index semantics for a
    # generated scalar inout group gate are not yet native-verified.
    if any(elements[port]["kind"] == "network.gate"
           for link_id, link in links.items() if link_id in affected_link_ids
           for port in (link["sourceId"], link["targetId"])):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "timed link faults on compound boundary cables are not verified")
    if set(links) != set(engine_links):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "timed faults require the source physical link map to match engine IR")
    # Inspect only cables with authored transitions. For unrelated links
    # (including valid compound-boundary arcs), the general physical IR
    # validator owns their integrity; their gate shape must not disable
    # this independently supported fault adapter.
    # The source gate uniquely identifies a transitioned link even in a
    # parallel pair, without guessing which module-pair cable is broken.
    for link_id, link in links.items():
        if link_id not in affected_link_ids:
            continue
        connection = engine_links[link_id]
        source_port = elements[link["sourceId"]]
        target_port = elements[link["targetId"]]
        for port, endpoint in ((source_port, connection.source),
                               (target_port, connection.target)):
            binding = port["properties"]["binding"]
            if (port.get("parentId") != endpoint.node_id
                    or binding["gate"] != endpoint.gate
                    or binding["index"] != endpoint.index):
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "source port and physical EngineIR gate disagree")
        if connection.source.node_id == connection.target.node_id:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "link events require distinct physical devices")

    # One deterministic event timeline, state transitions owned by the cable.
    ordered = []
    time_limit = duration_seconds(plan.time_limit)
    for fact in events:
        link_id = fact["ownerId"]
        if link_id not in links:
            raise DocumentError("INVALID_FACT_OWNER",
                                "link event must own a physical-link relation")
        at = fact["data"]["at"]
        when = duration_seconds(at)
        if not 0 < when < time_limit:
            raise DocumentError("INVALID_DURATION",
                                "link event must be strictly inside simulation interval")
        operation = "connect" if fact["kind"] == "network.fault.link-up" else "disconnect"
        ordered.append((when, link_id, fact["id"], operation, at))

    root = ET.Element("scenario")
    states = {}
    last_times = {}
    for when, link_id, fact_id, operation, at in sorted(ordered):
        if link_id in last_times and when <= last_times[link_id]:
            raise DocumentError("INVALID_FAULT_SEQUENCE",
                                "one cable cannot change state twice at the same time")
        last_times[link_id] = when
        previous = states.get(link_id, "up")
        if operation == "disconnect":
            if previous != "up":
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "link is already disconnected")
            # INET 4.7.0 ScenarioManager resolves the inout gate's two
            # directions from a single explicit source gate. Module-pair
            # addressing would ambiguously select a cable in a parallel pair.
            connection = engine_links[link_id]
            ET.SubElement(root, "disconnect", {
                "t": at,
                "src-module": "{{module:" + connection.source.node_id + "}}",
                "src-gate": connection.source.gate + "[" + str(connection.source.index) + "]",
            })
            states[link_id] = "down"
            continue

        if previous != "down":
            raise DocumentError("INVALID_FAULT_SEQUENCE",
                                "reconnect requires a preceding disconnect")
        connection = engine_links[link_id]
        if not connection.channel_type or connection.channel_parameters:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "reconnect requires explicit channel type without custom parameters")
        # INET reconnects this bidirectional inout-gate pair, not a guessed link.
        ET.SubElement(root, "connect", {
            "t": at, "src-module": "{{module:" + connection.source.node_id + "}}",
            "src-gate": connection.source.gate + "[" + str(connection.source.index) + "]",
            "dest-module": "{{module:" + connection.target.node_id + "}}",
            "dest-gate": connection.target.gate + "[" + str(connection.target.index) + "]",
            "channel-type": connection.channel_type,
        })
        states[link_id] = "up"
    payload = ET.tostring(root, encoding="unicode", short_empty_elements=True)
    return replace(plan, settings=plan.settings + (
        EngineSetting("module", "script", {"type": "xml", "value": payload},
                      module_id=controller.identity),
    ))
