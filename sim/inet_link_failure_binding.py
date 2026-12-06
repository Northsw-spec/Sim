"""Typed, time-ordered physical link failures in real pinned INET ScenarioManager.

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
from .inet_icmp_traffic_binding import _seconds

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-timed-link-down-v1"
FACT_KIND = "network.fault.link-down@2"
SCENARIO_TYPE = "inet.common.scenario.ScenarioManager"


def project_v3_link_failure_to_ir(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
) -> EngineIR:
    events = [fact for fact in document["facts"]
              if fact["kind"] == "network.fault.link-down" and fact["kindVersion"] == 2]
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
    engine_links = {item.identity: item for item in plan.connections}
    if set(links) != set(engine_links):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "timed faults require the source physical link map to match engine IR")
    # src-module+dest-module addressing is unambiguous in INET's
    # ScenarioManager only if there is exactly one connection between the
    # two source modules; never guess when parallel links are present.
    seen_pairs: dict[frozenset[str], int] = {}
    endpoints: dict[str, tuple[str, str]] = {}
    for link in links.values():
        src = elements[link["sourceId"]].get("parentId")
        dst = elements[link["targetId"]].get("parentId")
        if not src or not dst or src == dst:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "timed link faults require distinct physical device endpoints")
        endpoints[link["id"]] = src, dst
        pair = frozenset((src, dst))
        seen_pairs[pair] = seen_pairs.get(pair, 0) + 1

    scheduled: list[tuple[Any, str, str, str]] = []
    used_links: set[str] = set()
    for fact in events:
        link_id = fact["ownerId"]
        if link_id not in links:
            raise DocumentError("INVALID_FACT_OWNER",
                                "a timed link failure must own a physical-link relation")
        if link_id in used_links:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "the same link has more than one break without a recovery contract")
        used_links.add(link_id)
        src, dst = endpoints[link_id]
        if seen_pairs[frozenset((src, dst))] != 1:
            raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING",
                                "multiple parallel links need a separately verified gate-level fault adapter")
        when = fact["data"]["at"]
        seconds = _seconds(when)
        if not 0 < seconds < _seconds(plan.time_limit):
            raise DocumentError("INVALID_DURATION",
                                "link failure must occur strictly inside simulated time")
        # Stable tie-breaks when independent link failures occur at same time.
        scheduled.append((seconds, link_id, src, dst))
    root = ET.Element("scenario")
    for seconds, link_id, src, dst in sorted(scheduled):
        at = next(f["data"]["at"] for f in events if f["ownerId"] == link_id)
        ET.SubElement(root, "disconnect", {
            "t": at, "src-module": "{{module:" + src + "}}",
            "dest-module": "{{module:" + dst + "}}",
        })
    payload = ET.tostring(root, encoding="unicode", short_empty_elements=True)
    return replace(plan, settings=plan.settings + (
        EngineSetting("module", "script", {"type": "xml", "value": payload},
                      module_id=controller.identity),
    ))
