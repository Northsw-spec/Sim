"""Catalogue-bound repair invariants, independent of the expected packet outcome.

A passing traffic rubric does not prove a diagnosis. These controls reject
network replacement, collateral configuration changes, and no-op submissions
for exercises that have a curated structural repair policy.
"""
from __future__ import annotations

import copy
from collections import Counter
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Mapping

from .domain import DocumentError, validate_document
from .semantic import project_v2_to_v1


def _legacy(value: Any, inventory: Mapping[str, Any]) -> dict[str, Any]:
    validated = validate_document(value, inventory)
    if validated["schemaVersion"] == 3:
        raise DocumentError("UNSUPPORTED_REPAIR_POLICY", "legacy XML repair policies cannot certify v3 graph edits")
    return project_v2_to_v1(validated, inventory) if validated["schemaVersion"] == 2 else validated


def _setting_key(setting: dict[str, Any]) -> tuple[str, str, str]:
    scope = setting["scope"]
    target = setting.get("moduleId", "") if scope == "module" else setting.get("pattern", "") if scope == "pattern" else ""
    return scope, target, setting["path"]


def _config_xml(setting: dict[str, Any], label: str) -> ET.Element:
    value = setting.get("value")
    if not isinstance(value, dict) or value.get("type") != "xml":
        raise DocumentError("INVALID_REPAIR_XML", label + " must be an XML configuration setting")
    try:
        return ET.fromstring(value["value"])
    except (ValueError, KeyError, TypeError, ET.ParseError) as error:
        raise DocumentError("INVALID_REPAIR_XML", label + " is not valid XML") from error


def _xml_guard(kind: str, original: dict[str, Any], edited: dict[str, Any]) -> None:
    base, changed = _config_xml(original, "original configuration"), _config_xml(edited, "edited configuration")
    if kind == "ipv4-interfaces-fixed":
        if base.tag != "config" or changed.tag != "config":
            raise DocumentError("REPAIR_XML_CHANGED", "IPv4 repair must retain configurator root")
        canonical = lambda element: ET.canonicalize(ET.tostring(element, encoding="unicode"), strip_text=True)
        if base.attrib != changed.attrib or (base.text or "").strip() != (changed.text or "").strip():
            raise DocumentError("REPAIR_XML_CHANGED", "IPv4 configurator root attributes and content must remain unchanged")
        if any(item.tag not in {"interface", "route"} for item in base) or any(
            item.tag not in {"interface", "route"} for item in changed
        ):
            raise DocumentError("REPAIR_XML_CHANGED", "IPv4 repair may contain only interface and route entries")
        baseline_interfaces = [canonical(item) for item in base if item.tag == "interface"]
        edited_interfaces = [canonical(item) for item in changed if item.tag == "interface"]
        if baseline_interfaces != edited_interfaces:
            raise DocumentError("REPAIR_XML_CHANGED", "existing IP interfaces and addresses must remain unchanged")
        old_routes = Counter(canonical(item) for item in base if item.tag == "route")
        new_routes = Counter(canonical(item) for item in changed if item.tag == "route")
        if any(new_routes[item] < count for item, count in old_routes.items()):
            raise DocumentError("REPAIR_XML_CHANGED", "IPv4 repair cannot remove or change existing routes")
        if not new_routes or new_routes == old_routes:
            raise DocumentError("REPAIR_NOT_APPLIED", "a missing-route repair needs an additional explicit route")
    elif kind == "ospf-area-only":
        if base.tag != "OSPFASConfig" or changed.tag != "OSPFASConfig":
            raise DocumentError("REPAIR_XML_CHANGED", "OSPF repair must retain its OSPFASConfig root")

        def invariants(source: ET.Element) -> tuple[str, Counter[str]]:
            """Normalize only allowed area memberships, never Area payloads.

            Redundant AddressRange declarations in multiple original areas may
            disappear when a misconfigured area is removed, but no address
            range or other Area payload may change or be invented.
            """
            root = copy.deepcopy(source)
            area_contents: Counter[str] = Counter()
            ids: set[str] = set()
            for area in list(root):
                if area.tag != "Area":
                    continue
                area_id = area.attrib.get("id")
                if (set(area.attrib) != {"id"} or not area_id or area_id in ids or
                    (area.text or "").strip() or (area.tail or "").strip()):
                    raise DocumentError("REPAIR_XML_CHANGED", "OSPF area declarations must have unique ids and unchanged payload structure")
                ids.add(area_id)
                for child in area:
                    if (child.tail or "").strip():
                        raise DocumentError("REPAIR_XML_CHANGED", "OSPF Area has unexpected text content")
                    serialized = ET.tostring(child, encoding="unicode")
                    area_contents[ET.canonicalize(serialized, strip_text=True)] += 1
                root.remove(area)

            # The only non-Area setting that can change is an actual Router
            # interface's areaID. Router identity, interface type, cost, timer,
            # authentication and all other attributes remain untouched.
            interface_tags = {
                "BroadcastInterface", "PointToPointInterface", "NBMAInterface",
                "PointToMultipointInterface", "LoopbackInterface", "VirtualLink",
            }
            for router in root.findall("Router"):
                for interface in router:
                    if interface.tag in interface_tags and "areaID" in interface.attrib:
                        interface.attrib["areaID"] = "__allowed_area__"
            return ET.canonicalize(ET.tostring(root, encoding="unicode"), strip_text=True), area_contents

        baseline_structure, baseline_area_contents = invariants(base)
        edited_structure, edited_area_contents = invariants(changed)
        if (baseline_structure != edited_structure or
            set(baseline_area_contents) != set(edited_area_contents) or
            any(edited_area_contents[item] > count for item, count in baseline_area_contents.items())):
            raise DocumentError("REPAIR_XML_CHANGED", "OSPF repair changed AddressRange, router/interface settings or non-area configuration")
    else:
        raise DocumentError("INVALID_REPAIR_POLICY", "unknown XML invariance rule")


def validate_repair_candidate(
    scenario: dict[str, Any],
    candidate: Any,
    *,
    root: Path,
    inventory: Mapping[str, Any],
) -> dict[str, Any]:
    """Check a committed repair policy before engine execution and on replay.

    With no policy, the caller may still assess outcome assertions but cannot
    certify a causal diagnosis. Curated policies preserve topology and all
    unrelated configuration; they still do not equate to a proof of causation.
    """
    policy = scenario.get("repairPolicy")
    if policy is None:
        return {"policy": "OUTCOME_ONLY", "constraintsChecked": False}
    if not isinstance(policy, dict) or set(policy) != {"schemaVersion", "allowedSettings", "allowedModuleParameters", "xmlGuard"} or policy.get("schemaVersion") != 1:
        raise DocumentError("INVALID_REPAIR_POLICY", "catalogue repair policy uses an unsupported schema")
    allowed_settings = policy["allowedSettings"]
    allowed_params = policy["allowedModuleParameters"]
    guard = policy["xmlGuard"]
    if guard is not None and (not isinstance(guard, dict) or set(guard) != {"kind", "setting"} or
                              not isinstance(guard["setting"], list) or len(guard["setting"]) != 3):
        raise DocumentError("INVALID_REPAIR_POLICY", "XML guard definition is malformed")
    if not isinstance(allowed_settings, list) or not isinstance(allowed_params, dict):
        raise DocumentError("INVALID_REPAIR_POLICY", "invalid allowed-change lists")
    allowed_setting_keys = set()
    for entry in allowed_settings:
        if not isinstance(entry, dict) or set(entry) != {"scope", "target", "path"}:
            raise DocumentError("INVALID_REPAIR_POLICY", "repair setting descriptors must be exact")
        allowed_setting_keys.add((entry["scope"], entry["target"], entry["path"]))
    if any(not isinstance(key, str) or not isinstance(values, list) or not all(isinstance(item, str) for item in values) for key, values in allowed_params.items()):
        raise DocumentError("INVALID_REPAIR_POLICY", "allowed module parameters must be string lists")
    baseline = _legacy(json.loads((root / scenario["document"]).read_text(encoding="utf-8")), inventory)
    edited = _legacy(candidate, inventory)
    for field in ("id", "simTimeLimit", "seed"):
        if edited[field] != baseline[field]:
            raise DocumentError("REPAIR_STRUCTURE_CHANGED", field + " cannot be changed in a constrained repair")
    if {item["id"]: item for item in edited["links"]} != {item["id"]: item for item in baseline["links"]}:
        raise DocumentError("REPAIR_STRUCTURE_CHANGED", "repair must preserve physical links and channel behavior")
    old_modules = {item["id"]: item for item in baseline["modules"]}
    new_modules = {item["id"]: item for item in edited["modules"]}
    if set(old_modules) != set(new_modules):
        raise DocumentError("REPAIR_STRUCTURE_CHANGED", "repair must preserve device identities")
    changed = []
    for identity, original in old_modules.items():
        updated = new_modules[identity]
        if {k: v for k, v in updated.items() if k != "parameters"} != {k: v for k, v in original.items() if k != "parameters"}:
            raise DocumentError("REPAIR_STRUCTURE_CHANGED", "repair cannot replace or rewire device models")
        old_parameters, new_parameters = original.get("parameters", {}), updated.get("parameters", {})
        for key in set(old_parameters) | set(new_parameters):
            if old_parameters.get(key) != new_parameters.get(key):
                if key not in allowed_params.get(identity, []):
                    raise DocumentError("REPAIR_UNRELATED_CHANGE", "module parameter is not an allowed repair target")
                changed.append("parameter:" + identity + ":" + key)
    old_settings = {_setting_key(item): item for item in baseline["settings"]}
    new_settings = {_setting_key(item): item for item in edited["settings"]}
    for key in set(old_settings) | set(new_settings):
        before, after = old_settings.get(key), new_settings.get(key)
        if before == after:
            continue
        if key not in allowed_setting_keys:
            raise DocumentError("REPAIR_UNRELATED_CHANGE", "setting is not an allowed repair target: " + repr(key))
        guard = policy["xmlGuard"]
        if guard and key == tuple(guard.get("setting", [])):
            if before is None or after is None:
                raise DocumentError("REPAIR_XML_CHANGED", "guarded XML setting must be retained")
            _xml_guard(guard["kind"], before, after)
        changed.append("setting:" + ":".join(key))
    if not changed:
        raise DocumentError("REPAIR_NOT_APPLIED", "candidate has no permitted network repair change")
    return {"policy": "STRUCTURAL_CONSTRAINTS_CHECKED", "constraintsChecked": True, "changed": sorted(changed)}
