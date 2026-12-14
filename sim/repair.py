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


def _catalogue_file(root: Path, relative: Any) -> Path:
    """Resolve one committed fixture without following links out of the repo."""
    if not isinstance(relative, str) or not relative:
        raise DocumentError("INVALID_REPAIR_POLICY", "repair document path is missing")
    rel = Path(relative)
    if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
        raise DocumentError("INVALID_REPAIR_POLICY", "repair document path is not a safe repository-relative path")
    base = root.resolve()
    current = base
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise DocumentError("INVALID_REPAIR_POLICY", "repair document path cannot traverse a symbolic link")
    try:
        resolved = current.resolve(strict=True)
        resolved.relative_to(base)
    except (OSError, ValueError) as error:
        raise DocumentError("INVALID_REPAIR_POLICY", "repair document is missing or outside the repository") from error
    if not resolved.is_file():
        raise DocumentError("INVALID_REPAIR_POLICY", "repair document is not a regular file")
    return resolved


def _json_changed_paths(before: Any, after: Any, path: str = "") -> set[str]:
    """Return exact JSON-pointer leaf paths, treating list values atomically."""
    if isinstance(before, dict) and isinstance(after, dict):
        changed: set[str] = set()
        for key in before.keys() | after.keys():
            child = path + "/" + str(key).replace("~", "~0").replace("/", "~1")
            if key not in before or key not in after:
                changed.add(child)
            else:
                changed.update(_json_changed_paths(before[key], after[key], child))
        return changed
    return set() if before == after else {path or "/"}


def _validate_v3_repair(
    scenario: dict[str, Any], candidate: Any, *, root: Path,
    inventory: Mapping[str, Any], policy: dict[str, Any],
) -> dict[str, Any]:
    required = {
        "schemaVersion", "repairDocument", "allowedAddedFacts", "allowedRemovedFacts",
        "allowedChangedFacts", "allowedAddedElements", "allowedRemovedElements",
        "allowedAddedRelations", "allowedRemovedRelations",
    }
    if set(policy) != required or policy.get("schemaVersion") != 2:
        raise DocumentError("INVALID_REPAIR_POLICY", "v3 repair policy uses an unsupported schema")
    list_fields = (
        "allowedAddedFacts", "allowedRemovedFacts", "allowedChangedFacts",
        "allowedAddedElements", "allowedRemovedElements", "allowedAddedRelations",
        "allowedRemovedRelations",
    )
    if any(not isinstance(policy[field], list) for field in list_fields):
        raise DocumentError("INVALID_REPAIR_POLICY", "v3 repair changes must be explicit lists")
    for field in ("allowedAddedFacts", "allowedRemovedFacts", "allowedAddedElements",
                  "allowedRemovedElements", "allowedAddedRelations", "allowedRemovedRelations"):
        values = policy[field]
        if (not all(isinstance(value, str) and value for value in values)
                or len(values) != len(set(values))):
            raise DocumentError("INVALID_REPAIR_POLICY", "v3 repair object ids must be unique strings")
    allowed_changed: dict[str, set[str]] = {}
    for item in policy["allowedChangedFacts"]:
        if (not isinstance(item, dict) or set(item) != {"id", "paths"}
                or not isinstance(item["id"], str) or not item["id"]
                or not isinstance(item["paths"], list)
                or not item["paths"]
                or not all(isinstance(path, str) and path.startswith("/") for path in item["paths"])
                or len(item["paths"]) != len(set(item["paths"]))
                or item["id"] in allowed_changed):
            raise DocumentError("INVALID_REPAIR_POLICY", "v3 changed-fact paths are malformed or duplicated")
        allowed_changed[item["id"]] = set(item["paths"])

    source_path = _catalogue_file(root, scenario.get("document"))
    repair_path = _catalogue_file(root, policy["repairDocument"])
    try:
        baseline_source = json.loads(source_path.read_text(encoding="utf-8"))
        repair_source = json.loads(repair_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise DocumentError("INVALID_REPAIR_POLICY", "v3 repair fixture is unreadable") from error
    baseline = validate_document(baseline_source, inventory)
    edited = validate_document(candidate, inventory)
    canonical_repair = validate_document(repair_source, inventory)
    if any(document.get("schemaVersion") != 3
           for document in (baseline, edited, canonical_repair)):
        raise DocumentError("UNSUPPORTED_REPAIR_POLICY", "v3 repair policy requires NetworkDocument v3")

    graph_fields = {"elements", "relations", "facts"}
    allowed_graph = {
        "elements": ("allowedAddedElements", "allowedRemovedElements"),
        "relations": ("allowedAddedRelations", "allowedRemovedRelations"),
        "facts": ("allowedAddedFacts", "allowedRemovedFacts"),
    }

    def checked_changes(after_document: dict[str, Any]) -> list[str]:
        if {key: value for key, value in baseline.items() if key not in graph_fields} != {
                key: value for key, value in after_document.items() if key not in graph_fields}:
            raise DocumentError("REPAIR_STRUCTURE_CHANGED", "v3 repair cannot change document identity, revision, or simulation")
        changed: list[str] = []
        before_maps = {field: {item["id"]: item for item in baseline[field]} for field in graph_fields}
        after_maps = {field: {item["id"]: item for item in after_document[field]} for field in graph_fields}
        for field, (added_key, removed_key) in allowed_graph.items():
            before, after = before_maps[field], after_maps[field]
            added, removed = set(after) - set(before), set(before) - set(after)
            if added != set(policy[added_key]) or removed != set(policy[removed_key]):
                raise DocumentError("REPAIR_STRUCTURE_CHANGED", "v3 repair changed an unapproved " + field[:-1])
            changed.extend("add-" + field[:-1] + ":" + identity for identity in added)
            changed.extend("remove-" + field[:-1] + ":" + identity for identity in removed)
            for identity in set(before) & set(after):
                if before[identity] == after[identity]:
                    continue
                if field != "facts" or identity not in allowed_changed:
                    raise DocumentError("REPAIR_STRUCTURE_CHANGED", "v3 repair changed an unapproved " + field[:-1])
                paths = _json_changed_paths(before[identity], after[identity])
                if paths != allowed_changed[identity]:
                    raise DocumentError("REPAIR_UNRELATED_CHANGE", "v3 fact change exceeds the committed field allowlist")
                changed.extend("update-fact:" + identity + ":" + path for path in sorted(paths))

        changed_ids = {
            item["id"] for identity, item in before_maps["facts"].items()
            if identity in after_maps["facts"] and item != after_maps["facts"][identity]
        }
        if changed_ids != set(allowed_changed):
            raise DocumentError("REPAIR_NOT_APPLIED", "v3 repair did not apply exactly its declared fact changes")
        if not changed:
            raise DocumentError("REPAIR_NOT_APPLIED", "candidate has no permitted v3 source change")
        return sorted(changed)

    # Keep an executable, reviewed target for each repair policy while allowing
    # an operator's workspace to choose different values on the same approved
    # source fields. Native assertions decide whether those values actually
    # repaired the scenario.
    expected_changes = checked_changes(canonical_repair)
    changed = checked_changes(edited)
    if changed != expected_changes:
        raise DocumentError("REPAIR_CANDIDATE_MISMATCH", "candidate does not apply the committed v3 repair change set")
    return {"policy": "V3_STRUCTURAL_CONSTRAINTS_CHECKED", "constraintsChecked": True,
            "changed": changed}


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
    if isinstance(policy, dict) and policy.get("schemaVersion") == 2:
        return _validate_v3_repair(
            scenario, candidate, root=root, inventory=inventory, policy=policy,
        )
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
