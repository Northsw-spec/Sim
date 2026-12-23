"""Catalogue-bound repair invariants, independent of the expected packet outcome.

A passing traffic rubric does not prove a diagnosis. These controls reject
network replacement, collateral configuration changes, and no-op submissions
for exercises that have a curated structural repair policy.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from .domain import DocumentError, validate_document
from .json_contract import same_json_value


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
    return set() if same_json_value(before, after) else {path or "/"}


def _validate_v3_repair(
    scenario: dict[str, Any], candidate: Any, *, root: Path,
    inventory: Mapping[str, Any], policy: dict[str, Any],
) -> dict[str, Any]:
    required = {
        "schemaVersion", "repairDocument", "allowedAddedFacts", "allowedRemovedFacts",
        "allowedChangedFacts", "allowedAddedElements", "allowedRemovedElements",
        "allowedAddedRelations", "allowedRemovedRelations",
    }
    if (set(policy) != required or type(policy.get("schemaVersion")) is not int
            or policy["schemaVersion"] != 2):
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
        if not same_json_value(
            {key: value for key, value in baseline.items() if key not in graph_fields},
            {key: value for key, value in after_document.items() if key not in graph_fields},
        ):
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
                if same_json_value(before[identity], after[identity]):
                    continue
                if field != "facts" or identity not in allowed_changed:
                    raise DocumentError("REPAIR_STRUCTURE_CHANGED", "v3 repair changed an unapproved " + field[:-1])
                paths = _json_changed_paths(before[identity], after[identity])
                if paths != allowed_changed[identity]:
                    raise DocumentError("REPAIR_UNRELATED_CHANGE", "v3 fact change exceeds the committed field allowlist")
                changed.extend("update-fact:" + identity + ":" + path for path in sorted(paths))

        changed_ids = {
            item["id"] for identity, item in before_maps["facts"].items()
            if identity in after_maps["facts"] and not same_json_value(item, after_maps["facts"][identity])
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
    if not isinstance(policy, dict) or policy.get("schemaVersion") != 2:
        raise DocumentError("INVALID_REPAIR_POLICY", "catalogue repair policy must use the v3 schema")
    return _validate_v3_repair(
        scenario, candidate, root=root, inventory=inventory, policy=policy,
    )
