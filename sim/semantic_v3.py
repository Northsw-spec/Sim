"""NetworkDocument v3: protocol-neutral graph and schema-driven network facts.

One canonical identity/relationship model describes physical and logical network
resources. Protocol models are data in a versioned fact schema catalogue, never
hardcoded top-level collections. Engine adapters are independently registered.
Unknown kinds remain source-faithful documentation and always fail closed when
compiled. No Python network simulation takes place here.
"""
from __future__ import annotations

import copy
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Sequence

if TYPE_CHECKING:
    from .binding_registry import GraphBindingContract
    from .engine_ir import EngineIR

from .domain import (
    MAX_DOCUMENT_DEVICES, MAX_DOCUMENT_INTERFACES,
    MAX_DOCUMENT_LINKS, TIME_RE,
)
from .json_contract import check_json_complexity
from .v3_structure import Records, _error, _id, _kind, _mapping, _reference_id, _shape, _unique
from .v3_topology import validate_topology
from .fact_schema import (
    KIND_RE, ROLE_RE, MAX_FIELD_SCHEMA_DEPTH, SUPPORTED_FIELD_TYPES,
    _check_field_schema, _field, field_identity, load_fact_catalogue,
)
ROOT = Path(__file__).resolve().parents[1]
FACT_SCHEMAS_PATH = ROOT / "capabilities" / "fact-model-v3.json"
MAX_GRAPH_FACTS = 50_000
MAX_GRAPH_REFS = 100_000


def load_current_fact_catalogue() -> dict[str, Any]:
    """Resolve the current schema path on every call (also for test fixtures)."""
    return load_fact_catalogue(FACT_SCHEMAS_PATH)


def _validate_fact(
    fact: dict[str, Any], elements: dict[str, dict[str, Any]],
    relations: dict[str, dict[str, Any]], facts: dict[str, dict[str, Any]], catalogue: dict[str, Any],
    unique_values: dict[tuple[str, str], set[tuple[Any, ...]]],
    role_targets: dict[tuple[str, str], list[str]],
    path: str,
) -> None:
    _shape(fact, {"id", "kind", "kindVersion", "data", "references"}, {"ownerId"}, path)
    kind = _kind(fact["kind"], path + ".kind")
    if type(fact["kindVersion"]) is not int or fact["kindVersion"] < 1 or fact["kindVersion"] > 65535:
        _error("INVALID_FACT_VERSION", "kindVersion must be positive bounded integer", path)
    schema_key = kind + "@" + str(fact["kindVersion"])
    data = _mapping(fact["data"], path + ".data")
    refs = fact["references"]
    if not isinstance(refs, list):
        _error("INVALID_FACT_REFERENCE", "references must be an array", path)
    owner = fact.get("ownerId")
    if owner is not None:
        owner = _reference_id(owner, path + ".ownerId")
        if owner not in elements and owner not in relations and owner not in facts:
            _error("MISSING_REFERENCE", "fact owner does not exist", path)
    schema = catalogue.get(schema_key)
    if schema is not None:
        allowed_owners = schema.get("ownerKinds", [])
        if owner is None and allowed_owners or owner is not None and (
            (elements.get(owner) or relations.get(owner) or {}).get("kind") not in allowed_owners
        ):
            _error("INVALID_FACT_OWNER", "fact has an incompatible owner", path)
        fields = schema.get("fields", {})
        if (not schema.get("arbitraryData") and set(data) - set(fields)) or set(schema.get("required", [])) - set(data):
            _error("INVALID_FACT_VALUE", "unknown or missing fact data properties", path)
        for key, value in data.items():
            if key in fields:
                _field(value, fields[key], path + ".data." + key)
        for group in schema.get("uniqueFields", []):
            value_key = (schema_key, ",".join(group))
            # Canonical, JSON-safe uniqueness works for both scalar and
            # structured schema fields; dict/list values must not crash the API.
            signature = tuple(field_identity(data.get(key), fields.get(key))
                              for key in group)
            if signature in unique_values[value_key]:
                _error("DUPLICATE_FACT", "fact uniqueness constraint violated", path)
            unique_values[value_key].add(signature)

    seen_refs: set[tuple[str, str]] = set()
    allowed_roles = schema.get("roles", {}) if schema is not None else None
    role_counts: dict[str, int] = defaultdict(int)
    for index, reference in enumerate(refs):
        ref = _mapping(reference, f"{path}.references[{index}]")
        _shape(ref, {"role", "targetId"}, set(), path + ".references")
        role = reference["role"]
        if not isinstance(role, str) or not ROLE_RE.fullmatch(role):
            _error("INVALID_FACT_REFERENCE", "reference role must be a stable name", path)
        target = _id(reference["targetId"], path + ".references.targetId")
        if target not in elements and target not in facts:
            _error("MISSING_REFERENCE", "fact reference target does not exist", path)
        if (role, target) in seen_refs:
            _error("DUPLICATE_FACT_REFERENCE", "duplicate role-target reference", path)
        seen_refs.add((role, target))
        role_counts[role] += 1
        if allowed_roles is not None:
            role_def = allowed_roles.get(role)
            if role_def is None:
                _error("INVALID_FACT_REFERENCE", "reference role is not in the fact schema", path)
            target_kind = elements[target]["kind"] if target in elements else facts[target]["kind"]
            if target_kind not in role_def["targetKinds"]:
                _error("INVALID_FACT_REFERENCE", "reference target has wrong kind", path)
            if role_def.get("sameOwner"):
                target_owner = (elements[target].get("parentId") if target in elements
                                else facts[target].get("ownerId"))
                if target_owner != owner:
                    _error("INVALID_FACT_REFERENCE",
                           "referenced resource or fact belongs to a different owner", path)
        role_targets[(schema_key, role)].append(target)
    if allowed_roles is not None:
        for role, definition in allowed_roles.items():
            count = role_counts[role]
            if count < definition.get("minimum", 0) or count > definition.get("maximum", MAX_GRAPH_REFS):
                _error("INVALID_FACT_REFERENCE", "incorrect reference cardinality", path)


def _index_document(value: Any) -> tuple[dict[str, Any], Records, Records, Records]:
    doc = _mapping(value, "$")
    _shape(doc, {"schemaVersion", "id", "revision", "elements", "relations", "facts",
                 "simulation", "inetOverrides"}, {"provenance"}, "$")
    if type(doc["schemaVersion"]) is not int or doc["schemaVersion"] != 3:
        _error("UNSUPPORTED_SCHEMA", "expected NetworkDocument version 3")
    _id(doc["id"], "$.id")
    if type(doc["revision"]) is not int or doc["revision"] < 0:
        _error("INVALID_REVISION", "invalid document revision")
    if not isinstance(doc["elements"], list) or len(doc["elements"]) > MAX_DOCUMENT_DEVICES + MAX_DOCUMENT_INTERFACES + MAX_GRAPH_FACTS:
        _error("RESOURCE_LIMIT", "too many graph elements")
    if not isinstance(doc["relations"], list) or len(doc["relations"]) > MAX_DOCUMENT_LINKS + MAX_GRAPH_REFS:
        _error("RESOURCE_LIMIT", "too many graph relations")
    if not isinstance(doc["facts"], list) or len(doc["facts"]) > MAX_GRAPH_FACTS:
        _error("RESOURCE_LIMIT", "too many graph facts")
    ids: set[str] = set()
    elements = _unique(doc["elements"], "$.elements", ids)
    relations = _unique(doc["relations"], "$.relations", ids)
    facts = _unique(doc["facts"], "$.facts", ids)
    if len(elements) + len(relations) + len(facts) > MAX_GRAPH_FACTS + MAX_GRAPH_REFS:
        _error("RESOURCE_LIMIT", "graph exceeds total object budget")
    return doc, elements, relations, facts


def _validate_simulation(
    doc: dict[str, Any], inventory: Mapping[str, Any] | None,
) -> None:
    simulation = _mapping(doc["simulation"], "$.simulation")
    _shape(simulation, {"simTimeLimit", "seed"}, {"nativeRoot"}, "$.simulation")
    if not isinstance(simulation["simTimeLimit"], str) or not TIME_RE.fullmatch(simulation["simTimeLimit"]):
        _error("INVALID_DURATION", "invalid simulation duration")
    if type(simulation["seed"]) is not int or simulation["seed"] < 0:
        _error("INVALID_SEED", "invalid simulation seed")
    overrides = _mapping(doc["inetOverrides"], "$.inetOverrides")
    _shape(overrides, {"settings", "status"}, set(), "$.inetOverrides")
    if (not isinstance(overrides["settings"], list)
            or not isinstance(overrides["status"], str)
            or overrides["status"] not in {"NO_OVERRIDES", "NOT_SEMANTICALLY_BOUND"}):
        _error("INVALID_OVERRIDE", "invalid override contract")
    if overrides["status"] == "NO_OVERRIDES" and overrides["settings"]:
        _error("DUPLICATE_SEMANTIC_AUTHORITY", "NO_OVERRIDES cannot contain settings")
    if "nativeRoot" in simulation:
        from .v3_native_root import validate_root_document
        validate_root_document(simulation["nativeRoot"], doc, inventory)


def _validate_ownership(parents: dict[str, str], elements: Records, facts: Records) -> None:
    # One ownership invariant for physical resources and extensible protocol
    # facts alike. Cross-fact references may form protocol graphs; ownerId and
    # parentId form a strict DAG and can never point back to their descendants.
    owners = dict(parents)
    for fact in facts.values():
        if fact.get("ownerId") in facts:
            owners[fact["id"]] = fact["ownerId"]
    resolved: set[str] = set()
    for identity in owners:
        visited: set[str] = set()
        current = identity
        while current in owners and current not in resolved:
            if current in visited:
                code = "CYCLIC_PARENT" if current in elements else "CYCLIC_OWNER"
                _error(code, "ownership must be acyclic across resources and facts")
            visited.add(current)
            current = owners[current]
        resolved.update(visited)


def _validate_facts(
    elements: Records, relations: Records, facts: Records, parents: dict[str, str],
) -> None:
    catalogue = load_current_fact_catalogue()
    unique_values: dict[tuple[str, str], set[tuple[Any, ...]]] = defaultdict(set)
    role_targets: dict[tuple[str, str], list[str]] = defaultdict(list)
    ref_count = sum(len(f["references"]) for f in facts.values() if isinstance(f.get("references"), list))
    if ref_count > MAX_GRAPH_REFS:
        _error("RESOURCE_LIMIT", "too many graph references")
    for fact in facts.values():
        _validate_fact(fact, elements, relations, facts, catalogue, unique_values, role_targets, "$.facts")
    _validate_ownership(parents, elements, facts)
    # Cross-fact constraints remain declarative and attach to schema entries.
    for kind, schema in catalogue.items():
        for rule in schema.get("exclusiveRoles", []):
            left, right = rule["role"], rule["conflictsWith"]
            refs = role_targets.get((kind, left), [])
            other = role_targets.get((kind, right), [])
            if (len(refs) != len(set(refs)) if left == right else bool(set(refs) & set(other))):
                _error("CONFLICTING_MEMBERSHIP", "declarative reference exclusivity violated")


def validate_v3(value: Any, inventory: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Fail closed on graph corruption, source loss and malformed known facts.

    Unknown namespaced kinds are preservable, not asserted to be supported.
    """
    try:
        check_json_complexity(value)
    except ValueError as error:
        _error("RESOURCE_LIMIT", str(error))
    doc, elements, relations, facts = _index_document(value)
    parents = validate_topology(elements, relations)
    _validate_simulation(doc, inventory)
    _validate_facts(elements, relations, facts, parents)
    # Cross-fact source contracts are non-executable and protocol-owned.
    from .source_semantic_contracts import validate_source_semantic_contracts
    validate_source_semantic_contracts(doc)
    # Validate native physical IR directly from the canonical v3 graph.
    # Unbound logical resources and contradictory *explicit* gate sizing
    # remain preservable source facts; final execution and compilation still
    # enforce all gate-size authority conflicts after adapter projection.
    from .engine_ir import EngineIR, validate_engine_ir
    validate_engine_ir(
        EngineIR.from_graph(doc), inventory,
        enforce_gate_size_authority=False,
    )
    return copy.deepcopy(doc)


def project_v3_for_engine(
    document: Any, inventory: Mapping[str, Any],
    *, bindings: "Sequence[GraphBindingContract] | None" = None,
) -> "EngineIR":
    # Keep direct compiler clients on the same adapter-owned historical-source
    # normalization and strict canonical validation path as the application.
    from .domain import validate_document
    doc = validate_document(document, inventory, bindings=bindings)
    # Unknown source kinds can be preserved as documentation. Execution
    # requires a registered source schema even when an adapter is supplied.
    claimed = {fact["kind"] + "@" + str(fact["kindVersion"])
               for fact in doc["facts"]}
    root = doc.get("simulation", {}).get("nativeRoot") or {}
    claimed.update(app["kind"] + "@" + str(app["kindVersion"])
                   for app in root.get("applications", ()))
    from .binding_registry import GRAPH_BINDINGS, GraphBindingContract, project_v3_network
    registrations = GRAPH_BINDINGS if bindings is None else bindings
    registered = {kind for item in registrations
                  if type(item) is GraphBindingContract
                  and type(item.kinds) is frozenset
                  and type(item.native_root_app_kinds) is frozenset
                  for kind in item.kinds | item.native_root_app_kinds}
    missing = (claimed & registered) - load_current_fact_catalogue().keys()
    if missing:
        _error("INVALID_BINDING_REGISTRY",
               "executable claims lack source schemas: " + ", ".join(sorted(missing)))
    from .engine_ir import EngineIR
    return project_v3_network(doc, EngineIR.from_graph(doc), inventory,
                              bindings=bindings)
