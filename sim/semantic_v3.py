"""NetworkDocument v3: protocol-neutral graph and schema-driven network facts.

One canonical identity/relationship model describes physical and logical network
resources. Protocol models are data in a versioned fact schema catalogue, never
hardcoded top-level collections. Engine adapters are independently registered.
Unknown kinds remain source-faithful documentation and always fail closed when
compiled. No Python network simulation takes place here.
"""
from __future__ import annotations

import copy
import json
import re
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Sequence

if TYPE_CHECKING:
    from .binding_registry import GraphBindingContract

from .domain import (
    DocumentError, ID_RE, MAX_DOCUMENT_DEVICES, MAX_DOCUMENT_INTERFACES,
    MAX_DOCUMENT_LINKS, NED_TYPE_RE, PARAMETER_RE, TIME_RE,
    validate_document, validate_ini_value,
)
from .fact_schema import (
    KIND_RE, MAX_FIELD_SCHEMA_DEPTH, SUPPORTED_FIELD_TYPES,
    _check_field_schema, _field, load_fact_catalogue,
)
# Stable ingress API remains here while migration is a separate layer.
from .v3_migration import (
    MIGRATION_COLLECTIONS, _legacy_topology, migrate_v1_to_v3, migrate_v2_to_v3,
)

ROOT = Path(__file__).resolve().parents[1]
FACT_SCHEMAS_PATH = ROOT / "capabilities" / "fact-model-v3.json"
ROLE_RE = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)*$")
MAX_GRAPH_FACTS = 50_000
MAX_GRAPH_REFS = 100_000

def _error(code: str, message: str, path: str = "$") -> None:
    raise DocumentError(code, message, path)


def _mapping(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _error("INVALID_GRAPH", "expected object", path)
    return value


def _shape(value: dict[str, Any], required: set[str], optional: set[str], path: str) -> None:
    unknown = set(value) - required - optional
    missing = required - set(value)
    if unknown or missing:
        _error("INVALID_GRAPH_FIELDS", f"missing {sorted(missing)}; unexpected {sorted(unknown)}", path)


def _id(value: Any, path: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        _error("INVALID_IDENTIFIER", "identifier must be stable ASCII", path)
    return value


def _kind(value: Any, path: str) -> str:
    if not isinstance(value, str) or not KIND_RE.fullmatch(value) or len(value) > 160:
        _error("INVALID_KIND", "type must be a namespaced lower-case identifier", path)
    return value


def _unique(items: Any, path: str, ids: set[str]) -> dict[str, dict[str, Any]]:
    if not isinstance(items, list):
        _error("INVALID_GRAPH", "expected array", path)
    result: dict[str, dict[str, Any]] = {}
    for index, value in enumerate(items):
        item = _mapping(value, f"{path}[{index}]")
        identity = _id(item.get("id"), f"{path}[{index}].id")
        if identity in ids:
            _error("DUPLICATE_ID", "graph IDs are globally unique across elements, relations and facts", path)
        ids.add(identity)
        source = item.get("sourceIdentity")
        if source is not None:
            source = _mapping(source, f"{path}[{index}].sourceIdentity")
            _shape(source, {"collection", "id"}, set(), f"{path}[{index}].sourceIdentity")
            if source["collection"] not in MIGRATION_COLLECTIONS:
                _error("INVALID_SOURCE_IDENTITY", "unknown migration source collection", path)
            _id(source["id"], f"{path}[{index}].sourceIdentity.id")
        result[identity] = item
    return result


def _schema_catalogue() -> dict[str, Any]:
    """Resolve the current schema path on every call (also for test fixtures)."""
    return load_fact_catalogue(FACT_SCHEMAS_PATH)


def _validate_fact(
    fact: dict[str, Any], elements: dict[str, dict[str, Any]],
    relations: dict[str, dict[str, Any]], facts: dict[str, dict[str, Any]], catalogue: dict[str, Any],
    unique_values: dict[tuple[str, str], set[tuple[Any, ...]]],
    role_targets: dict[tuple[str, str], list[str]],
    path: str,
) -> None:
    _shape(fact, {"id", "kind", "kindVersion", "data", "references"}, {"ownerId", "sourceIdentity"}, path)
    kind = _kind(fact["kind"], path + ".kind")
    if type(fact["kindVersion"]) is not int or fact["kindVersion"] < 1 or fact["kindVersion"] > 65535:
        _error("INVALID_FACT_VERSION", "kindVersion must be positive bounded integer", path)
    schema_key = kind + "@" + str(fact["kindVersion"])
    data = _mapping(fact["data"], path + ".data")
    refs = fact["references"]
    if not isinstance(refs, list):
        _error("INVALID_FACT_REFERENCE", "references must be an array", path)
    owner = fact.get("ownerId")
    if owner is not None and owner not in elements and owner not in relations and owner not in facts:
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
            signature = tuple(json.dumps(data.get(key), sort_keys=True,
                                         ensure_ascii=False, separators=(",", ":"))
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


def validate_v3(value: Any, inventory: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Fail closed on graph corruption, source loss and malformed known facts.

    Unknown namespaced kinds are preservable, not asserted to be supported.
    """
    doc = _mapping(value, "$")
    _shape(doc, {"schemaVersion", "id", "revision", "elements", "relations", "facts",
                 "simulation", "inetOverrides"}, {"provenance", "migrationMetadata"}, "$")
    if doc["schemaVersion"] != 3:
        _error("UNSUPPORTED_SCHEMA", "expected NetworkDocument version 3")
    if "migrationMetadata" in doc:
        metadata = _mapping(doc["migrationMetadata"], "$.migrationMetadata")
        _shape(metadata, {"sourceSchemaVersion", "namingPolicy"}, set(), "$.migrationMetadata")
        if (type(metadata["sourceSchemaVersion"]) is not int
                or metadata["sourceSchemaVersion"] not in {1, 2}
                or metadata["namingPolicy"] != "legacy-ordered-v1"):
            _error("INVALID_MIGRATION_METADATA", "only explicit legacy naming migration is supported")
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

    parents: dict[str, str] = {}
    bindings: set[tuple[str, str, int]] = set()
    wlan_bindings: set[tuple[str, int]] = set()
    gate_expectations: set[tuple[str, str, int]] = set()
    functional_vector_expectations: set[tuple[str, str, int]] = set()
    total_bound_gates = 0
    physical_ports: set[str] = set()
    scalar_ports: set[str] = set()
    scalar_gate_bindings: set[tuple[str, str, int | None]] = set()
    functional_vector_bindings: set[tuple[str, str, int]] = set()
    functional_gate_directions: dict[tuple[str, str], str] = {}
    # Multiple indexed resources legitimately share one NED gate name, but
    # a scalar resource and an indexed resource MUST NOT claim that same
    # name inside one functional module. EngineIR uses one gate-name key and
    # otherwise would silently discard the conflicting source gate identity.
    functional_gate_shapes: dict[tuple[str, str], bool] = {}
    for element in elements.values():
        _shape(element, {"id", "kind", "properties"}, {"parentId", "sourceIdentity"}, "$.elements")
        kind = _kind(element["kind"], "$.elements.kind")
        properties = _mapping(element["properties"], "$.elements.properties")
        parent = element.get("parentId")
        if parent is not None:
            if parent not in elements or parent == element["id"]:
                _error("MISSING_REFERENCE", "element parent is missing or self-referential")
            parents[element["id"]] = parent
        if kind == "network.group":
            # A source-faithful, generated NED compound container, not a
            # vendor device or existing INET module with editable internals.
            if properties:
                _error("INVALID_GROUP", "generated compound groups cannot declare inferred engine parameters")
            if parent is not None and elements[parent]["kind"] != "network.group":
                _error("INVALID_GROUP", "compound group can only belong to another group")
        if kind == "network.device" and "vendorProfile" in properties:
            from .vendor_binding import PROFILE_RE
            profile = properties["vendorProfile"]
            if not isinstance(profile, str) or not PROFILE_RE.fullmatch(profile):
                _error("INVALID_VENDOR_PROFILE",
                       "vendor behavior profile must have a versioned namespaced identifier",
                       "$.elements.properties.vendorProfile")
        if kind in {"network.device", "network.module"} and "binding" in properties:
            binding = _mapping(properties["binding"], "$.elements.properties.binding")
            if set(binding) - {"engine", "nedType", "nedName", "gateSizes", "parameters", "nedPosition", "modelContract"}:
                _error("INVALID_BINDING", "unexpected physical engine binding fields")
            if "modelContract" in binding:
                from .ned_source_classification import CONTRACT_ID
                if (kind not in {"network.device", "network.module"}
                        or binding["modelContract"] != CONTRACT_ID):
                    _error("INVALID_MODEL_CONTRACT",
                           "unknown general INET source-schema model contract")
            if "nedPosition" in binding:
                # A NED placement input is a model fact, not the draggable
                # UI/presentation layout. No inferred radio connectivity.
                position = binding["nedPosition"]
                if (not isinstance(position, dict) or set(position) != {"x", "y"}
                        or any(type(position[axis]) is not int
                               or not 0 <= position[axis] <= 100000
                               for axis in ("x", "y"))):
                    _error("INVALID_NED_POSITION",
                           "NED placement requires authored bounded integer x/y")
            if binding.get("engine") != "inet":
                _error("UNSUPPORTED_BINDING", "only explicit INET bindings are supported")
            if not isinstance(binding.get("gateSizes", {}), dict):
                _error("INVALID_GATE", "gateSizes must be an object")
            for gate, count in binding.get("gateSizes", {}).items():
                if type(count) is not int or count < 0 or count > MAX_DOCUMENT_INTERFACES:
                    _error("INVALID_GATE", "invalid gate count")
                total_bound_gates += count
                if total_bound_gates > MAX_DOCUMENT_INTERFACES:
                    _error("RESOURCE_LIMIT", "physical gate budget exceeded")
                # A device gate vector represents an INET physical interface;
                # a functional module vector represents index-addressed NED
                # input/output gates. Do not equate these two domains.
                expected = (gate_expectations if kind == "network.device"
                            else functional_vector_expectations)
                expected.update((element["id"], gate, i) for i in range(count))
        if kind == "network.gate":
            if parent is None or elements[parent]["kind"] not in {"network.module", "network.group"}:
                _error("INVALID_GATE", "NED gates must belong to a functional module or generated group")
            group_boundary = elements[parent]["kind"] == "network.group"
            if set(properties) != {"direction", "binding"}:
                _error("INVALID_GATE", "scalar NED gate requires explicit direction and binding")
            direction = properties["direction"]
            binding = _mapping(properties["binding"], "$.elements.properties.binding")
            from .domain import GATE_RE
            if (direction not in ({"input", "output", "inout"} if group_boundary
                                   else {"input", "output"})
                    or not isinstance(binding.get("gate"), str)
                    or not GATE_RE.fullmatch(binding["gate"])):
                _error("INVALID_GATE", "invalid explicit NED gate binding")
            if group_boundary and direction == "inout":
                # NED inout is a matched pair of physical input/output halves.
                # Media is explicitly authored; no guessed Ethernet or PPP.
                if (set(binding) != {"gate", "mediaKind"}
                        or binding["mediaKind"] not in {"network.ethernet", "network.ppp"}):
                    _error("INVALID_BOUNDARY_GATE",
                           "inout compound gate requires an explicit verified media family")
            elif set(binding) not in ({"gate"}, {"gate", "index"}):
                _error("INVALID_GATE", "functional NED gate cannot claim a physical media family")
            has_index = "index" in binding
            index = binding.get("index")
            if has_index and (type(index) is not int or index < 0):
                _error("INVALID_GATE", "NED vector gate index must be a nonnegative integer")
            if group_boundary and has_index:
                _error("INVALID_BOUNDARY_GATE", "generated group boundaries support explicit scalar gates only")
            if not group_boundary:
                shape_key = (parent, binding["gate"])
                prior_shape = functional_gate_shapes.get(shape_key)
                if prior_shape is not None and prior_shape != has_index:
                    _error(
                        "AMBIGUOUS_GATE_SHAPE",
                        "one functional NED gate name cannot be both scalar and vector",
                        "$.elements",
                    )
                functional_gate_shapes[shape_key] = has_index
            key = (parent, binding["gate"], index)
            if key in scalar_gate_bindings:
                _error("DUPLICATE_BINDING", "same functional module gate/index bound twice")
            scalar_gate_bindings.add(key)
            if has_index:
                functional_vector_bindings.add((parent, binding["gate"], index))
            name_key = (parent, binding["gate"])
            previous_direction = functional_gate_directions.get(name_key)
            if previous_direction is not None and previous_direction != direction:
                _error("INVALID_GATE_DIRECTION", "a NED gate vector has one declared direction")
            functional_gate_directions[name_key] = direction
            if group_boundary and direction == "inout":
                physical_ports.add(element["id"])
            else:
                scalar_ports.add(element["id"])
        if kind == "network.interface":
            if parent is None or elements[parent]["kind"] != "network.device":
                _error("INVALID_INTERFACE", "network interfaces must belong to a device")
            if not isinstance(properties.get("adminState"), str) or properties["adminState"] not in {"up", "down"}:
                _error("INVALID_INTERFACE", "invalid administrative state")
            _kind(properties.get("mediaKind"), "$.elements.properties.mediaKind")
            binding = properties.get("binding")
            if binding is not None:
                binding = _mapping(binding, "$.elements.properties.binding")
                if properties["mediaKind"] == "network.wlan":
                    # WLAN is a logical INET wlan[index], NOT a cGate or NED
                    # cable endpoint. Only the version-pinned execution
                    # registry can decide which node/index is supported.
                    if (set(binding) != {"wlanIndex"}
                            or type(binding["wlanIndex"]) is not int
                            or binding["wlanIndex"] < 0):
                        _error("INVALID_BINDING",
                               "WLAN interface requires only nonnegative wlanIndex")
                    key = (parent, binding["wlanIndex"])
                    if key in wlan_bindings:
                        _error("DUPLICATE_BINDING", "same WLAN logical interface index declared twice")
                    wlan_bindings.add(key)
                    continue
                if set(binding) != {"gate", "index"}:
                    _error("INVALID_BINDING", "physical interface binding needs only gate and index")
                gate, index = binding.get("gate"), binding.get("index")
                if not isinstance(gate, str) or type(index) is not int or index < 0:
                    _error("INVALID_GATE", "invalid interface gate")
                if (parent, gate, index) in bindings:
                    _error("DUPLICATE_BINDING", "two interfaces bind the same INET gate")
                bindings.add((parent, gate, index))
                physical_ports.add(element["id"])

    if bindings != gate_expectations:
        # Physical ports must exactly materialize the explicit INET gate vector.
        _error("UNBOUND_INTERFACE", "INET physical gate objects must match declared gates exactly")
    if functional_vector_bindings != functional_vector_expectations:
        # An index cannot be fabricated or silently skipped: the vector's
        # declared size and individual source graph gate IDs agree exactly.
        _error("UNBOUND_INTERFACE", "functional NED vector gates must match declared indices exactly")
    occupied: set[str] = set()
    for relation in relations.values():
        _shape(relation, {"id", "kind", "sourceId", "targetId", "properties"}, {"sourceIdentity"}, "$.relations")
        kind = _kind(relation["kind"], "$.relations.kind")
        source, target = relation["sourceId"], relation["targetId"]
        if source not in elements or target not in elements or source == target:
            _error("MISSING_REFERENCE", "relation endpoint missing or identical")
        _mapping(relation["properties"], "$.relations.properties")
        if kind in {"network.physical-link", "network.directed-connection"}:
            props = relation["properties"]
            if set(props) - {"channelType", "channelParameters", "channelModelContract", "scopeGroupId"}:
                _error("INVALID_LINK", "unsupported NED connection attributes")
            if "channelModelContract" in props:
                from .ned_source_classification import CONTRACT_ID
                if (kind != "network.directed-connection"
                        or props["channelModelContract"] != CONTRACT_ID):
                    _error("INVALID_CHANNEL_CONTRACT",
                           "generic source-schema channels require an explicit directed connection")
            boundary_endpoints = [
                identity for identity in (source, target)
                if elements[identity]["kind"] == "network.gate"
                and elements[elements[identity]["parentId"]]["kind"] == "network.group"
            ]
            if "scopeGroupId" in props:
                scope = props["scopeGroupId"]
                if (not boundary_endpoints
                        or (scope is not None and
                            (not isinstance(scope, str) or scope not in elements
                             or elements[scope]["kind"] != "network.group"))):
                    _error("INVALID_LINK_SCOPE", "boundary link requires a declared generated group scope")
            elif boundary_endpoints:
                _error("HIERARCHY_BOUNDARY", "every group-boundary arc needs an explicit scopeGroupId")
            if kind == "network.physical-link":
                if source not in physical_ports or target not in physical_ports:
                    _error("INVALID_LINK", "cable endpoints require explicit physical INET gates")
            else:
                if source not in scalar_ports or target not in scalar_ports:
                    _error("INVALID_LINK", "directed NED connections require explicit scalar gates")
                for port_id, direction in ((source, "output"), (target, "input")):
                    if (port_id not in boundary_endpoints
                            and elements[port_id]["properties"]["direction"] != direction):
                        _error("INVALID_GATE_DIRECTION",
                               "directed NED source must be output and target input")
            # A generated compound gate is allowed exactly one *inside* and
            # one *outside* connection. EngineIR separately validates these
            # two sides against the explicit scope; it cannot be flattened.
            regular = (set((source, target)) - set(boundary_endpoints))
            if occupied & regular:
                _error("DUPLICATE_INTERFACE_LINK", "one NED gate has multiple simultaneous connections")
            occupied.update(regular)

    simulation = _mapping(doc["simulation"], "$.simulation")
    _shape(simulation, {"simTimeLimit", "seed"}, {"nativeRoot"}, "$.simulation")
    if not isinstance(simulation["simTimeLimit"], str) or not TIME_RE.fullmatch(simulation["simTimeLimit"]):
        _error("INVALID_DURATION", "invalid simulation duration")
    if type(simulation["seed"]) is not int or simulation["seed"] < 0:
        _error("INVALID_SEED", "invalid simulation seed")
    overrides = _mapping(doc["inetOverrides"], "$.inetOverrides")
    _shape(overrides, {"settings", "status"}, set(), "$.inetOverrides")
    if not isinstance(overrides["settings"], list) or overrides["status"] not in {"NO_OVERRIDES", "NOT_SEMANTICALLY_BOUND"}:
        _error("INVALID_OVERRIDE", "invalid override contract")
    if overrides["status"] == "NO_OVERRIDES" and overrides["settings"]:
        _error("DUPLICATE_SEMANTIC_AUTHORITY", "NO_OVERRIDES cannot contain settings")
    if "nativeRoot" in simulation:
        root = _mapping(simulation["nativeRoot"], "$.simulation.nativeRoot")
        _shape(root, {"nedType", "modelContract"}, {"parameters", "moduleParameters", "icmpProbe", "icmpProbes"},
               "$.simulation.nativeRoot")
        from .ned_source_classification import (
            CONTRACT_ID, MAX_MODEL_PARAMETERS, _validate_generic_parameters,
            get_generic_model_contract,
        )
        if root["modelContract"] != CONTRACT_ID:
            _error("INVALID_MODEL_CONTRACT", "unknown pinned native root contract",
                   "$.simulation.nativeRoot.modelContract")
        name = root["nedType"]
        if not isinstance(name, str) or not NED_TYPE_RE.fullmatch(name):
            _error("INVALID_ROOT_TYPE", "native root needs a qualified NED type",
                   "$.simulation.nativeRoot.nedType")
        params = _mapping(root.get("parameters", {}), "$.simulation.nativeRoot.parameters")
        if len(params) > MAX_MODEL_PARAMETERS:
            _error("RESOURCE_LIMIT", "too many native root parameters")
        for key, value in params.items():
            if not isinstance(key, str) or not PARAMETER_RE.fullmatch(key):
                _error("INVALID_NED_PARAMETER", "native root parameter name is invalid")
            validate_ini_value(value, "$.simulation.nativeRoot.parameters." + key)
        # Submodule configuration is strictly source-owned. No path,
        # vector element or conditional child is inferred from a UI position.
        from .native_root_contract import (
            MAX_NATIVE_CHILDREN, MAX_NATIVE_CHILD_PARAMETERS, _PATH,
        )
        children = _mapping(root.get("moduleParameters", {}),
                            "$.simulation.nativeRoot.moduleParameters")
        if len(children) > MAX_NATIVE_CHILDREN:
            _error("RESOURCE_LIMIT", "too many native root submodules")
        for slot, raw in children.items():
            if not isinstance(slot, str) or not _PATH.fullmatch(slot):
                _error("INVALID_ROOT_CHILD",
                       "native module path must contain 1-4 scalar NED slots")
            child_params = _mapping(
                raw, "$.simulation.nativeRoot.moduleParameters." + slot)
            if len(child_params) > MAX_NATIVE_CHILD_PARAMETERS:
                _error("RESOURCE_LIMIT", "too many native submodule parameters")
            for key, value in child_params.items():
                if not isinstance(key, str) or not PARAMETER_RE.fullmatch(key):
                    _error("INVALID_NED_PARAMETER", "native submodule parameter name is invalid")
                validate_ini_value(value, "$.simulation.nativeRoot.moduleParameters." + slot)
        if "icmpProbe" in root and "icmpProbes" in root:
            _error("DUPLICATE_SEMANTIC_AUTHORITY", "only one native ICMP contract may own the host apps")
        if "icmpProbe" in root:
            from .native_root_contract import validate_native_icmp_probe
            validate_native_icmp_probe(name, root["icmpProbe"], children)
        if "icmpProbes" in root:
            from .native_root_contract import validate_native_icmp_probes
            validate_native_icmp_probes(name, root["icmpProbes"], children)
        # Native NED already owns the complete internal hierarchy. Mixing
        # source-authored graph elements or free-form INI would invent an
        # unsupported attachment/ownership mechanism.
        if elements or relations or facts:
            _error("ROOT_GRAPH_CONFLICT",
                   "native root cannot be combined with generated graph resources")
        if overrides["settings"]:
            _error("UNOWNED_MODEL_OVERRIDE",
                   "native root accepts typed parameters, not unrestricted INI overrides")
        if inventory is not None:
            model = get_generic_model_contract(name, inventory)
            if model["kind"] != "network":
                _error("INVALID_ROOT_TYPE", "native root must be a NED network declaration")
            _validate_generic_parameters(model, params)

    catalogue = _schema_catalogue()
    unique_values: dict[tuple[str, str], set[tuple[Any, ...]]] = defaultdict(set)
    role_targets: dict[tuple[str, str], list[str]] = defaultdict(list)
    ref_count = sum(len(f["references"]) for f in facts.values() if isinstance(f.get("references"), list))
    if ref_count > MAX_GRAPH_REFS:
        _error("RESOURCE_LIMIT", "too many graph references")
    for fact in facts.values():
        _validate_fact(fact, elements, relations, facts, catalogue, unique_values, role_targets, "$.facts")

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
    # Cross-fact constraints remain declarative and attach to schema entries.
    for kind, schema in catalogue.items():
        for rule in schema.get("exclusiveRoles", []):
            left, right = rule["role"], rule["conflictsWith"]
            refs = role_targets.get((kind, left), [])
            other = role_targets.get((kind, right), [])
            if (len(refs) != len(set(refs)) if left == right else bool(set(refs) & set(other))):
                _error("CONFLICTING_MEMBERSHIP", "declarative reference exclusivity violated")
    # Cross-fact source contracts are non-executable and protocol-owned.
    from .source_semantic_contracts import validate_source_semantic_contracts
    validate_source_semantic_contracts(doc)
    # Validate native physical IR without the v1 validator or a legacy document.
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
    doc = validate_v3(document, inventory)
    from .binding_registry import project_v3_network
    from .engine_ir import EngineIR
    return project_v3_network(doc, EngineIR.from_graph(doc), inventory,
                              bindings=bindings)


def project_v3_physical_only(document: Any, inventory: Mapping[str, Any]) -> dict[str, Any]:
    """For exact v1 fixture roundtrip proof; *not* an executable endorsement."""
    return validate_document(_legacy_topology(validate_v3(document, inventory)), inventory)
