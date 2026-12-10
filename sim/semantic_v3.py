"""NetworkDocument v3: protocol-neutral graph and schema-driven network facts.

One canonical identity/relationship model describes physical and logical network
resources. Protocol models are data in a versioned fact schema catalogue, never
hardcoded top-level collections. Engine adapters are independently registered.
Unknown kinds remain source-faithful documentation and always fail closed when
compiled. No Python network simulation takes place here.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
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
    MAX_DOCUMENT_LINKS, TIME_RE, validate_document,
)

ROOT = Path(__file__).resolve().parents[1]
FACT_SCHEMAS_PATH = ROOT / "capabilities" / "fact-model-v3.json"
KIND_RE = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$")
ROLE_RE = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)*$")
MAX_GRAPH_FACTS = 50_000
MAX_GRAPH_REFS = 100_000
MIGRATION_COLLECTIONS = (
    "devices", "interfaces", "links", "ipv4Addresses", "staticRoutes",
    "vlans", "ospfInstances", "services", "traffic", "faults",
)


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
    catalogue = json.loads(FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
    if catalogue.get("schemaVersion") != 1 or not isinstance(catalogue.get("kinds"), dict):
        _error("INVALID_FACT_CATALOGUE", "unsupported fact catalogue format")
    for key, definition in catalogue["kinds"].items():
        kind, sep, version = key.rpartition("@")
        if not sep or not KIND_RE.fullmatch(kind) or not version.isdecimal() or int(version) < 1 or not isinstance(definition, dict):
            _error("INVALID_FACT_CATALOGUE", "facts require namespaced kind@positive-integer-version")
        fields = definition.get("fields", {})
        if not isinstance(fields, dict) or len(fields) > 256:
            _error("INVALID_FACT_CATALOGUE", "fact field definitions must be bounded")
        for field_name, field_schema in fields.items():
            if not isinstance(field_name, str) or not field_name or len(field_name) > 128:
                _error("INVALID_FACT_CATALOGUE", "invalid field name")
            _check_field_schema(field_schema, key + "." + field_name)
    return catalogue["kinds"]


MAX_FIELD_SCHEMA_DEPTH = 12
SUPPORTED_FIELD_TYPES = frozenset({
    "string", "integer", "ipv4", "cidr4", "duration", "boolean", "object", "array",
})


def _check_field_schema(definition: Any, path: str, depth: int = 0) -> None:
    """Fail closed on ill-formed declarative constraints, including nested ones."""
    if depth > MAX_FIELD_SCHEMA_DEPTH or not isinstance(definition, dict):
        _error("INVALID_FACT_CATALOGUE", "field schema exceeds bounded depth or is not an object", path)
    kind = definition.get("type")
    allowed = {
        "string": {"type", "enum"},
        "integer": {"type", "minimum", "maximum", "enum"},
        "ipv4": {"type", "enum"}, "cidr4": {"type", "enum"},
        "duration": {"type", "enum"}, "boolean": {"type", "enum"},
        "object": {"type", "minProperties", "maxProperties", "values"},
        "array": {"type", "minItems", "maxItems", "items"},
    }
    if kind not in SUPPORTED_FIELD_TYPES or set(definition) - allowed[kind]:
        _error("INVALID_FACT_CATALOGUE", "unsupported field schema type or option", path)
    if "enum" in definition and (not isinstance(definition["enum"], list)
                                  or not 1 <= len(definition["enum"]) <= 256):
        _error("INVALID_FACT_CATALOGUE", "enum must be a nonempty bounded list", path)
    for lower, upper in (("minimum", "maximum"), ("minItems", "maxItems"),
                         ("minProperties", "maxProperties")):
        if lower in definition or upper in definition:
            low, high = definition.get(lower, 0), definition.get(upper, 2**31 - 1)
            if type(low) is not int or type(high) is not int or low < 0 or high < low:
                _error("INVALID_FACT_CATALOGUE", "invalid schema numeric bound", path)
    if kind == "array" and "items" in definition:
        _check_field_schema(definition["items"], path + ".items", depth + 1)
    if kind == "object" and "values" in definition:
        _check_field_schema(definition["values"], path + ".values", depth + 1)


def _field(value: Any, definition: dict[str, Any], path: str, depth: int = 0) -> None:
    """Recursive protocol-neutral value validator with explicit schema budgets."""
    if depth > MAX_FIELD_SCHEMA_DEPTH:
        _error("INVALID_FACT_VALUE", "nested fact schema exceeds depth budget", path)
    kind = definition["type"]
    if kind == "string":
        if not isinstance(value, str) or not value or len(value) > 8192:
            _error("INVALID_FACT_VALUE", "expected non-empty bounded string", path)
    elif kind == "integer":
        if type(value) is not int or value < definition.get("minimum", 0) or value > definition.get("maximum", 2**31 - 1):
            _error("INVALID_FACT_VALUE", "invalid integer range", path)
    elif kind in {"ipv4", "cidr4"}:
        try:
            if not isinstance(value, str):
                raise ValueError("not a string")
            if kind == "ipv4":
                ipaddress.IPv4Address(value)
            else:
                ipaddress.IPv4Network(value, strict=True)
        except ValueError as error:
            _error("INVALID_FACT_VALUE", str(error), path)
    elif kind == "duration":
        if not isinstance(value, str) or not TIME_RE.fullmatch(value):
            _error("INVALID_FACT_VALUE", "expected an explicit bounded duration", path)
    elif kind == "boolean":
        if type(value) is not bool:
            _error("INVALID_FACT_VALUE", "expected boolean", path)
    elif kind == "object":
        if not isinstance(value, dict):
            _error("INVALID_FACT_VALUE", "expected object", path)
        if not definition.get("minProperties", 0) <= len(value) <= definition.get("maxProperties", 2**31 - 1):
            _error("INVALID_FACT_VALUE", "object cardinality out of bounds", path)
        if "values" in definition:
            for name, child in value.items():
                _field(child, definition["values"], path + "." + name, depth + 1)
    elif kind == "array":
        if not isinstance(value, list):
            _error("INVALID_FACT_VALUE", "expected array", path)
        if not definition.get("minItems", 0) <= len(value) <= definition.get("maxItems", 2**31 - 1):
            _error("INVALID_FACT_VALUE", "array cardinality out of bounds", path)
        if "items" in definition:
            for index, child in enumerate(value):
                _field(child, definition["items"], f"{path}[{index}]", depth + 1)
    else:
        _error("INVALID_FACT_CATALOGUE", "unknown catalogue field type", path)
    if "enum" in definition and not any(
        type(item) is type(value) and item == value for item in definition["enum"]
    ):
        _error("INVALID_FACT_VALUE", "value outside schema enumeration", path)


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
            if set(binding) - {"engine", "nedType", "nedName", "gateSizes", "parameters", "nedPosition"}:
                _error("INVALID_BINDING", "unexpected physical engine binding fields")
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
            if set(props) - {"channelType", "channelParameters", "scopeGroupId"}:
                _error("INVALID_LINK", "unsupported NED connection attributes")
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
    _shape(simulation, {"simTimeLimit", "seed"}, set(), "$.simulation")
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


def _legacy_topology(doc: dict[str, Any]) -> dict[str, Any]:
    elements = {item["id"]: item for item in doc["elements"]}
    modules = []
    for element in doc["elements"]:
        if element["kind"] == "network.device" and "binding" in element["properties"]:
            binding = element["properties"]["binding"]
            modules.append({"id": element["id"], **copy.deepcopy({k: v for k, v in binding.items() if k != "engine"})})
    links = []
    for item in doc["relations"]:
        if item["kind"] != "network.physical-link":
            continue
        def endpoint(port_id: str) -> dict[str, Any]:
            port = elements[port_id]
            return {"moduleId": port["parentId"], "gate": port["properties"]["binding"]["gate"],
                    "index": port["properties"]["binding"]["index"]}
        links.append({"id": item.get("sourceIdentity", {}).get("id", item["id"]), "source": endpoint(item["sourceId"]),
                      "destination": endpoint(item["targetId"]), **copy.deepcopy(item["properties"])})
    legacy = {"schemaVersion": 1, "id": doc["id"], "revision": doc["revision"],
              "modules": modules, "links": links,
              "settings": copy.deepcopy(doc["inetOverrides"]["settings"]),
              "simTimeLimit": doc["simulation"]["simTimeLimit"], "seed": doc["simulation"]["seed"]}
    if "provenance" in doc:
        legacy["provenance"] = copy.deepcopy(doc["provenance"])
    return legacy


def migrate_v2_to_v3(document: Any, inventory: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Lossless, nonmutating v2 migration; retains all seven fact families."""
    from .semantic import validate_v2
    old = validate_v2(document, inventory)
    # v2 IDs were only unique inside their own collection. Map them into
    # one canonical graph namespace *before* generating any cross-reference.
    # Device IDs take priority because legacy NED/INI module references use
    # them verbatim. Source identities remain explicit on any remapped item.
    used: set[str] = set()
    ids: dict[tuple[str, str], str] = {}
    for collection in MIGRATION_COLLECTIONS:
        for item in old[collection]:
            original = item["id"]
            assigned = original
            if assigned in used:
                digest = hashlib.sha256((collection + "\0" + original).encode("utf-8")).hexdigest()[:20]
                assigned = "mig-" + digest
                number = 0
                while assigned in used:
                    number += 1
                    assigned = "mig-" + digest + "-" + str(number)
            used.add(assigned)
            ids[(collection, original)] = assigned

    def mapped(collection: str, source_id: str) -> str:
        return ids[(collection, source_id)]

    def trace(collection: str, source_id: str) -> dict[str, Any]:
        if mapped(collection, source_id) == source_id:
            return {}
        return {"sourceIdentity": {"collection": collection, "id": source_id}}

    elements = [
        {"id": mapped("devices", d["id"]), "kind": "network.device",
         "properties": {"binding": copy.deepcopy(d["binding"])}, **trace("devices", d["id"])}
        for d in old["devices"]
    ]
    elements += [
        {"id": mapped("interfaces", p["id"]), "kind": "network.interface",
         "parentId": mapped("devices", p["deviceId"]),
         "properties": {"mediaKind": "network.ethernet" if p["kind"] == "ethernet" else "network.other",
                        "adminState": p["adminState"], "binding": copy.deepcopy(p["binding"])},
         **trace("interfaces", p["id"])}
        for p in old["interfaces"]
    ]
    relations = [
        {"id": mapped("links", link["id"]), "kind": "network.physical-link",
         "sourceId": mapped("interfaces", link["sourceInterfaceId"]),
         "targetId": mapped("interfaces", link["destinationInterfaceId"]),
         "properties": copy.deepcopy(link["binding"]), **trace("links", link["id"])}
        for link in old["links"]
    ]
    facts = []
    for address in old["ipv4Addresses"]:
        facts.append({"id": mapped("ipv4Addresses", address["id"]),
                      "kind": "network.ipv4.address", "ownerId": mapped("interfaces", address["interfaceId"]),
                      "data": {"address": address["address"], "prefixLength": address["prefixLength"]},
                      "references": [], **trace("ipv4Addresses", address["id"])})
    for route in old["staticRoutes"]:
        facts.append({"id": mapped("staticRoutes", route["id"]),
                      "kind": "network.ipv4.static-route", "ownerId": mapped("devices", route["deviceId"]),
                      "data": {key: copy.deepcopy(route[key]) for key in ("destination", "nextHop", "metric") if key in route},
                      "references": ([{"role": "outgoing-interface",
                                       "targetId": mapped("interfaces", route["outgoingInterfaceId"])}]
                                     if route.get("outgoingInterfaceId") is not None else []),
                      **trace("staticRoutes", route["id"])})
    for vlan in old["vlans"]:
        facts.append({"id": mapped("vlans", vlan["id"]), "kind": "network.layer2.vlan",
                      "data": {"vlanId": vlan["vlanId"]},
                      "references": [{"role": "member." + m["mode"],
                                      "targetId": mapped("interfaces", m["interfaceId"])}
                                     for m in vlan["memberships"]], **trace("vlans", vlan["id"])})
    for ospf in old["ospfInstances"]:
        facts.append({"id": mapped("ospfInstances", ospf["id"]), "kind": "network.routing.ospfv2",
                      "ownerId": mapped("devices", ospf["deviceId"]),
                      "data": {"routerId": ospf["routerId"], "areaId": ospf["areaId"]},
                      "references": [{"role": "participating-interface", "targetId": mapped("interfaces", port)}
                                     for port in ospf["interfaceIds"]], **trace("ospfInstances", ospf["id"])})
    for service in old["services"]:
        facts.append({"id": mapped("services", service["id"]), "kind": "network.service." + service["kind"],
                      "ownerId": mapped("devices", service["deviceId"]),
                      "data": copy.deepcopy(service["configuration"]), "references": [],
                      **trace("services", service["id"])})
    for traffic in old["traffic"]:
        facts.append({"id": mapped("traffic", traffic["id"]), "kind": "network.traffic." + traffic["kind"],
                      "ownerId": mapped("devices", traffic["sourceDeviceId"]),
                      "data": copy.deepcopy(traffic["parameters"]),
                      "references": [{"role": "destination", "targetId": mapped("devices", traffic["destinationDeviceId"])}],
                      **trace("traffic", traffic["id"])})
    for fault in old["faults"]:
        owner_collection = {"device": "devices", "interface": "interfaces", "link": "links"}[fault["target"]["entity"]]
        facts.append({"id": mapped("faults", fault["id"]), "kind": "network.fault." + fault["kind"],
                      "ownerId": mapped(owner_collection, fault["target"]["id"]),
                      "data": copy.deepcopy(fault["parameters"]), "references": [],
                      **trace("faults", fault["id"])})
    for fact in facts:
        fact["kindVersion"] = 1
    new = {"schemaVersion": 3, "id": old["id"], "revision": old["revision"],
           "elements": elements, "relations": relations, "facts": facts,
           "simulation": copy.deepcopy(old["simulation"]), "inetOverrides": copy.deepcopy(old["inetOverrides"]),
           "migrationMetadata": {"sourceSchemaVersion": 2, "namingPolicy": "legacy-ordered-v1"}}
    if "provenance" in old:
        new["provenance"] = copy.deepcopy(old["provenance"])
    return validate_v3(new, inventory)


def migrate_v1_to_v3(document: Any, inventory: Mapping[str, Any] | None = None) -> dict[str, Any]:
    from .semantic import migrate_v1_to_v2
    result = migrate_v2_to_v3(migrate_v1_to_v2(document, inventory), inventory)
    result["migrationMetadata"]["sourceSchemaVersion"] = 1
    return validate_v3(result, inventory)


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
