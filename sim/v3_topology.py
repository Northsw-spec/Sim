"""One document's physical ports, functional gates and explicit graph links."""
from __future__ import annotations

from typing import Any

from .domain import GATE_RE, MAX_DOCUMENT_INTERFACES
from .v3_structure import Records, _error, _kind, _mapping, _reference_id, _shape


class _Ports:
    def __init__(self) -> None:
        self.bindings: set[tuple[str, str, int]] = set()
        self.wlan_bindings: set[tuple[str, int]] = set()
        self.gate_expectations: set[tuple[str, str, int]] = set()
        self.functional_vector_expectations: set[tuple[str, str, int]] = set()
        self.total_bound_gates = 0
        self.physical_ports: set[str] = set()
        self.scalar_ports: set[str] = set()
        self.scalar_gate_bindings: set[tuple[str, str, int | None]] = set()
        self.functional_vector_bindings: set[tuple[str, str, int]] = set()
        self.functional_gate_directions: dict[tuple[str, str], str] = {}
        # Multiple indexed resources legitimately share one NED gate name, but
        # a scalar resource and an indexed resource MUST NOT claim that same
        # name inside one functional module. EngineIR uses one gate-name key and
        # otherwise would silently discard the conflicting source gate identity.
        self.functional_gate_shapes: dict[tuple[str, str], bool] = {}

    def module(self, element: dict[str, Any], kind: str, properties: dict[str, Any]) -> None:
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
            self.total_bound_gates += count
            if self.total_bound_gates > MAX_DOCUMENT_INTERFACES:
                _error("RESOURCE_LIMIT", "physical gate budget exceeded")
            # A device gate vector represents an INET physical interface;
            # a functional module vector represents index-addressed NED
            # input/output gates. Do not equate these two domains.
            expected = (self.gate_expectations if kind == "network.device"
                        else self.functional_vector_expectations)
            expected.update((element["id"], gate, i) for i in range(count))

    def gate(
        self, element: dict[str, Any], parent: str | None,
        properties: dict[str, Any], elements: Records,
    ) -> None:
        if parent is None or elements[parent]["kind"] not in {"network.module", "network.group"}:
            _error("INVALID_GATE", "NED gates must belong to a functional module or generated group")
        group_boundary = elements[parent]["kind"] == "network.group"
        if set(properties) != {"direction", "binding"}:
            _error("INVALID_GATE", "scalar NED gate requires explicit direction and binding")
        direction = properties["direction"]
        binding = _mapping(properties["binding"], "$.elements.properties.binding")
        if (direction not in ({"input", "output", "inout"} if group_boundary
                               else {"input", "output"})
                or not isinstance(binding.get("gate"), str)
                or not GATE_RE.fullmatch(binding["gate"])):
            _error("INVALID_GATE", "invalid explicit NED gate binding")
        if group_boundary and direction == "inout":
            # NED inout is a matched pair of physical input/output halves.
            # Preserve a well-formed declared medium in the source model.
            # The pinned physical adapter registry, not the graph schema,
            # decides whether it can compile into an executable path.
            if set(binding) != {"gate", "mediaKind"}:
                _error("INVALID_BOUNDARY_GATE",
                       "inout compound gate requires an explicit namespaced media family")
            _kind(binding["mediaKind"], "$.elements.properties.binding.mediaKind")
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
            prior_shape = self.functional_gate_shapes.get(shape_key)
            if prior_shape is not None and prior_shape != has_index:
                _error(
                    "AMBIGUOUS_GATE_SHAPE",
                    "one functional NED gate name cannot be both scalar and vector",
                    "$.elements",
                )
            self.functional_gate_shapes[shape_key] = has_index
        key = (parent, binding["gate"], index)
        if key in self.scalar_gate_bindings:
            _error("DUPLICATE_BINDING", "same functional module gate/index bound twice")
        self.scalar_gate_bindings.add(key)
        if has_index:
            self.functional_vector_bindings.add((parent, binding["gate"], index))
        name_key = (parent, binding["gate"])
        previous_direction = self.functional_gate_directions.get(name_key)
        if previous_direction is not None and previous_direction != direction:
            _error("INVALID_GATE_DIRECTION", "a NED gate vector has one declared direction")
        self.functional_gate_directions[name_key] = direction
        if group_boundary and direction == "inout":
            self.physical_ports.add(element["id"])
        else:
            self.scalar_ports.add(element["id"])

    def interface(
        self, element: dict[str, Any], parent: str | None,
        properties: dict[str, Any], elements: Records,
    ) -> None:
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
                if key in self.wlan_bindings:
                    _error("DUPLICATE_BINDING", "same WLAN logical interface index declared twice")
                self.wlan_bindings.add(key)
                return
            if set(binding) != {"gate", "index"}:
                _error("INVALID_BINDING", "physical interface binding needs only gate and index")
            gate, index = binding.get("gate"), binding.get("index")
            if not isinstance(gate, str) or type(index) is not int or index < 0:
                _error("INVALID_GATE", "invalid interface gate")
            if (parent, gate, index) in self.bindings:
                _error("DUPLICATE_BINDING", "two interfaces bind the same INET gate")
            self.bindings.add((parent, gate, index))
            self.physical_ports.add(element["id"])

    def check_vectors(self) -> None:
        if self.bindings != self.gate_expectations:
            # Physical ports must exactly materialize the explicit INET gate vector.
            _error("UNBOUND_INTERFACE", "INET physical gate objects must match declared gates exactly")
        if self.functional_vector_bindings != self.functional_vector_expectations:
            # An index cannot be fabricated or silently skipped: the vector's
            # declared size and individual source graph gate IDs agree exactly.
            _error("UNBOUND_INTERFACE", "functional NED vector gates must match declared indices exactly")

    def check_relations(self, elements: Records, relations: Records) -> None:
        occupied: set[str] = set()
        for relation in relations.values():
            _shape(relation, {"id", "kind", "sourceId", "targetId", "properties"}, {"sourceIdentity"}, "$.relations")
            kind = _kind(relation["kind"], "$.relations.kind")
            source = _reference_id(relation["sourceId"], "$.relations.sourceId")
            target = _reference_id(relation["targetId"], "$.relations.targetId")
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
                    if source not in self.physical_ports or target not in self.physical_ports:
                        _error("INVALID_LINK", "cable endpoints require explicit physical INET gates")
                else:
                    if source not in self.scalar_ports or target not in self.scalar_ports:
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


def validate_topology(elements: Records, relations: Records) -> dict[str, str]:
    ports = _Ports()
    parents: dict[str, str] = {}
    for element in elements.values():
        _shape(element, {"id", "kind", "properties"}, {"parentId", "sourceIdentity"}, "$.elements")
        kind = _kind(element["kind"], "$.elements.kind")
        properties = _mapping(element["properties"], "$.elements.properties")
        parent = element.get("parentId")
        if parent is not None:
            parent = _reference_id(parent, "$.elements.parentId")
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
            ports.module(element, kind, properties)
        elif kind == "network.gate":
            ports.gate(element, parent, properties, elements)
        elif kind == "network.interface":
            ports.interface(element, parent, properties, elements)
    ports.check_vectors()
    ports.check_relations(elements, relations)
    return parents
