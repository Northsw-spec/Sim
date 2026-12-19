"""Source identities and versioned execution permissions for interface bindings."""
from dataclasses import dataclass
from typing import Callable, Mapping

from .domain import DocumentError


@dataclass(frozen=True)
class Shape:
    # Each field is mandatory. Identity is scoped to the owning element.
    fields: tuple[tuple[str, type], ...]
    identity: tuple[str, ...]
    ned_gate: bool = False
    cable: bool = False

    def key(self, owner, family, binding):
        if not isinstance(binding, dict) or set(binding) != dict(self.fields).keys():
            raise DocumentError("INVALID_BINDING", "unexpected interface binding fields")
        for name, kind in self.fields:
            value = binding[name]
            if type(value) is not kind or (
                    value < 0 if kind is int else not value.strip()):
                raise DocumentError("INVALID_GATE" if self.ned_gate else "INVALID_BINDING",
                                    "invalid interface field " + name)
        scope = None if self.ned_gate else family
        return (owner, scope, *(binding[name] for name in self.identity))


GATE = Shape((("gate", str), ("index", int)), ("gate", "index"), True, True)


def _valid_owner_requirement(value):
    if value is None:
        return True
    options = value if type(value) is frozenset else (value,)
    return bool(options) and all(
        type(item) is tuple and len(item) == 2 and isinstance(item[0], str)
        and item[0].strip() and type(item[1]) is int and item[1] >= 1
        for item in options
    )


@dataclass(frozen=True)
class LogicalContract:
    id: str
    inet_version: str
    media_kind: str
    shape: Shape
    # A model may require one fact, or exactly one of several alternatives.
    owners: tuple[tuple[str, tuple[str, int] | frozenset[tuple[str, int]] | None], ...]
    resolver: Callable[[str, Mapping, Mapping, Mapping], str]

    def resolve(self, owner, node, binding, facts, inventory):
        if inventory.get("inet", {}).get("version") != self.inet_version:
            raise DocumentError("UNSUPPORTED_BINDING", self.id)
        model = node.get("nedType")
        requirements = dict(self.owners)
        if model not in requirements:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "unsupported interface owner")
        required = requirements[model]
        if isinstance(required, frozenset):
            if sum((owner, *option) in facts for option in required) != 1:
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "select exactly one interface owner protocol")
        elif required and (owner, *required) not in facts:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "missing interface owner fact")
        try:
            name = self.resolver(model, binding, node, inventory)
        except DocumentError:
            raise
        except Exception as error:
            raise DocumentError(
                "INVALID_BINDING_EXECUTION",
                self.id + " logical interface resolver raised " + type(error).__name__,
            ) from error
        if type(name) is not str or not name.strip():
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "unresolved logical interface")
        return name


@dataclass(frozen=True)
class PhysicalPortContract:
    id: str
    inet_version: str
    module_types: frozenset[str]
    gate: str
    media_kind: str
    inet_interface_prefix: str
    # None is reserved for an adapter whose channel mapping is independently
    # proven unrestricted. Ethernet and PPP use explicit pinned profiles;
    # upstream NED channel existence alone is not a media compatibility proof.
    channel_types: frozenset[str] | None = None
    required_channel_parameters: tuple[tuple[str, str], ...] = ()


def gate_media(physical, version):
    families = {}
    for port in physical:
        if (not isinstance(port, PhysicalPortContract)
                or type(port.id) is not str or not port.id.strip()
                or type(port.inet_version) is not str or not port.inet_version
                or type(port.module_types) is not frozenset or not port.module_types
                or any(type(model) is not str or not model.strip()
                       for model in port.module_types)
                or type(port.gate) is not str or not port.gate.strip()
                or type(port.media_kind) is not str or not port.media_kind.strip()
                or type(port.inet_interface_prefix) is not str
                or (port.channel_types is not None
                    and (type(port.channel_types) is not frozenset
                         or any(type(kind) is not str or not kind.strip()
                                for kind in port.channel_types)))
                or type(port.required_channel_parameters) is not tuple
                or any(type(pair) is not tuple or len(pair) != 2
                       or any(type(value) is not str or not value.strip()
                              for value in pair)
                       for pair in port.required_channel_parameters)
                or len({pair[0] for pair in port.required_channel_parameters})
                   != len(port.required_channel_parameters)):
            raise DocumentError("INVALID_INTERFACE_REGISTRY",
                                "malformed physical interface contract")
        if port.inet_version != version:
            raise DocumentError("UNSUPPORTED_BINDING", "physical registry requires pinned INET")
        for model in port.module_types:
            if families.setdefault((model, port.gate), port.media_kind) != port.media_kind:
                raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING", "incompatible gate family")
    return families


def registry(physical, logical, version):
    """Compile the trusted adapter declarations once per validation pass."""
    ids, ports, families = set(), set(), {}
    for entry in (*physical, *logical):
        if not isinstance(entry, (PhysicalPortContract, LogicalContract)):
            raise DocumentError("INVALID_INTERFACE_REGISTRY",
                                "all interface registrations must be typed contracts")
        if (type(entry.id) is not str or not entry.id.strip()
                or type(entry.inet_version) is not str or not entry.inet_version
                or entry.id in ids):
            raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING", "duplicate or incompatible adapter")
        if entry.inet_version != version:
            raise DocumentError("UNSUPPORTED_BINDING", "interface registry requires pinned INET")
        ids.add(entry.id)
    gate_media(physical, version)
    for port in physical:
        if port.channel_types is not None and type(port.channel_types) is not frozenset:
            raise DocumentError("INVALID_INTERFACE_REGISTRY", "invalid physical channel contract")
        families[port.media_kind] = GATE
        for model in port.module_types:
            key = (model, port.gate, port.media_kind)
            if key in ports:
                raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING", "duplicate port adapter")
            ports.add(key)
    for entry in logical:
        shape = entry.shape
        if (type(entry.media_kind) is not str or not entry.media_kind.strip()
                or entry.media_kind in families
                or not isinstance(shape, Shape)
                or type(shape.fields) is not tuple
                or any(type(field) is not tuple or len(field) != 2
                       for field in shape.fields)
                or type(shape.identity) is not tuple
                or any(type(name) is not str or not name.strip()
                       for name in shape.identity)
                or type(shape.ned_gate) is not bool or type(shape.cable) is not bool
                or shape.ned_gate or shape.cable
                or not entry.owners or type(entry.owners) is not tuple
                or any(type(owner) is not tuple or len(owner) != 2
                       for owner in entry.owners)):
            raise DocumentError("INVALID_INTERFACE_REGISTRY", entry.id)
        if any(type(name) is not str or not name.strip()
               or kind not in (str, int) for name, kind in shape.fields):
            raise DocumentError("INVALID_INTERFACE_REGISTRY", entry.id)
        fields = dict(shape.fields)
        if (len(fields) != len(shape.fields) or "gate" in fields
                or not shape.identity
                or len(set(shape.identity)) != len(shape.identity)
                or not set(shape.identity) <= fields.keys()
                or any(not isinstance(model, str) or not model.strip()
                       or not _valid_owner_requirement(fact)
                       for model, fact in entry.owners)
                or len({model for model, _fact in entry.owners}) != len(entry.owners)
                or not callable(entry.resolver)):
            raise DocumentError("INVALID_INTERFACE_REGISTRY", entry.id)
        families[entry.media_kind] = shape
    return families, {entry.media_kind: entry for entry in logical}
