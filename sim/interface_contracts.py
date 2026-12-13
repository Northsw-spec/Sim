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
            if type(value) is not kind or (value < 0 if kind is int else not value):
                raise DocumentError("INVALID_GATE" if self.ned_gate else "INVALID_BINDING",
                                    "invalid interface field " + name)
        scope = None if self.ned_gate else family
        return (owner, scope, *(binding[name] for name in self.identity))


GATE = Shape((("gate", str), ("index", int)), ("gate", "index"), True, True)


@dataclass(frozen=True)
class LogicalContract:
    id: str
    inet_version: str
    media_kind: str
    shape: Shape
    # Each model has its own optional required (fact kind, version).
    owners: tuple[tuple[str, tuple[str, int] | None], ...]
    resolver: Callable[[str, Mapping, Mapping, Mapping], str]

    def resolve(self, owner, node, binding, facts, inventory):
        if inventory.get("inet", {}).get("version") != self.inet_version:
            raise DocumentError("UNSUPPORTED_BINDING", self.id)
        model = node.get("nedType")
        requirements = dict(self.owners)
        if model not in requirements:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "unsupported interface owner")
        required = requirements[model]
        if required and (owner, *required) not in facts:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "missing interface owner fact")
        name = self.resolver(model, binding, node, inventory)
        if not isinstance(name, str) or not name:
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
        if port.inet_version != version:
            raise DocumentError("UNSUPPORTED_BINDING", "physical registry requires pinned INET")
        if (not port.module_types or not port.gate or not port.media_kind
                or families.setdefault(port.gate, port.media_kind) != port.media_kind):
            raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING", "incompatible gate family")
    return families


def registry(physical, logical, version):
    """Compile the trusted adapter declarations once per validation pass."""
    ids, ports, families = set(), set(), {}
    for entry in (*physical, *logical):
        if not entry.id or entry.id in ids or entry.inet_version != version:
            raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING", "duplicate or incompatible adapter")
        ids.add(entry.id)
    gate_media(physical, version)
    for port in physical:
        families[port.media_kind] = GATE
        for model in port.module_types:
            key = (model, port.gate, port.media_kind)
            if key in ports:
                raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING", "duplicate port adapter")
            ports.add(key)
    for entry in logical:
        shape = entry.shape
        fields = dict(shape.fields)
        if (not entry.media_kind or entry.media_kind in families or shape.ned_gate or shape.cable
                or len(set(shape.identity)) != len(shape.identity) or not shape.identity
                or not set(shape.identity) <= fields.keys()
                or len(fields) != len(shape.fields) or "gate" in fields
                or any(not name or kind not in (str, int) for name, kind in shape.fields)
                or not entry.owners or len(dict(entry.owners)) != len(entry.owners)
                or any(not model or (fact is not None and
                       (len(fact) != 2 or not fact[0] or type(fact[1]) is not int or fact[1] < 1))
                       for model, fact in entry.owners)
                or not callable(entry.resolver)):
            raise DocumentError("INVALID_INTERFACE_REGISTRY", entry.id)
        families[entry.media_kind] = shape
    return families, {entry.media_kind: entry for entry in logical}
