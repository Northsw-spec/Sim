"""Protocol-neutral registry contracts, ownership and dependency planning.

Trusted built-in adapters supply source-derived projections and effect claims.
This module owns zero protocol implementations and cannot import the concrete
product registry. A future protocol is an explicit registered capability, not
a change to the EngineIR schema or the native event scheduler.
"""
from __future__ import annotations

from dataclasses import dataclass
import heapq
import re
from typing import Any, Callable, Mapping, Sequence

from .domain import DocumentError
from .engine_ir import EngineIR, EngineNode, EngineConnection, EngineSetting


def setting_target_types(value: str | frozenset[str] | None) -> frozenset[str]:
    """Normalize an exact NED type or an explicitly enumerated type set."""
    if value is None:
        return frozenset()
    return frozenset({value}) if isinstance(value, str) else value


@dataclass(frozen=True)
class RuntimeCompositionGuard:
    """Adapter-owned restriction on a versioned cross-family interaction.

    The shared runtime gate evaluates these declarations but contains no
    protocol-specific behavior or exception branches. A narrowly supported
    exception must be tied to an exact engine library and a source-profile
    predicate owned by the adapter that understands that profile.
    """
    identity: str
    inet_version: str
    event_kind: str
    endpoint_ned_types: frozenset[str]
    reason: str
    permitted_library_sha256: str | None = None
    permitted_profile: Callable[
        [Mapping[str, Any], Mapping[str, Any], Mapping[str, str], Mapping[str, Any]], bool,
    ] | None = None


@dataclass(frozen=True)
class GraphBindingContract:
    """Versioned, owned effects of one trusted, source-controlled adapter.

    Registration is source-controlled. User-provided or downloaded Python
    plug-ins are never executed by the graph compiler.
    """
    id: str
    inet_version: str
    kinds: frozenset[str]
    renderer: Callable[[dict[str, Any], EngineIR, Mapping[str, Any]], EngineIR]
    # Native-root application kinds are explicitly separate from fact kinds:
    # support on a graph host does not imply support on an opaque NED root.
    native_root_app_kinds: frozenset[str] = frozenset()
    native_root_requires: frozenset[str] = frozenset()
    # A versioned adapter may translate a previously accepted source shape
    # into canonical typed native-root application claims. Generic validation
    # never interprets those adapter-owned source aliases.
    native_root_legacy_fields: frozenset[str] = frozenset()
    native_root_legacy_normalizer: Callable[
        [Mapping[str, Any], Mapping[str, Any]], Mapping[str, Any],
    ] | None = None
    requires: frozenset[str] = frozenset()
    # Some fact kinds owned by one adapter need a different address-family
    # adapter. Keep those edges in the contract instead of forcing unrelated
    # profiles through a union of IPv4 and IPv6 prerequisites.
    requires_by_kind: tuple[tuple[str, frozenset[str]], ...] = ()
    setting_claims: frozenset[str] = frozenset()
    setting_prefixes: frozenset[str] = frozenset()
    # Exact INI fields may be shared only across disjoint, enforced NED types.
    scoped_setting_types: tuple[tuple[str, str | frozenset[str]], ...] = ()
    node_parameter_claims: frozenset[str] = frozenset()
    setting_source_contract: Callable[
        [Mapping[str, Any], EngineIR, Mapping[str, Any]], Sequence[EngineSetting],
    ] | None = None
    node_source_contract: Callable[
        [Mapping[str, Any]], Mapping[str, Mapping[str, Any]],
    ] | None = None
    # INET also has network-level configurators, radio media, environments
    # and coordinators. A source-owned adapter may append *complete* NED
    # modules, not just configure nodes already present in the graph.
    # This independent projection is computed before any renderer runs.
    module_source_contract: Callable[
        [Mapping[str, Any], EngineIR, Mapping[str, Any]], Sequence[EngineNode],
    ] | None = None
    # Derived subgraphs also require cables or directed NED gate connections.
    # These are explicit, independently source-accounted IR contributions.
    connection_source_contract: Callable[
        [Mapping[str, Any], EngineIR, Mapping[str, Any]], Sequence[EngineConnection],
    ] | None = None
    emits_host_apps: bool = False
    # A protocol may also own facts on interfaces or other non-host entities.
    # Empty means every kind owned by the binding contributes an app slot.
    host_app_fact_kinds: frozenset[str] = frozenset()
    app_source_contract: Callable[
        [Mapping[str, Any]], Mapping[str, Sequence[Mapping[str, Any]]],
    ] | None = None
    native_root_app_source_contract: Callable[
        [Mapping[str, Any], Mapping[str, Any]], Sequence[EngineSetting],
    ] | None = None
    # Map each source application ID to its configured typename setting.
    # The manifest must not infer application slots from protocol conventions.
    native_root_app_manifest_contract: Callable[
        [Mapping[str, Any], Mapping[str, Any]], Mapping[str, EngineSetting],
    ] | None = None
    allowed_setting_scopes: frozenset[str] = frozenset()
    allowed_setting_patterns: frozenset[str] = frozenset()
    module_targets_must_own_facts: bool = False
    allowed_setting_node_types: frozenset[str] = frozenset()
    # Compiled product NED app classes required for executable source facts.
    product_types: frozenset[str] = frozenset()
    # Optional source-level constraints activated by exact native NED model
    # identities. The shared compiler dispatches these declarations without
    # knowing concrete protocol or device families.
    source_node_types: frozenset[str] = frozenset()
    source_validator: Callable[[EngineIR], None] | None = None
    # Some explicit source models require adapter-owned runtime settings even
    # without any typed protocol facts. Exact authored NED types may activate
    # such a projection; model presence is not proof of protocol enablement.
    activation_node_types: frozenset[str] = frozenset()
    # Cross-adapter runtime restrictions are declared by the adapter that
    # understands their source profile and evaluated by a neutral gate.
    composition_guards: tuple[RuntimeCompositionGuard, ...] = ()


def validate_runtime_composition_guards(
    guards: Sequence[RuntimeCompositionGuard],
) -> None:
    """Validate dormant and active adapter-owned composition declarations."""
    if type(guards) not in (tuple, list) or any(
            type(rule) is not RuntimeCompositionGuard for rule in guards):
        raise DocumentError(
            "INVALID_COMPOSITION_REGISTRY",
            "runtime composition rules must be typed adapter contracts",
        )
    identities: list[str] = []
    keys: list[tuple[str, str, str]] = []
    for rule in guards:
        if (type(rule.identity) is not str
                or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", rule.identity) is None
                or type(rule.inet_version) is not str
                or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", rule.inet_version) is None
                or type(rule.event_kind) is not str
                or re.fullmatch(r"[a-z][a-z0-9_.-]*@[1-9][0-9]*", rule.event_kind) is None
                or type(rule.endpoint_ned_types) is not frozenset
                or not rule.endpoint_ned_types
                or any(type(name) is not str or not name for name in rule.endpoint_ned_types)
                or type(rule.reason) is not str or not rule.reason):
            raise DocumentError(
                "INVALID_COMPOSITION_REGISTRY",
                "runtime composition rule has an invalid identity, scope or explanation",
            )
        has_library = rule.permitted_library_sha256 is not None
        has_profile = rule.permitted_profile is not None
        if (has_library != has_profile
                or (has_library and (
                    type(rule.permitted_library_sha256) is not str
                    or re.fullmatch(r"[0-9a-f]{64}", rule.permitted_library_sha256) is None
                ))
                or (has_profile and not callable(rule.permitted_profile))):
            raise DocumentError(
                "INVALID_COMPOSITION_REGISTRY",
                rule.identity + " must pair an exact library hash with a profile validator",
            )
        identities.append(rule.identity)
        keys.extend((rule.inet_version, rule.event_kind, ned_type)
                    for ned_type in rule.endpoint_ned_types)
    if len(identities) != len(set(identities)) or len(keys) != len(set(keys)):
        raise DocumentError(
            "INVALID_COMPOSITION_REGISTRY",
            "runtime composition rules contain duplicate identities or scopes",
        )


def _topological_order(
    dependencies: Mapping[str, frozenset[str]], *, missing_code: str,
) -> tuple[str, ...]:
    """Stable O((V+E) log V) ordering over explicit protocol dependencies.

    Every dependency must be present in the passed scope. In particular,
    runtime scheduling cannot silently activate a registered adapter whose
    own source facts were not authored by the user.
    """
    identities = set(dependencies)
    missing = sorted({
        dep for requires in dependencies.values() for dep in requires
        if dep not in identities
    })
    if missing:
        raise DocumentError(
            missing_code, "protocol adapter dependencies are not satisfied: "
            + ", ".join(missing),
        )
    indegree = {identity: len(dependencies[identity]) for identity in identities}
    dependents: dict[str, list[str]] = {identity: [] for identity in identities}
    for identity, requires in dependencies.items():
        for dependency in requires:
            dependents[dependency].append(identity)
    ready = [identity for identity, count in indegree.items() if count == 0]
    heapq.heapify(ready)
    ordered: list[str] = []
    while ready:
        identity = heapq.heappop(ready)
        ordered.append(identity)
        for consumer in dependents[identity]:
            indegree[consumer] -= 1
            if indegree[consumer] == 0:
                heapq.heappush(ready, consumer)
    if len(ordered) != len(identities):
        raise DocumentError(
            "CYCLIC_BINDING_DEPENDENCY",
            "protocol adapter dependency graph contains a cycle",
        )
    return tuple(ordered)


def _per_kind_dependencies(item: GraphBindingContract) -> frozenset[str]:
    return frozenset().union(*(dependencies for _kind, dependencies in item.requires_by_kind))


def _all_declared_dependencies(item: GraphBindingContract) -> frozenset[str]:
    return item.requires | item.native_root_requires | _per_kind_dependencies(item)


def _validate_registry_structure(registrations: tuple[GraphBindingContract, ...]) -> None:
    """Fail closed before reading a document or executing any adapter.

    This checks dormant registrations too: a new protocol must not introduce
    a dangling dependency, hidden cycle, non-callable oracle or ambiguous
    value type that becomes an uncaught error only on its first live use.
    """
    if any(not isinstance(item, GraphBindingContract) for item in registrations):
        raise DocumentError("INVALID_BINDING_REGISTRY",
                            "all protocol registrations must be typed contracts")
    ids = {item.id for item in registrations if type(item.id) is str}
    callback_names = (
        "renderer", "setting_source_contract", "node_source_contract",
        "module_source_contract", "connection_source_contract",
        "app_source_contract", "native_root_app_source_contract",
        "native_root_app_manifest_contract",
        "native_root_legacy_normalizer",
        "source_validator",
    )
    field_names = (
        "setting_claims", "setting_prefixes", "node_parameter_claims",
        "allowed_setting_scopes", "allowed_setting_patterns",
        "allowed_setting_node_types", "product_types", "source_node_types",
        "activation_node_types", "native_root_app_kinds",
        "native_root_requires", "native_root_legacy_fields", "host_app_fact_kinds",
    )
    for item in registrations:
        if (type(item.id) is not str
                or re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", item.id) is None
                or type(item.inet_version) is not str
                or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", item.inet_version) is None
                or type(item.kinds) is not frozenset
                or not item.kinds
                or any(type(kind) is not str or re.fullmatch(
                    r"[a-z][a-z0-9_.-]*@[1-9][0-9]*", kind,
                ) is None for kind in item.kinds)
                or type(item.requires) is not frozenset
                or any(type(dep) is not str or not dep for dep in item.requires)
                or type(item.native_root_app_kinds) is not frozenset
                or not item.native_root_app_kinds.issubset(item.kinds)):
            raise DocumentError("INVALID_BINDING_REGISTRY",
                                "invalid protocol identity, version, fact kinds or dependencies")
        for name in field_names:
            values = getattr(item, name)
            if (type(values) is not frozenset
                    or any(type(value) is not str or not value for value in values)):
                raise DocumentError("INVALID_BINDING_REGISTRY",
                                    item.id + " has an invalid ownership declaration: " + name)
        scopes = item.scoped_setting_types
        if (type(scopes) is not tuple or any(type(pair) is not tuple or len(pair) != 2
                or type(pair[0]) is not str or not pair[0]
                or not (type(pair[1]) is str and pair[1] or
                        type(pair[1]) is frozenset and pair[1]
                        and all(type(v) is str and v for v in pair[1]))
                or pair[0] not in item.setting_claims for pair in scopes)
                or len(dict(scopes)) != len(scopes)):
            raise DocumentError("INVALID_BINDING_REGISTRY", item.id + " has invalid scoped settings")
        if (item.allowed_setting_scopes - {
                "global", "module", "pattern", "native-root-module"}
                or type(item.emits_host_apps) is not bool
                or type(item.module_targets_must_own_facts) is not bool):
            raise DocumentError("INVALID_BINDING_REGISTRY",
                                item.id + " has invalid scope or composition flags")
        if bool(item.source_node_types) != (item.source_validator is not None):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " must pair source node selectors with one validator",
            )
        if item.activation_node_types and item.setting_source_contract is None:
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " model activation requires an independent INI source contract",
            )
        if type(item.composition_guards) is not tuple:
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " runtime composition guards must be a tuple",
            )
        for name in callback_names:
            callback = getattr(item, name)
            if (callback is None and name == "renderer"
                    or callback is not None and not callable(callback)):
                raise DocumentError("INVALID_BINDING_REGISTRY",
                                    item.id + " has a non-callable adapter contract: " + name)
        if (type(item.requires_by_kind) is not tuple
                or any(type(entry) is not tuple or len(entry) != 2
                       or type(entry[0]) is not str or not entry[0]
                       or type(entry[1]) is not frozenset
                       or any(type(dep) is not str or not dep for dep in entry[1])
                       for entry in item.requires_by_kind)
                or len({entry[0] for entry in item.requires_by_kind}) != len(item.requires_by_kind)
                or any(entry[0] not in item.kinds for entry in item.requires_by_kind)):
            raise DocumentError("INVALID_BINDING_REGISTRY",
                                item.id + " has invalid per-fact dependencies")
        kind_dependencies = _per_kind_dependencies(item)
        unknown = (item.requires | item.native_root_requires | kind_dependencies) - ids
        if unknown:
            raise DocumentError("INVALID_BINDING_REGISTRY",
                                item.id + " depends on unregistered adapters: "
                                + ", ".join(sorted(unknown)))
    # Validate dormant as well as active registrations. Never wait for a
    # particular document before discovering a registered dependency cycle.
    _topological_order(
        {item.id: _all_declared_dependencies(item) for item in registrations},
        missing_code="INVALID_BINDING_REGISTRY",
    )
    validate_runtime_composition_guards(tuple(
        guard for item in registrations for guard in item.composition_guards
    ))
    for item in registrations:
        if any(guard.inet_version != item.inet_version
               for guard in item.composition_guards):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " runtime composition guards must use the owning adapter's INET version",
            )


def plan_graph_bindings(
    document: Mapping[str, Any],
    bindings: Sequence[GraphBindingContract],
) -> tuple[GraphBindingContract, ...]:
    """Deterministic dependency DAG; never infer protocol enablement.

    Dependencies and declared effects travel with independently registered
    adapters, not with the canonical graph schema or runner.
    """
    registrations = tuple(bindings)
    _validate_registry_structure(registrations)
    ids = [item.id for item in registrations]
    kinds = [kind for item in registrations for kind in item.kinds]
    root_kinds = [kind for item in registrations
                  for kind in item.native_root_app_kinds]
    legacy_root_fields = [field for item in registrations
                          for field in item.native_root_legacy_fields]
    if (len(ids) != len(set(ids)) or len(kinds) != len(set(kinds))
            or len(root_kinds) != len(set(root_kinds))
            or len(legacy_root_fields) != len(set(legacy_root_fields))
            or any(not item.id or not item.kinds for item in registrations)):
        raise DocumentError("INVALID_BINDING_REGISTRY",
                            "duplicate adapter ID, fact/root ownership or empty adapter")
    # A registered effect is not a trusted implementation merely because
    # its INI paths or node parameter names are whitelisted. Require the
    # independent, source-authored oracle at the registration boundary,
    # including for adapters that are not active in this particular document.
    for item in registrations:
        owned_ini = bool(item.setting_claims or item.setting_prefixes)
        if (type(item.native_root_legacy_fields) is not frozenset
                or any(not isinstance(field, str) or not field
                       or field in {"nedType", "modelContract", "parameters",
                                    "moduleParameters", "applications"}
                       for field in item.native_root_legacy_fields)
                or bool(item.native_root_legacy_fields)
                != (item.native_root_legacy_normalizer is not None)
                or (item.native_root_legacy_normalizer is not None
                    and (not callable(item.native_root_legacy_normalizer)
                         or not item.native_root_app_kinds))):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " has an invalid native-root compatibility contract",
            )
        if (item.host_app_fact_kinds and
                (not item.emits_host_apps or not item.host_app_fact_kinds <= item.kinds)):
            raise DocumentError("INVALID_BINDING_REGISTRY",
                                item.id + " declared invalid host application fact kinds")
        if item.emits_host_apps and item.app_source_contract is None:
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " emits host apps without a source app contract",
            )
        if item.native_root_app_kinds and item.native_root_app_source_contract is None:
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " owns native-root applications without an independent settings oracle",
            )
        if bool(item.native_root_app_kinds) != (item.native_root_app_manifest_contract is not None):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " must pair native-root applications with a manifest contract",
            )
        if (owned_ini and not item.emits_host_apps
                and item.setting_source_contract is None):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " owns INI fields without an exact source contract",
            )
        if (item.emits_host_apps
                and (item.setting_claims - {"numApps"}
                     or item.setting_prefixes - {"app["})
                and item.setting_source_contract is None):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " owns non-app INI fields without a source contract",
            )
        if item.node_parameter_claims and item.node_source_contract is None:
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " owns NED node fields without a source contract",
            )
        if (item.module_source_contract is not None
                and not callable(item.module_source_contract)):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " has an invalid source-created module contract",
            )
        if (item.connection_source_contract is not None
                and not callable(item.connection_source_contract)):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " has an invalid source-created connection contract",
            )
        if (item.setting_source_contract is not None and not owned_ini
                or item.node_source_contract is not None
                and not item.node_parameter_claims
                or item.app_source_contract is not None
                and not item.emits_host_apps
                or item.native_root_app_source_contract is not None
                and not item.native_root_app_kinds
                or item.native_root_app_manifest_contract is not None
                and not item.native_root_app_kinds):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " registered an unowned or inactive source contract",
            )
    # A source oracle proves what one renderer emits; it does not confer
    # exclusive ownership when two different adapters declare the *same*
    # INI field or overlapping path prefixes. Detect those conflicts even
    # for currently inactive protocol families, before any renderer runs.
    #
    # Only the host-application namespace is intentionally shared between
    # app-producing adapters. Its numApps/app[i] effects are accounted for,
    # individually checked, and assigned final slots by the separate
    # source-bound host app compositor.
    def shared_app_claim(owner: GraphBindingContract, key: str) -> bool:
        return (owner.emits_host_apps
                and key in {"numApps", "app["})

    def overlaps(a: GraphBindingContract, b: GraphBindingContract) -> bool:
        for name in a.setting_claims:
            if (name in b.setting_claims
                    and not (shared_app_claim(a, name)
                             and shared_app_claim(b, name))
                    and not (dict(a.scoped_setting_types).get(name)
                             and dict(b.scoped_setting_types).get(name)
                             and setting_target_types(dict(a.scoped_setting_types)[name]).isdisjoint(
                                 setting_target_types(dict(b.scoped_setting_types)[name])))):
                return True
            if any(name.startswith(prefix) for prefix in b.setting_prefixes):
                return True
        for name in b.setting_claims:
            if any(name.startswith(prefix) for prefix in a.setting_prefixes):
                return True
        for left in a.setting_prefixes:
            for right in b.setting_prefixes:
                if (left.startswith(right) or right.startswith(left)):
                    if not (left == right == "app["
                            and a.emits_host_apps and b.emits_host_apps):
                        return True
        return False

    # OMNeT++ fixes a non-default parameter assigned in NED before
    # looking at omnetpp.ini. A source-correct INI adapter can therefore
    # become a silent no-op if another adapter owns the same NED field.
    # This registry has no type-scoped cross-channel composition mechanism:
    # conservatively reject overlapping NED/INI authority even when the
    # source fact families are currently inactive or mutually exclusive.
    def ini_covers_node_field(writer: GraphBindingContract, field: str) -> bool:
        return (field in writer.setting_claims
                or any(field.startswith(prefix)
                       for prefix in writer.setting_prefixes))

    for item in registrations:
        if (any(type(name) is not str or not name
                for name in item.setting_claims)
                or any(type(prefix) is not str or not prefix
                       for prefix in item.setting_prefixes)
                or any(type(name) is not str or not name
                       for name in item.node_parameter_claims)):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " declared an empty or malformed parameter ownership key",
            )
        if any(ini_covers_node_field(item, field)
               for field in item.node_parameter_claims):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " owns a parameter in both NED and INI channels",
            )
    for index, owner in enumerate(registrations):
        for other in registrations[index + 1:]:
            if overlaps(owner, other):
                raise DocumentError(
                    "INVALID_BINDING_REGISTRY",
                    owner.id + " and " + other.id
                    + " declare overlapping INI parameter authority",
                )
            # No generic cross-adapter NED-node parameter compositor exists.
            # Even dormant or mutually exclusive source kinds must not claim
            # identical node fields and silently depend on scheduling order.
            shared_nodes = owner.node_parameter_claims & other.node_parameter_claims
            if shared_nodes:
                raise DocumentError(
                    "INVALID_BINDING_REGISTRY",
                    owner.id + " and " + other.id
                    + " claim the same NED node fields: "
                    + ", ".join(sorted(shared_nodes)),
                )
            if (any(ini_covers_node_field(owner, field)
                    for field in other.node_parameter_claims)
                    or any(ini_covers_node_field(other, field)
                           for field in owner.node_parameter_claims)):
                raise DocumentError(
                    "INVALID_BINDING_REGISTRY",
                    owner.id + " and " + other.id
                    + " claim the same NED/INI parameter through separate channels",
                )
    owners = {kind: item for item in registrations for kind in item.kinds}
    facts = {fact["kind"] + "@" + str(fact["kindVersion"]) for fact in document["facts"]}
    unknown = facts - owners.keys()
    if unknown:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "no verified INET adapter for " + ", ".join(sorted(unknown)))
    active = {owners[kind].id: owners[kind] for kind in facts}
    fact_dependencies_missing = sorted({
        dependency
        for item in active.values()
        for dependency in item.requires
        if dependency not in active
    })
    if fact_dependencies_missing:
        raise DocumentError(
            "MISSING_BINDING",
            "typed fact adapter dependencies are not satisfied: "
            + ", ".join(fact_dependencies_missing),
        )
    active_sources: dict[str, set[str]] = {
        identity: {"fact"} for identity in active
    }
    root_owners = {
        kind: item for item in registrations for kind in item.native_root_app_kinds
    }
    root_apps = document.get("simulation", {}).get("nativeRoot", {}).get(
        "applications", (),
    )
    root_claims = {
        app["kind"] + "@" + str(app["kindVersion"]) for app in root_apps
    }
    unknown_root = root_claims - root_owners.keys()
    if unknown_root:
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "no versioned native-root adapter owns " + ", ".join(sorted(unknown_root)),
        )
    for kind in root_claims:
        item = root_owners[kind]
        active[item.id] = item
        active_sources.setdefault(item.id, set()).add("native-root")
    model_types = {
        element.get("properties", {}).get("binding", {}).get("nedType")
        for element in document.get("elements", ())
        if element.get("kind") in {"network.device", "network.module"}
    }
    # A model can activate an adapter already selected by a native root.
    # Preserve both sources so their dependency requirements are combined.
    model_active = {
        item.id: item for item in registrations
        if model_types.intersection(item.activation_node_types)
    }
    active.update(model_active)
    for identity in model_active:
        active_sources.setdefault(identity, set()).add("model")
    dependencies: dict[str, frozenset[str]] = {}
    active_fact_kinds = {
        str(fact.get("kind")) + "@" + str(fact.get("kindVersion"))
        for fact in document.get("facts", ())
    }
    for identity, item in active.items():
        required: set[str] = set()
        sources = active_sources.get(identity, set())
        if "fact" in sources or "model" in sources:
            required.update(item.requires)
            required.update(
                dependency
                for kind, kind_requires in item.requires_by_kind
                if kind in active_fact_kinds
                for dependency in kind_requires
            )
        if "native-root" in sources:
            required.update(item.native_root_requires)
        dependencies[identity] = frozenset(required)
    order = _topological_order(dependencies, missing_code="MISSING_BINDING")
    return tuple(active[identity] for identity in order)


def validate_registered_source_contracts(
    plan: EngineIR, inventory: Mapping[str, Any],
    bindings: Sequence[GraphBindingContract],
) -> None:
    """Run source validators selected by declared native NED model types."""
    registrations = tuple(bindings)
    # Validate dormant declarations too. A malformed validator must not wait
    # until its source model is first used to become an uncaught runtime error.
    plan_graph_bindings({"facts": []}, registrations)
    model_types = {node.ned_type for node in plan.nodes}
    for item in sorted(registrations, key=lambda registration: registration.id):
        if (item.source_validator is None
                or not model_types.intersection(item.source_node_types)):
            continue
        if inventory.get("inet", {}).get("version") != item.inet_version:
            raise DocumentError(
                "UNSUPPORTED_BINDING",
                item.id + " source contract requires its pinned INET version",
            )
        try:
            item.source_validator(plan)
        except DocumentError:
            raise
        except Exception as error:
            raise DocumentError(
                "INVALID_BINDING_EXECUTION",
                item.id + " source validator raised an unexpected error: "
                + type(error).__name__,
            ) from error



def describe_protocol_capabilities(
    bindings: Sequence[GraphBindingContract],
) -> list[dict[str, Any]]:
    """Deterministic, source-only declaration of expandable protocol support.

    This metadata never claims that native packets were observed. Actual
    acceptance requires the independent, same-commit pinned engine gate.
    """
    registrations = tuple(bindings)
    plan_graph_bindings({"facts": []}, registrations)
    return [
        {
            "id": item.id,
            "inetVersion": item.inet_version,
            "factKinds": sorted(item.kinds),
            "requires": sorted(item.requires),
            "requiresByKind": {
                kind: sorted(dependencies)
                for kind, dependencies in item.requires_by_kind
            },
            "nativeRootApplicationKinds": sorted(item.native_root_app_kinds),
            "nativeRootRequires": sorted(item.native_root_requires),
            "nativeRootLegacyFields": sorted(item.native_root_legacy_fields),
            "hostApps": item.emits_host_apps,
            "productNedTypes": sorted(item.product_types),
            "effectOwnership": {
                "iniExact": sorted(item.setting_claims),
                "iniPrefixes": sorted(item.setting_prefixes),
                "nedNodeParameters": sorted(item.node_parameter_claims),
                "mayAddModules": item.module_source_contract is not None,
                "mayAddConnections": item.connection_source_contract is not None,
            },
            "sourceNodeTypes": sorted(item.source_node_types),
            "activationNodeTypes": sorted(item.activation_node_types),
            "runtimeCompositionGuards": [
                {
                    "identity": guard.identity,
                    "inetVersion": guard.inet_version,
                    "eventKind": guard.event_kind,
                    "endpointNedTypes": sorted(guard.endpoint_ned_types),
                    "reason": guard.reason,
                    "permittedLibrarySha256": guard.permitted_library_sha256,
                }
                for guard in item.composition_guards
            ],
            "status": "REGISTERED_SOURCE_ADAPTER_NATIVE_PROOF_REQUIRED",
        }
        for item in sorted(registrations, key=lambda binding: binding.id)
    ]
