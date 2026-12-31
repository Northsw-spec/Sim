"""Deterministic, fail-closed composition of independently bound INET host apps.

A protocol adapter may emit versioned *provisional* app[i] configurations per host
without owning every app on that host. For hosts shared by distinct trusted
adapters, preserve each adapter's immutable emitted bundle and only at the
final compilation boundary assign explicit app[N] slots. No packets are
processed by Python; real execution remains pinned OMNeT++/INET.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
import re
from typing import Any, Mapping, Sequence

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting

MAX_TYPED_APPS_PER_HOST = 16


def host_app_expectations(
    document: Mapping[str, Any], schedule: Sequence[Any],
) -> dict[str, dict[str, int]]:
    """Source-bound app inventory: one typed app per executable app fact.

    This is derived *before* any adapter runs, for single and shared hosts.
    Otherwise two successful
    protocol bundles can mask a third registered adapter silently dropping
    its fact, and two apps can mask one missing repeated PingApp instance.
    All currently registered INET 4.7 host-app facts bind one real app each.
    """
    # The validated registry has one owner for every fact-version.
    # Build the active host-app routing table once, then read source facts
    # once. The previous nested loops multiplied up to 50k authored facts
    # by every registered protocol family, even when most were unrelated.
    app_owner_by_kind: dict[str, str] = {}
    for adapter in schedule:
        if adapter.emits_host_apps:
            for kind in adapter.host_app_fact_kinds or adapter.kinds:
                app_owner_by_kind[kind] = adapter.id

    counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for fact in document["facts"]:
        owner = app_owner_by_kind.get(fact["kind"] + "@" + str(fact["kindVersion"]))
        host = fact.get("ownerId")
        if owner is not None and host is not None:
            counts[host][owner] += 1
    return {
        host: dict(sorted(adapters.items()))
        for host, adapters in sorted(counts.items())
    }


def multiplexed_hosts(
    document: Mapping[str, Any], schedule: Sequence[Any],
) -> frozenset[str]:
    """Find hosts receiving more than one explicit typed application fact."""
    return frozenset(
        host for host, owners in host_app_expectations(document, schedule).items()
        if sum(owners.values()) > 1
    )


def _parse_provisional_app_path(path: str, count: int) -> tuple[int, str]:
    """Accept only unique ASCII decimal slot spellings before reindexing.

    app[00] and app[0] may be distinct raw strings, but would become
    the same slot after normalization. Reject aliases, not just duplicate
    raw paths, to avoid conflicting INI authority.
    """
    match = re.fullmatch(
        r"app\[(0|[1-9][0-9]*)\]\.([A-Za-z][A-Za-z0-9_.]*)", path,
    )
    if (match is None
            or len(match.group(1)) > len(str(MAX_TYPED_APPS_PER_HOST - 1))
            or int(match.group(1)) >= count):
        raise DocumentError(
            "INVALID_APPLICATION_BUNDLE",
            "noncanonical or out-of-range provisional app path: " + path,
        )
    return int(match.group(1)), "." + match.group(2)


def capture_host_app_bundles(
    before: EngineIR, after: EngineIR, adapter_id: str,
    hosts: frozenset[str], *, strip_hosts: frozenset[str] | None = None,
) -> tuple[EngineIR, tuple[tuple[str, str, tuple[EngineSetting, ...]], ...]]:
    """Audit the selected hosts and optionally strip a smaller host subset.

    An adapter must declare exactly one provisional numApps=N with N typed app[i]
    declarations, and cannot use undocumented index aliases.
    This does NOT remove or rewrite any preexisting source override.
    """
    if strip_hosts is None:
        strip_hosts = hosts
    if not strip_hosts.issubset(hosts):
        raise DocumentError(
            "INVALID_APPLICATION_BUNDLE", "stripped app hosts were not audited",
        )
    if not hosts:
        return after, ()
    retained = list(before.settings)
    captured: dict[str, list[EngineSetting]] = defaultdict(list)
    for setting in after.settings[len(before.settings):]:
        if (setting.scope == "module" and setting.module_id in hosts
                and (setting.path == "numApps" or setting.path.startswith("app["))):
            captured[setting.module_id].append(setting)
            if setting.module_id not in strip_hosts:
                retained.append(setting)
        else:
            retained.append(setting)
    result = []
    for host in sorted(captured):
        settings = captured[host]
        paths = [setting.path for setting in settings]
        sizes = [item.value for item in settings if item.path == "numApps"]
        count = sizes[0] if len(sizes) == 1 else None
        if (type(count) is not int or count < 1 or count > MAX_TYPED_APPS_PER_HOST
                or len(paths) != len(set(paths))):
            raise DocumentError("INVALID_APPLICATION_BUNDLE",
                                adapter_id + " emitted invalid numApps or duplicate paths for " + host)
        expected_typenames = {f"app[{index}].typename" for index in range(count)}
        found_typenames = {path for path in paths if path.endswith(".typename")}
        if found_typenames != expected_typenames:
            raise DocumentError("INVALID_APPLICATION_BUNDLE",
                                adapter_id + " omitted typed INET app declarations for " + host)
        for setting in settings:
            if setting.path == "numApps":
                continue
            _parse_provisional_app_path(setting.path, count)
        result.append((host, adapter_id, tuple(settings)))
    return replace(after, settings=tuple(retained)), tuple(result)


def _strict_app_values_equal(actual: Any, expected: Any) -> bool:
    """Compare JSON-like INET fields with exact types at every depth.

    Python considers True == 1 and 1234.0 == 1234, but an INET NED
    integer port must not silently become a boolean or floating-point
    parameter. The same guard applies to nested quantity/duration records
    and future list-valued source app contracts.
    """
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return (actual.keys() == expected.keys()
                and all(_strict_app_values_equal(actual[key], value)
                        for key, value in expected.items()))
    if isinstance(expected, (list, tuple)):
        return (len(actual) == len(expected)
                and all(_strict_app_values_equal(a, b)
                        for a, b in zip(actual, expected)))
    return actual == expected


def verify_host_app_emissions(
    before: EngineIR, after: EngineIR, adapter_id: str,
    expected_counts: Mapping[str, int], all_hosts: frozenset[str],
    expected_apps: Mapping[str, Sequence[Mapping[str, Any]]], *,
    emitted_bundles: Sequence[tuple[str, str, tuple[EngineSetting, ...]]] | None = None,
) -> None:
    """Audit exact source-bound per-app fields, even on single-app hosts.

    Protocol-specific source projections are registered separately from
    renderer implementations and are frozen before adapter execution.
    This is compiler proof, not an INET runtime behavior claim.
    """
    # The stage supplies the single capture from the raw renderer result.
    # Preserve the original direct-caller path for existing verifier users.
    if emitted_bundles is None:
        _, emitted = capture_host_app_bundles(before, after, adapter_id, all_hosts)
    else:
        emitted = emitted_bundles
    observed: dict[str, int] = {}
    for host, owner, settings in emitted:
        if owner != adapter_id or host in observed:
            raise DocumentError("INVALID_APPLICATION_BUNDLE",
                                adapter_id + " emitted an ambiguous app owner")
        observed[host] = next(s.value for s in settings if s.path == "numApps")
    if observed != dict(expected_counts):
        raise DocumentError(
            "INVALID_APPLICATION_BUNDLE",
            adapter_id + " omitted or invented source-authored host apps",
        )
    if (set(expected_apps) != set(expected_counts)
            or any(len(expected_apps[host]) != count
                   for host, count in expected_counts.items())):
        raise DocumentError(
            "INVALID_APPLICATION_SEMANTICS",
            adapter_id + " source app contract does not cover every authored fact",
        )
    for host, _, settings in emitted:
        by_slot: dict[int, dict[str, Any]] = defaultdict(dict)
        count = observed[host]
        for setting in settings:
            if setting.path == "numApps":
                continue
            index, suffix = _parse_provisional_app_path(setting.path, count)
            by_slot[index][suffix[1:]] = setting.value
        actual = [by_slot[index] for index in range(count)]
        expected = [dict(fields) for fields in expected_apps[host]]
        if not _strict_app_values_equal(actual, expected):
            raise DocumentError(
                "INVALID_APPLICATION_SEMANTICS",
                adapter_id + " generated mismatched app class or parameters for " + host,
            )



def validate_composed_host_app_vectors(
    plan: EngineIR,
    expected_app_facts: Mapping[str, Mapping[str, int]],
    inventory: Mapping[str, Any],
) -> None:
    """Prove the *final* host-app slots against source-reviewed NED IApp.

    This post-composition check covers singleton and multiplexed hosts. It
    does not reorder, rewrite or infer a single INI field. Source->app
    oracles have already audited exact parameters, while this independent
    reviewed NED signature gate checks the final vector ownership and
    selected module interfaces. Only hosts with versioned executable app
    facts are in scope: arbitrary source INI overrides are not reinterpreted.
    """
    if not expected_app_facts:
        return
    from .ned_model_contracts import VectorResolver
    resolver = VectorResolver(inventory)
    nodes = {node.identity: node for node in plan.nodes}
    # One settings pass for all hosts. Per-host rescans previously cost
    # O(hosts * settings), even for unrelated protocol INI options.
    settings_by_host: dict[str, list[EngineSetting]] = defaultdict(list)
    for setting in plan.settings:
        if (setting.scope == "module"
                and setting.module_id in expected_app_facts
                and (setting.path == "numApps" or setting.path.startswith("app["))):
            settings_by_host[setting.module_id].append(setting)
    for host_id in sorted(expected_app_facts):
        node = nodes.get(host_id)
        if node is None:
            raise DocumentError(
                "INVALID_APPLICATION_BUNDLE",
                "source app inventory has no executable INET host: " + host_id,
            )
        relevant = settings_by_host.get(host_id, ())
        counts = [setting.value for setting in relevant
                  if setting.path == "numApps"]
        expected_count = sum(expected_app_facts[host_id].values())
        if (len(counts) != 1 or type(counts[0]) is not int
                or counts[0] != expected_count
                or not 1 <= counts[0] <= MAX_TYPED_APPS_PER_HOST):
            raise DocumentError(
                "INVALID_APPLICATION_BUNDLE",
                "final host app vector has mismatched size: " + host_id,
            )
        selected: dict[int, str] = {}
        for setting in relevant:
            if setting.path == "numApps":
                continue
            index, suffix = _parse_provisional_app_path(
                setting.path, counts[0],
            )
            if suffix != ".typename":
                continue
            if index in selected:
                raise DocumentError(
                    "INVALID_APPLICATION_BUNDLE",
                    "two app type selectors occupy one final slot",
                )
            selected[index] = setting.value
        # The NED resolver rejects holes, booleans as indices/values,
        # unsupported module types, ambiguous short names and source
        # declaration mismatches. It resolves AdhocHost via its reviewed
        # extends chain, not a string-prefix heuristic.
        resolved = resolver.resolve(
            node.ned_type, "app", counts[0], selected,
        )
        if len(resolved) != expected_count:
            raise DocumentError(
                "INVALID_APPLICATION_BUNDLE",
                "source app facts were not fully represented in final NED app[]",
            )


def compose_host_app_bundles(
    plan: EngineIR,
    multi_hosts: frozenset[str],
    bundles: Sequence[tuple[str, str, tuple[EngineSetting, ...]]],
    expected_app_facts: Mapping[str, Mapping[str, int]],
) -> EngineIR:
    """Assign stable INET app slots only after exact source-to-app accounting.

    A syntactically valid bundle is not enough: every originally authored
    app fact must produce exactly one slot under its registered adapter.
    """
    if set(expected_app_facts) != set(multi_hosts):
        raise DocumentError("INVALID_APPLICATION_BUNDLE",
                            "app fact inventory and multiplexed hosts diverged")
    if not multi_hosts:
        if bundles:
            raise DocumentError("INVALID_APPLICATION_BUNDLE", "unexpected app bundle")
        return plan
    by_host: dict[str, list[tuple[str, tuple[EngineSetting, ...]]]] = defaultdict(list)
    for host, adapter, settings in bundles:
        if host not in multi_hosts:
            raise DocumentError("INVALID_APPLICATION_BUNDLE", "app bundle has unexpected host")
        by_host[host].append((adapter, settings))
    additions: list[EngineSetting] = []
    for host in sorted(multi_hosts):
        apps = sorted(by_host[host], key=lambda part: part[0])
        owners = [adapter for adapter, _ in apps]
        if len(owners) != len(set(owners)):
            raise DocumentError("INVALID_APPLICATION_BUNDLE",
                                "multiple provisional app bundles from the same adapter")
        counts = [next((s.value for s in settings if s.path == "numApps"), 0)
                  for _, settings in apps]
        total = sum(counts)
        if total < 2:
            raise DocumentError("INVALID_APPLICATION_BUNDLE",
                                host + " is missing one or more promised protocol apps")
        if total > MAX_TYPED_APPS_PER_HOST:
            raise DocumentError("RESOURCE_LIMIT", "too many concurrently bound apps on " + host)
        required = expected_app_facts[host]
        if (set(owners) != set(required)
                or any(type(required[adapter]) is not int
                       or required[adapter] < 1
                       or type(count) is not int
                       or count != required[adapter]
                       for adapter, count in zip(owners, counts))):
            raise DocumentError(
                "INVALID_APPLICATION_BUNDLE",
                host + " is missing or miscounting source-authored protocol apps",
            )
        additions.append(EngineSetting("module", "numApps", total, module_id=host))
        offset = 0
        for (_, settings), count in zip(apps, counts):
            for setting in settings:
                if setting.path == "numApps":
                    continue
                slot, suffix = _parse_provisional_app_path(setting.path, count)
                new_path = "app[" + str(offset + slot) + "]" + suffix
                additions.append(replace(setting, path=new_path))
            offset += count
    return replace(plan, settings=plan.settings + tuple(additions))
