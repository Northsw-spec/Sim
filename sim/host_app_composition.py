"""Deterministic, fail-closed composition of independently bound INET host apps.

A protocol adapter may emit one *provisional* app[0] configuration per host
without owning every app on that host. For hosts shared by distinct trusted
adapters, preserve each adapter's immutable emitted bundle and only at the
final compilation boundary assign explicit app[N] slots. No packets are
processed by Python; real execution remains pinned OMNeT++/INET.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from typing import Any, Mapping, Sequence

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting

MAX_TYPED_APPS_PER_HOST = 16


def multiplexed_hosts(
    document: Mapping[str, Any], schedule: Sequence[Any],
) -> frozenset[str]:
    """Find hosts receiving apps from more than one explicit source adapter."""
    families: dict[str, set[str]] = defaultdict(set)
    for adapter in schedule:
        if not adapter.emits_host_apps:
            continue
        for fact in document["facts"]:
            kind = fact["kind"] + "@" + str(fact["kindVersion"])
            if kind in adapter.kinds and fact.get("ownerId") is not None:
                families[fact["ownerId"]].add(adapter.id)
    return frozenset(host for host, owners in families.items() if len(owners) > 1)


def capture_host_app_bundles(
    before: EngineIR, after: EngineIR, adapter_id: str,
    hosts: frozenset[str],
) -> tuple[EngineIR, tuple[tuple[str, str, tuple[EngineSetting, ...]], ...]]:
    """Extract only owned new settings for hosts requiring multi-app slots.

    An adapter must emit exactly one provisional numApps=1/app[0].typename
    and cannot combine multiple apps in one undocumented provisional bundle.
    This does NOT remove or rewrite any preexisting source override.
    """
    if not hosts:
        return after, ()
    retained = list(before.settings)
    captured: dict[str, list[EngineSetting]] = defaultdict(list)
    for setting in after.settings[len(before.settings):]:
        if (setting.scope == "module" and setting.module_id in hosts
                and (setting.path == "numApps" or setting.path.startswith("app["))):
            captured[setting.module_id].append(setting)
        else:
            retained.append(setting)
    result = []
    for host in sorted(captured):
        settings = captured[host]
        paths = [setting.path for setting in settings]
        if (paths.count("numApps") != 1
                or paths.count("app[0].typename") != 1
                or any(setting.path != "numApps" and not setting.path.startswith("app[0].")
                       for setting in settings)
                or len(paths) != len(set(paths))
                or next(s.value for s in settings if s.path == "numApps") != 1):
            raise DocumentError("INVALID_APPLICATION_BUNDLE",
                                adapter_id + " emitted an incomplete multi-app bundle for " + host)
        result.append((host, adapter_id, tuple(settings)))
    return replace(after, settings=tuple(retained)), tuple(result)


def compose_host_app_bundles(
    plan: EngineIR,
    multi_hosts: frozenset[str],
    bundles: Sequence[tuple[str, str, tuple[EngineSetting, ...]]],
) -> EngineIR:
    """Assign stable INET app slots; reject incomplete/competing authorities."""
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
        if len(apps) < 2:
            raise DocumentError("INVALID_APPLICATION_BUNDLE",
                                host + " is missing one or more promised protocol apps")
        if len(apps) > MAX_TYPED_APPS_PER_HOST:
            raise DocumentError("RESOURCE_LIMIT", "too many concurrently bound apps on " + host)
        owners = [adapter for adapter, _ in apps]
        if len(owners) != len(set(owners)):
            raise DocumentError("INVALID_APPLICATION_BUNDLE",
                                "multiple provisional app bundles from the same adapter")
        additions.append(EngineSetting("module", "numApps", len(apps), module_id=host))
        for index, (_, settings) in enumerate(apps):
            for setting in settings:
                if setting.path == "numApps":
                    continue
                new_path = "app[" + str(index) + "]" + setting.path[len("app[0]"):]
                additions.append(replace(setting, path=new_path))
    return replace(plan, settings=plan.settings + tuple(additions))
