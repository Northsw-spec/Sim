"""Deterministic OMNeT++ INI rendering from approved, protocol-neutral IR.

First-match wildcard precedence is deliberate, not a lexical side effect.
Optional native packet recording is composed as separate CapturePlan data.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .domain import DocumentError, MODULE_REF_RE
from .engine_ir import EngineIR, EngineNode, EngineConnection
from .render_literals import _canonical_json, _literal
from .capture_planner import plan_native_captures

OUTPUT_VECTOR_BUFFER_BYTES = 4 * 1024
OUTPUT_VECTOR_MEMORY_LIMIT_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class IniRendering:
    ini_source: str
    pcap_captures: tuple[dict[str, Any], ...]
    wifi_pcap_captures: tuple[dict[str, Any], ...]


def render_ini(
    plan: EngineIR, network_name: str, module_names: Mapping[str, str],
    document: Mapping[str, Any], inventory: Mapping[str, Any],
    modules: Sequence[EngineNode], links: Sequence[EngineConnection],
    *, record_eventlog: bool, record_pcap: bool, record_wifi_pcap: bool,
) -> IniRendering:
    """Emit canonical options plus opt-in native capture settings."""
    # OMNeT++ 6.4 uses FIRST MATCH for wildcard INI parameter
    # assignments. Sorting the final key lexically alone is unsafe:
    # "**.numApps" sorts before "*.host.numApps" even though the
    # explicit module assignment should be authoritative. Do not invent
    # all unknown runtime-generated module paths from source patterns.
    # IR validation additionally rejects conflicting same-class patterns
    # proven to overlap on a declared source node. Instead guarantee the
    # one ordering we can prove for all generated INI entries:
    # explicit modules before all patterns, and the universal "**"
    # selector after all narrower patterns. Keep deterministic ordering
    # within each class for canonical-v3 permutation invariance.
    settings: list[tuple[int, str, str, Any]] = []
    # EngineIR validation checks duplicate settings by (scope, source target,
    # path), before module IDs become NED paths. A raw pattern may name the
    # very same final key as a module-scoped setting. Two byte-identical INI
    # keys with different source authorities must not silently depend on
    # first-match order, even when both source records were individually
    # valid. Check *after* resolving module names, without approximating
    # complex wildcard overlap in Python.
    emitted_keys: dict[str, int] = {}
    for index, setting in enumerate(plan.settings):
        if setting.scope == "module":
            target = "*." + module_names[setting.module_id] + "."
            precedence = 0
        elif setting.scope == "pattern":
            target = setting.pattern + "."
            precedence = 2 if setting.pattern == "**" else 1
        elif setting.scope == "global":
            target = ""
            precedence = 3
        else:
            raise DocumentError(
                "UNSUPPORTED_SCOPE", "invalid INI setting scope",
                f"$.settings[{index}].scope",
            )
        emitted_path = target + setting.path
        if emitted_path in emitted_keys:
            raise DocumentError(
                "DUPLICATE_SETTING",
                "two distinct source INI settings emit the identical key "
                + emitted_path + " (earlier at $.settings["
                + str(emitted_keys[emitted_path]) + "])",
                f"$.settings[{index}]",
            )
        emitted_keys[emitted_path] = index
        settings.append((precedence, emitted_path,
                         _canonical_json(setting.value), setting.value))
    route_dump_requested = any(
        node.ned_type == "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
        and node.parameters.get("dumpRoutes") is True
        for node in plan.nodes
    )
    if route_dump_requested:
        express_mode_settings = [
            setting for setting in plan.settings
            if setting.path == "cmdenv-express-mode"
        ]
        if express_mode_settings and (
            len(express_mode_settings) != 1
            or express_mode_settings[0].scope != "global"
            or type(express_mode_settings[0].value) is not bool
            or express_mode_settings[0].value is not False
        ):
            raise DocumentError(
                "ROUTE_DUMP_REQUIRES_VERBOSE_LOGGING",
                "Ipv4NetworkConfigurator.dumpRoutes requires global cmdenv-express-mode=false",
                "$.inetOverrides.settings",
            )
        if not express_mode_settings:
            # INET emits the real configured IIpv4RoutingTable through EV_INFO.
            # Cmdenv express mode suppresses it, so an authored dumpRoutes=true
            # must also preserve that diagnostic in the runner-owned run.log.
            settings.append((3, "cmdenv-express-mode", "false", False))
    settings.sort(key=lambda item: (item[0], item[1], item[2]))
    # The pinned OMNeT++ 6.4.0 engine does NOT implement the 6.5
    # unused-entry-check / unused-entry-check-time options. Do not copy
    # options from the latest online manual into a pinned older engine.
    # A native network root is selected directly by OMNeT++, not wrapped
    # inside a generated compound module. Existing graph documents retain
    # their original generated-root behavior unchanged.
    selected_network = (plan.native_root.ned_type if plan.native_root is not None
                        else "sim.generated." + network_name)
    ini = ["[General]", f"network = {selected_network}",
           f"sim-time-limit = {plan.time_limit}", f"seed-set = {plan.seed}"]
    if plan.native_root is not None:
        for name, value in sorted(plan.native_root.parameters.items()):
            # A single-level wildcard targets the native network root itself.
            # The pinned OMNeT++ INI resolver owns the actual value semantics.
            ini.append(f"*.{name} = {_literal(value)}")
        for child in sorted(plan.native_root.module_bindings, key=lambda x: x.slot):
            for name, value in sorted(child.parameters.items()):
                # An exact, source-bound direct child, never a free-form INI
                # wildcard or an inferred dynamic module location.
                ini.append(f"*.{child.slot}.{name} = {_literal(value)}")
        # Pinned StandardHost app[numApps] like IApp; never arbitrary INI.
        # Sort by source so equivalent two-source lists compile identically.
        probes = ((plan.native_root.icmp_probe,)
                  if plan.native_root.icmp_probe is not None
                  else plan.native_root.icmp_probes)
        for probe in sorted(probes, key=lambda item: item.source):
            source = "*." + probe.source
            ini.extend([
                f"{source}.numApps = 1",
                f'{source}.app[0].typename = "PingApp"',
                f'{source}.app[0].destAddr = "{probe.destination}"',
                f"{source}.app[0].count = {probe.count}",
                f"{source}.app[0].startTime = 1s",
                f"{source}.app[0].sendInterval = 0.25s",
            ])
    for _precedence, path, _canonical_value, value in settings:
        if isinstance(value, Mapping) and value.get("type") == "xml":
            text = value["value"]
            text = MODULE_REF_RE.sub(lambda match: module_names[match.group(1)], text)
            emitted = f"xml({json.dumps(text, ensure_ascii=False)})"
        else:
            emitted = _literal(value)
        ini.append(f"{path} = {emitted}")
    # OMNeT++ reserves each vector's full per-vector buffer on registration.
    # Its total output-vectors-memory-limit caps samples later, not these
    # up-front reservations; 1 MiB per vector exhausts virtual memory on
    # ordinary host topologies with thousands of registered result vectors.
    ini.extend([
        f"output-vectors-memory-limit = {OUTPUT_VECTOR_MEMORY_LIMIT_BYTES // (1024 * 1024)}MiB",
        f"**.vector-buffer = {OUTPUT_VECTOR_BUFFER_BYTES // 1024}KiB",
    ])
    capture = plan_native_captures(
        document, inventory, modules, links, module_names, network_name,
        record_pcap=record_pcap, record_wifi_pcap=record_wifi_pcap,
    )
    ini.extend(capture.ini_lines)
    if record_eventlog:
        # Private opt-in for source-bound probes, never default source behavior.
        # Bounded by the runner's file limits; truncated logs cannot prove hops.
        ini.extend([
            "record-eventlog = true",
            "eventlog-file = ${resultdir}/sim-kernel.elog",
            "eventlog-max-size = 16MiB",
            "eventlog-min-truncated-size = 8MiB",
        ])
    ini_source = "\n".join(ini) + "\n"

    return IniRendering(
        ini_source, capture.ethernet_captures, capture.wifi_captures,
    )
