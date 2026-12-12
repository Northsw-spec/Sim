"""Deterministic, protocol-neutral OMNeT++ NED topology renderer.

Accepts the already projected EngineIR. It owns scope identities, compound
NED declarations, module instances and explicit scoped connections, but
never constructs INI options, PCAP recorders or protocol-specific effects.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineNode, EngineGroup, EngineConnection
from .render_literals import _canonical_json, _literal


@dataclass(frozen=True)
class NedRendering:
    network_name: str
    ned_source: str
    module_names: Mapping[str, str]
    modules: tuple[EngineNode, ...]
    links: tuple[EngineConnection, ...]
    groups: tuple[EngineGroup, ...]


def render_ned(plan: EngineIR) -> NedRendering:
    """Emit the same canonical source with linear scope grouping, one pass."""
    modules = sorted(plan.nodes, key=lambda item: item.identity)
    links = sorted(plan.connections, key=lambda item: item.identity)
    groups = sorted(plan.groups, key=lambda item: item.identity)
    # The same names are used by INET adapters that target nested modules
    # (notably Ipv4NodeConfigurator's absolute configurator path).
    local_names, group_names, module_names = plan.resolved_ned_names()
    # Module instance names are scoped by the *owning* compound: two
    # different pods may each contain a module named "host". The NED renderer
    # checks per-compound collisions below, including generated group names.
    # Absolute module_names remain unique for INI and evidence attribution.
    if len(set(module_names.values())) != len(module_names):
        raise DocumentError("IDENTITY_COLLISION", "duplicate fully scoped NED module path")
    if len(set(group_names.values())) != len(group_names):
        raise DocumentError("IDENTITY_COLLISION", "stable NED group name collision detected")
    # Local module names share a namespace with generated child group names.
    # An explicit nedName must never shadow a generated compound instance.
    scopes: dict[str | None, set[str]] = {}
    for node in modules:
        names = scopes.setdefault(node.parent_group, set())
        if local_names[node.identity] in names:
            raise DocumentError("IDENTITY_COLLISION", "duplicate module name in NED scope")
        names.add(local_names[node.identity])
    for group in groups:
        names = scopes.setdefault(group.parent_group, set())
        if group_names[group.identity] in names:
            raise DocumentError("IDENTITY_COLLISION", "generated group collides with NED module name")
        names.add(group_names[group.identity])

    # Full paths feed scalar assertions, scoped INI settings, INET module
    # references and XML selectors. Connections still use local NED names.
    used_types = {module.ned_type for module in modules}
    used_types.update(link.channel_type for link in links if link.channel_type)
    by_short_name: dict[str, set[str]] = {}
    for full_name in used_types:
        by_short_name.setdefault(full_name.rsplit(".", 1)[-1], set()).add(full_name)
    colliding_names = {
        short for short, qualified in by_short_name.items() if len(qualified) > 1
    }

    def type_reference(full_name: str) -> str:
        short = full_name.rsplit(".", 1)[-1]
        return full_name if short in colliding_names else short

    canonical = _canonical_json(plan.stable_fingerprint())
    network_name = "SimNetwork_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    group_types = {
        group.identity: "SimGroup_" + hashlib.sha256(
            (canonical + "\0" + group.identity).encode("utf-8")).hexdigest()[:12]
        for group in groups
    }
    imports = "\n".join(
        f"import {name};" for name in sorted(used_types)
        if name.rsplit(".", 1)[-1] not in colliding_names
    )
    lines = ["package sim.generated;", "", imports, ""]

    node_scopes = {node.identity: node.parent_group for node in modules}
    group_by_id = {group.identity: group for group in groups}

    # Index once by the owning compound. The old NED writer scanned every
    # module, group and link again for EACH compound (quadratic on large
    # grouped topologies), even though all ownership is already explicit.
    nodes_by_parent: dict[str | None, list[EngineNode]] = {}
    groups_by_parent: dict[str | None, list[EngineGroup]] = {}
    links_by_scope: dict[str | None, list[EngineConnection]] = {}
    for node in modules:
        nodes_by_parent.setdefault(node.parent_group, []).append(node)
    for group in groups:
        groups_by_parent.setdefault(group.parent_group, []).append(group)
    for link in links:
        owning_scope = (link.scope_group if link.scope_declared
                        else node_scopes[link.source.node_id])
        links_by_scope.setdefault(owning_scope, []).append(link)

    def append_scope(parent_group: str | None) -> None:
        # A NED connection is always defined by its directly owning
        # compound; a generated gate allows one checked interior connection
        # and a separate exterior connection at the parent's level.
        children = nodes_by_parent.get(parent_group, ())
        nested = groups_by_parent.get(parent_group, ())
        current = group_by_id.get(parent_group)
        if current and current.scalar_gates:
            lines.append("    gates:")
            for gate, direction in sorted(current.scalar_gates.items()):
                lines.append(f"        {direction} {gate};")
        if children or nested:
            lines.append("    submodules:")
            for index, (local_name, ned_type, parameters, gates, position) in enumerate(
                [(local_names[node.identity], type_reference(node.ned_type),
                  node.parameters, node.gate_sizes, node.ned_position)
                 for node in children]
                + [(group_names[group.identity], group_types[group.identity], {}, {}, None)
                   for group in nested]
            ):
                if index:
                    lines.append("")
                lines.append(f"        {local_name}: {ned_type} {{")
                if parameters:
                    lines.append("            parameters:")
                    for param_name, param_value in sorted(parameters.items()):
                        lines.append(f"                {param_name} = {_literal(param_value)};")
                if position is not None:
                    # Only explicit engine-side NED coordinates affect this
                    # annotation. UI drag/pan/zone layout never alters it.
                    lines.append(f'            @display("p={position[0]},{position[1]}");')
                if gates:
                    lines.append("            gates:")
                    for gate_name, size in sorted(gates.items()):
                        lines.append(f"                {gate_name}[{size}];")
                lines.append("        }")
        scope_links = links_by_scope.get(parent_group, ())
        if scope_links:
            lines.append("    connections:")
            for link in scope_links:
                source, destination = link.source, link.target
                def ned_gate(endpoint: Any) -> str:
                    if endpoint.node_id in group_by_id:
                        # Inside the owning group, refer to the gate directly;
                        # outside, refer to the generated child group instance.
                        prefix = ("" if endpoint.node_id == parent_group
                                  else group_names[endpoint.node_id] + ".")
                    else:
                        prefix = local_names[endpoint.node_id] + "."
                    return (prefix + endpoint.gate +
                            (f"[{endpoint.index}]" if endpoint.index is not None else ""))
                left = ned_gate(source)
                right = ned_gate(destination)
                arrow = " --> " if link.direction == "directed" else " <--> "
                if link.channel_type:
                    channel = type_reference(link.channel_type)
                    if link.channel_parameters:
                        channel += " { " + "; ".join(
                            f"{name} = {_literal(value)}"
                            for name, value in sorted(link.channel_parameters.items())
                        ) + "; }"
                    lines.append(f"        {left}{arrow}{channel}{arrow}{right};")
                else:
                    lines.append(f"        {left}{arrow}{right};")

    # All generated compound NED types are declared in one real NED source
    # file. They are NOT fake device models or wrappers around arbitrary
    # existing INET compound types with inaccessible internals.
    for group in groups:
        lines.extend([f"module {group_types[group.identity]}", "{"])
        append_scope(group.identity)
        lines.extend(["}", ""])
    lines.extend([f"network {network_name}", "{"])
    append_scope(None)
    lines.append("}")
    ned_source = "\n".join(lines) + "\n"

    return NedRendering(
        network_name, ned_source, module_names,
        tuple(modules), tuple(links), tuple(groups),
    )
