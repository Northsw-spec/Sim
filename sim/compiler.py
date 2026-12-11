"""Deterministic, fail-closed NED/INI composition for discovered INET models."""

from __future__ import annotations

import hashlib
from fnmatch import fnmatchcase
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Mapping, Sequence

if TYPE_CHECKING:
    from .binding_registry import GraphBindingContract

from .domain import DocumentError, MODULE_REF_RE, validate_document
from .engine_ir import EngineIR
from .physical_bindings import PHYSICAL_PORTS

OUTPUT_VECTOR_BUFFER_BYTES = 4 * 1024
OUTPUT_VECTOR_MEMORY_LIMIT_BYTES = 16 * 1024 * 1024
RUNNER_OWNED_RESULT_PATHS = frozenset({
    "vector-buffer", "output-vectors-memory-limit",
    # These options were introduced in OMNeT++ 6.5, and must not be
    # inserted into pinned 6.4.0 models by authored INI overrides.
    "unused-entry-check", "unused-entry-check-time",
    "record-eventlog", "eventlog-file", "eventlog-max-size",
    "eventlog-min-truncated-size",
    "pcaprecorder", "recordpcap", "numpcaprecorders", "pcapfile",
    # A user-supplied wildcard module pattern may target a PcapRecorder
    # without naming it. Its capture fidelity, output selection, and file
    # handling options must therefore also remain runner-owned.
    "fileformat", "snaplen", "timeprecision", "packetfilter",
    "alwaysflush", "modulesnamepatterns", "modulenamepatterns",
    "sendingsignalnames", "receivingsignalnames", "dumpprotocols",
    "dumpbadframes", "recordemptypackets", "enableconvertingpackets",
    "helpers",
})


@dataclass(frozen=True)
class GeneratedModel:
    network_type: str
    ned_path: str
    ned_source: str
    ini_source: str
    module_names: Mapping[str, str]
    status: str = "GENERATED_NOT_RUN"
    pcap_captures: tuple[dict[str, Any], ...] = ()
    wifi_pcap_captures: tuple[dict[str, Any], ...] = ()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _ned_identifier(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", value)


def _literal(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, Mapping):
        kind = value["type"]
        payload = value["value"]
        if kind in {"duration", "quantity"}:
            return payload
        if kind == "xml":
            return f"xml({json.dumps(payload, ensure_ascii=False)})"
        if kind == "map":
            return _map_literal(payload)
        if kind == "list":
            return _list_literal(payload)
    raise DocumentError("UNSUPPORTED_VALUE_TYPE", "value cannot be emitted as an INI literal")


def _data_literal(value: Any) -> str:
    if isinstance(value, Mapping):
        return _map_literal(value)
    if isinstance(value, list):
        return _list_literal(value)
    return _literal(value)


def _map_literal(value: Mapping[str, Any]) -> str:
    if not value:
        return "{}"
    pairs = (f"{json.dumps(key, ensure_ascii=False)} : {_data_literal(child)}" for key, child in sorted(value.items()))
    return "{" + ", ".join(pairs) + "}"


def _list_literal(value: list[Any]) -> str:
    return "[" + ", ".join(_data_literal(child) for child in value) + "]"


def _validate_runner_owned_result_options(plan: EngineIR) -> None:
    """Keep archived expert settings readable but refuse them at execution."""
    for index, setting in enumerate(plan.settings):
        # A [*] is an INET interface-array *index*, not a wildcard for
        # a property name. Never treat its bracket token as a protected
        # setting: doing so falsely rejects legitimate VLAN/STP bindings
        # such as *.eth[*].bridging.vlanPolicy... .
        path_without_indices = re.sub(r"\[(?:\d+|\*)\]", "", setting.path)
        path_parts = [piece.casefold() for piece in
                      path_without_indices.split(".") if piece]
        pattern_parts = []
        if setting.scope == "pattern" and isinstance(setting.pattern, str):
            # Pattern wildcards such as ** are harmless when paired with a
            # safe concrete option, but "*pcapRecorder" can also select the
            # protected recorder module. Examine the *composed* INI key.
            pattern_parts = [
                piece.casefold() for piece in
                re.split(r"[.\[\]]", setting.pattern)
                if piece and piece.strip("*")
            ]
        if any(fnmatchcase(protected, piece)
               for piece in path_parts + pattern_parts
               for protected in RUNNER_OWNED_RESULT_PATHS):
            raise DocumentError(
                "UNSAFE_INI_SETTING",
                "native result recording, PCAP and eventlog options are owned by the application runner",
                f"$.settings[{index}].path",
            )


def compile_document(document: Any, inventory: Mapping[str, Any],
                     *, record_eventlog: bool = False,
                     record_pcap: bool = False,
                     record_wifi_pcap: bool = False,
                     bindings: Sequence["GraphBindingContract"] | None = None) -> GeneratedModel:
    """Compile typed IR to NED/INI using optional explicit v3 adapter registry.

    Trusted Python integration tests may inject adapters without modifying
    the global registry. Product execution continues to use the unchanged
    GRAPH_BINDINGS default; this does not dynamically load third-party code.
    """
    if type(record_eventlog) is not bool:
        raise ValueError("kernel eventlog recording must be an explicit bool")
    if type(record_pcap) is not bool:
        raise ValueError("Ethernet PCAP recording must be an explicit bool")
    if type(record_wifi_pcap) is not bool:
        raise ValueError("Wi-Fi PCAP recording must be an explicit bool")
    if record_wifi_pcap and (not isinstance(document, Mapping) or document.get("schemaVersion") != 3):
        raise DocumentError("UNSUPPORTED_WIFI_PCAP_SCOPE",
                            "runner-owned native Wi-Fi capture requires a canonical v3 source")
    if record_pcap and (not isinstance(document, Mapping) or document.get("schemaVersion") != 3):
        raise DocumentError("UNSUPPORTED_PCAP_SCOPE",
                            "source-bound PCAP requires canonical NetworkDocument v3 port IDs")
    if isinstance(document, Mapping) and document.get("schemaVersion") == 3:
        from .semantic_v3 import project_v3_for_engine
        plan = project_v3_for_engine(document, inventory, bindings=bindings)
    elif isinstance(document, Mapping) and document.get("schemaVersion") == 2:
        if bindings is not None:
            raise DocumentError(
                "UNSUPPORTED_BINDING_REGISTRY",
                "protocol adapter injection requires a v3 source document",
            )
        from .semantic import project_v2_for_engine
        plan = EngineIR.from_legacy(project_v2_for_engine(document, inventory))
    else:
        if bindings is not None:
            raise DocumentError(
                "UNSUPPORTED_BINDING_REGISTRY",
                "protocol adapter injection requires a v3 source document",
            )
        plan = EngineIR.from_legacy(validate_document(document, inventory))
    # v3 applies this guard during its final post-adapter EngineIR pass.
    # Older v1/v2 documents historically bypass that full IR validator;
    # enforce this narrowly reviewed safety invariant at the shared compiler
    # boundary too, without changing unrelated legacy compatibility rules.
    from .gate_size_authority import validate_authored_gate_size_authorities
    validate_authored_gate_size_authorities(
        plan.nodes, plan.settings, inventory.get("inet", {}).get("version"),
    )
    from .inet_wireless_boundary import validate_wireless_source
    validate_wireless_source(plan)
    _validate_runner_owned_result_options(plan)
    # Legacy v1/v2 compilers do not pass through the v3 physical adapter.
    # An authored direct ethg/pppg link must nevertheless obey the same
    # native-reviewed channel/media/parameter profile at the COMMON
    # compiler boundary. Generated compound boundary arcs and functional
    # NED connections are handled by their separate source contracts.
    from .channel_parameter_contracts import require_channel_parameter_profile
    module_ids = {node.identity for node in plan.nodes}
    for link in plan.connections:
        if (link.direction != "bidirectional"
                or link.source.node_id not in module_ids
                or link.target.node_id not in module_ids):
            continue
        physical_gates = {"ethg": "network.ethernet", "pppg": "network.ppp"}
        left_gate, right_gate = link.source.gate, link.target.gate
        if left_gate not in physical_gates and right_gate not in physical_gates:
            continue
        if left_gate != right_gate or left_gate not in physical_gates:
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "direct NED cable may not cross incompatible physical gate families",
            )
        require_channel_parameter_profile(
            link.channel_type, physical_gates[left_gate], link.channel_parameters,
            inet_version=inventory.get("inet", {}).get("version"),
        )
    type_kinds = {entry["type"]: entry["kind"] for entry in inventory["declarations"]}
    type_kinds.update({entry["type"]: entry["kind"] for entry in inventory.get("productModules", [])})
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

    def append_scope(parent_group: str | None) -> None:
        # A NED connection is always defined by its directly owning
        # compound; a generated gate allows one checked interior connection
        # and a separate exterior connection at the parent's level.
        children = [node for node in modules if node.parent_group == parent_group]
        nested = [group for group in groups if group.parent_group == parent_group]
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
        scope_links = [
            link for link in links
            if (link.scope_group if link.scope_declared
                else node_scopes[link.source.node_id]) == parent_group
        ]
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

    # OMNeT++ 6.4 uses FIRST MATCH for wildcard INI parameter
    # assignments. Sorting the final key lexically alone is unsafe:
    # "**.numApps" sorts before "*.host.numApps" even though the
    # explicit module assignment should be authoritative. Do not invent
    # a Python wildcard matcher or infer user-supplied pattern overlap.
    # Instead guarantee the one ordering we can prove from the source:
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
        else:
            target = ""
            precedence = 3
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
    settings.sort(key=lambda item: (item[0], item[1], item[2]))
    # The pinned OMNeT++ 6.4.0 engine does NOT implement the 6.5
    # unused-entry-check / unused-entry-check-time options. Do not copy
    # options from the latest online manual into a pinned older engine.
    ini = ["[General]", f"network = sim.generated.{network_name}",
           f"sim-time-limit = {plan.time_limit}", f"seed-set = {plan.seed}"]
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
    captures: list[dict[str, Any]] = []
    if record_pcap:
        # Only ports with an explicitly version-bound INET 4.7.0 Ethernet
        # physical gate may enable interface-local PcapRecorder. Never
        # modify device NED, project facts, or simulate a packet.
        allowed_types = frozenset().union(*(
            contract.module_types for contract in PHYSICAL_PORTS
            if contract.gate == "ethg" and contract.inet_interface_prefix == "eth"
            and contract.inet_version == inventory.get("inet", {}).get("version")
        ))
        node_type = {node.identity: node.ned_type for node in modules}
        bound_ports: dict[tuple[str, int], str] = {}
        for entry in document["elements"]:
            if entry["kind"] != "network.interface":
                continue
            binding = entry.get("properties", {}).get("binding")
            if not isinstance(binding, Mapping) or binding.get("gate") != "ethg":
                continue
            index = binding.get("index")
            if type(index) is not int or index < 0:
                raise DocumentError("UNSUPPORTED_PCAP_SCOPE", "invalid Ethernet capture index")
            key = (entry.get("parentId"), index)
            if key in bound_ports:
                raise DocumentError("UNSUPPORTED_PCAP_SCOPE", "ambiguous source Ethernet capture port")
            bound_ports[key] = entry["id"]
        endpoints: set[tuple[str, int]] = set()
        for link in links:
            for endpoint in (link.source, link.target):
                if (endpoint.gate == "ethg" and type(endpoint.index) is int
                        and endpoint.index >= 0
                        and node_type.get(endpoint.node_id) in allowed_types):
                    endpoints.add((endpoint.node_id, endpoint.index))
        if not endpoints or len(endpoints) > 8:
            raise DocumentError(
                "UNSUPPORTED_PCAP_SCOPE",
                "bounded Ethernet capture requires between one and eight explicitly bound INET ports")
        for node_id, index in sorted(endpoints):
            port_id=bound_ports.get((node_id,index))
            if not isinstance(port_id,str):
                raise DocumentError("UNSUPPORTED_PCAP_SCOPE",
                                    "engine Ethernet gate has no exact source document port")
            scope = f"*.{module_names[node_id]}.eth[{index}]"
            filename = "sim-ethernet-" + hashlib.sha256(
                (node_id + "\0" + str(index)).encode("utf-8")
            ).hexdigest()[:20] + ".pcap"
            captures.append({
                "sourceModuleId": node_id,
                "sourcePortId": port_id,
                "interfaceIndex": index,
                "engineInterfaceModule": network_name + "." + module_names[node_id] + f".eth[{index}]",
                "relativePath": "results/" + filename,
            })
            # PcapRecorder is provided by INET's NetworkInterface superclass.
            # Classic Ethernet PCAP (DLT 1), not the PCAPng default.
            ini.extend([
                f"{scope}.recordPcap = true",
                f"{scope}.pcapRecorder[0].fileFormat = \"pcap\"",
                f"{scope}.pcapRecorder[0].pcapFile = \"${{resultdir}}/{filename}\"",
                f"{scope}.pcapRecorder[0].verbose = false",
                f"{scope}.pcapRecorder[0].alwaysFlush = true",
            ])
        # Pinned INET 4.7 AP/LinkLayerNodeBase/EthernetSwitch NED modules
        # assign descendants' *.fcsMode = this.fcsMode, a NON-DEFAULT
        # assignment that cannot be overridden by per-child INI values.
        # Change only the exact physical capture-owner node parameter,
        # letting NED propagate to both EthernetEncapsulation and MAC.
        # Every node is included once even with many captured interfaces.
        for owner_id in sorted({node_id for node_id, _ in endpoints}):
            ini.append(f'*.{module_names[owner_id]}.fcsMode = "computed"')
    wifi_captures: list[dict[str, Any]] = []
    if record_wifi_pcap:
        # Only a single-root stationary WirelessHost + AccessPoint on the
        # exact pinned INET 4.7.0 model may be observed in normal product acceptance
        # runner. These are native IEEE 802.11 MAC capture ports and must
        # NEVER be reinterpreted as physical NED cables or Ethernet ports.
        eligible_types = frozenset({
            "inet.node.inet.WirelessHost",
            "inet.node.wireless.AccessPoint",
        })
        radio_node_types = frozenset({
            *eligible_types, "inet.node.inet.AdhocHost",
        })
        wireless_nodes = [node for node in modules if node.ned_type in radio_node_types]
        if (inventory.get("inet", {}).get("version") != "4.7.0"
                or len(wireless_nodes) != 2
                or {node.ned_type for node in wireless_nodes} != eligible_types
                or any(node.parent_group is not None
                       or node.parameters.get("numWlanInterfaces") != 1
                       for node in wireless_nodes)):
            raise DocumentError("UNSUPPORTED_WIFI_PCAP_SCOPE",
                                "native WLAN recording requires one explicit WirelessHost and AccessPoint")
        for node in sorted(wireless_nodes, key=lambda node: node.identity):
            filename = "sim-wifi-" + hashlib.sha256(
                (node.identity + "\0wlan0").encode("utf-8")
            ).hexdigest()[:20] + ".pcap"
            scope = f"*.{module_names[node.identity]}.wlan[0]"
            wifi_captures.append({
                "sourceModuleId": node.identity,
                "interfaceIndex": 0,
                "engineInterfaceModule": network_name + "." + module_names[node.identity] + ".wlan[0]",
                "relativePath": "results/" + filename,
            })
            # PcapRecorder is an INET NetworkInterface subclass module.
            # Only the trusted runner may enable it and choose output names.
            ini.extend([
                f"{scope}.recordPcap = true",
                f"{scope}.pcapRecorder[0].fileFormat = \"pcap\"",
                f"{scope}.pcapRecorder[0].pcapFile = \"$"+"{resultdir}/"+f"{filename}\"",
                f"{scope}.pcapRecorder[0].dumpProtocols = \"ieee80211mac\"",
                f"{scope}.pcapRecorder[0].alwaysFlush = true",
                f"{scope}.pcapRecorder[0].verbose = false",
                # INET 4.7 cannot serialize a declared-only 802.11 FCS
                # into native PCAP bytes. This changes only the trusted
                # runner's explicit recording mode, not the source document.
                f"{scope}.mac.fcsMode = \"computed\"",
            ])
        # Payload serialization inside the captured native MAC frame also
        # requires computed IP/transport checksums (INET PCAP showcase).
    if record_pcap or record_wifi_pcap:
        # Native Ethernet and WLAN PCAP need serializable checksums.
        ini.append('**.checksumMode = "computed"')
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

    # Keep a last check next to code generation so invalid module/channel kinds
    # can never be silently downgraded into strings in the generated model.
    for module in modules:
        if type_kinds.get(module.ned_type) not in {"module", "network", "simple"}:
            raise DocumentError("INVALID_MODULE_TYPE", f"{module.ned_type!r} is not instantiable as a NED module")
    for link in links:
        channel = link.channel_type
        if channel and type_kinds.get(channel) != "channel":
            raise DocumentError("INVALID_CHANNEL_TYPE", f"{channel!r} is not a NED channel")

    return GeneratedModel(
        network_type=f"sim.generated.{network_name}",
        ned_path=f"sim/generated/{network_name}.ned",
        ned_source=ned_source,
        ini_source=ini_source,
        module_names=module_names,
        pcap_captures=tuple(captures),
        wifi_pcap_captures=tuple(wifi_captures),
    )
