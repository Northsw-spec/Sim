"""Deterministic, fail-closed NED/INI composition for discovered INET models."""

from __future__ import annotations

from fnmatch import fnmatchcase
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Mapping, Sequence

if TYPE_CHECKING:
    from .binding_registry import GraphBindingContract

from .domain import DocumentError, validate_document
from .engine_ir import EngineIR
from .ini_renderer import (
    render_ini, OUTPUT_VECTOR_BUFFER_BYTES, OUTPUT_VECTOR_MEMORY_LIMIT_BYTES,
)
RUNNER_OWNED_RESULT_PATHS = frozenset({
    "scheduler-class", "vector-buffer", "output-vectors-memory-limit",
    # These options were introduced in OMNeT++ 6.5, and must not be
    # inserted into pinned 6.4.0 models by authored INI overrides.
    "unused-entry-check", "unused-entry-check-time",
    "record-eventlog", "eventlog-file", "eventlog-max-size", "logfile",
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


# Retain the historical compiler literal helpers as stable import aliases.
from .render_literals import (
    _canonical_json, _ned_identifier, _literal,
    _data_literal, _map_literal, _list_literal,
)
from .ned_renderer import render_ned


def _validate_runner_owned_result_options(plan: EngineIR) -> None:
    """Keep archived expert settings readable but refuse them at execution."""
    recorder = "inet.networklayer.ipv4.RoutingTableRecorder"
    route_recorders = [node for node in plan.nodes if node.ned_type == recorder]
    if len(route_recorders) > 1:
        raise DocumentError("UNSAFE_INI_SETTING", "a run supports one routing-table evidence recorder")
    # The native recorder's pinned default resolves inside resultdir. A
    # source-supplied filename would let it write outside that boundary.
    if any("logfile" in node.parameters for node in route_recorders):
        raise DocumentError("UNSAFE_INI_SETTING", "the routing-table evidence path is runner-owned")
    native = plan.native_root
    if native is not None and (
        "logfile" in native.parameters
        or any("logfile" in child.parameters for child in native.module_bindings)
    ):
        raise DocumentError("UNSAFE_INI_SETTING", "the routing-table evidence path is runner-owned")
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
    # Concrete source constraints are owned by versioned adapter contracts;
    # the compiler only dispatches the product registry.
    from .binding_registry import validate_source_contracts
    validate_source_contracts(plan, inventory)
    _validate_runner_owned_result_options(plan)
    # Legacy v1/v2 compilers do not pass through the v3 physical adapter.
    # An authored direct ethg/pppg link must nevertheless obey the same
    # native-reviewed channel/media/parameter profile at the COMMON
    # compiler boundary. Generated compound boundary arcs and functional
    # NED connections are handled by their separate source contracts.
    from .channel_parameter_contracts import require_channel_parameter_profile
    from .physical_bindings import direct_gate_media
    physical_gates = None
    module_types = {node.identity: node.ned_type for node in plan.nodes}
    for link in plan.connections:
        if (link.direction != "bidirectional"
                or link.source.node_id not in module_types
                or link.target.node_id not in module_types):
            continue
        if physical_gates is None:
            physical_gates = direct_gate_media(inventory)
            registered_gate_names = {gate for _model, gate in physical_gates}
        left_gate, right_gate = link.source.gate, link.target.gate
        left_medium = physical_gates.get((module_types[link.source.node_id], left_gate))
        right_medium = physical_gates.get((module_types[link.target.node_id], right_gate))
        if left_gate not in registered_gate_names and right_gate not in registered_gate_names:
            continue
        if left_medium is None or left_medium != right_medium:
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "direct NED cable may not cross incompatible physical gate families",
            )
        require_channel_parameter_profile(
            link.channel_type, left_medium, link.channel_parameters,
            inet_version=inventory.get("inet", {}).get("version"),
        )
    if plan.native_root is not None and (record_pcap or record_wifi_pcap):
        raise DocumentError("UNSUPPORTED_NATIVE_ROOT_CAPTURE",
                            "native network roots need separately verified capture bindings")
    type_kinds = {entry["type"]: entry["kind"] for entry in inventory["declarations"]}
    type_kinds.update({entry["type"]: entry["kind"] for entry in inventory.get("productModules", [])})
    topology = render_ned(plan)
    modules, links, groups = topology.modules, topology.links, topology.groups
    network_name, ned_source, module_names = (
        topology.network_name, topology.ned_source, topology.module_names
    )
    if plan.native_root is not None:
        # Bind each authored native host to its exact .sca observation path.
        probes = ((plan.native_root.icmp_probe,)
                  if plan.native_root.icmp_probe is not None
                  else plan.native_root.icmp_probes)
        module_names = {**module_names,
                        **{probe.source: probe.source for probe in probes}}

    settings_render = render_ini(
        plan, network_name, module_names, document, inventory, modules, links,
        record_eventlog=record_eventlog, record_pcap=record_pcap,
        record_wifi_pcap=record_wifi_pcap,
    )
    ini_source = settings_render.ini_source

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
        network_type=(plan.native_root.ned_type if plan.native_root is not None
                      else f"sim.generated.{network_name}"),
        ned_path=f"sim/generated/{network_name}.ned",
        ned_source=ned_source,
        ini_source=ini_source,
        module_names=module_names,
        pcap_captures=settings_render.pcap_captures,
        wifi_pcap_captures=settings_render.wifi_pcap_captures,
    )
