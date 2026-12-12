"""Runner-owned native Ethernet and Wi-Fi capture planning.

This is not a protocol simulator. It maps only explicit source ports to
pinned INET PcapRecorder settings and immutable capture descriptors.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .domain import DocumentError
from .engine_ir import EngineNode, EngineConnection
from .physical_bindings import PHYSICAL_PORTS


@dataclass(frozen=True)
class NativeCapturePlan:
    ini_lines: tuple[str, ...]
    ethernet_captures: tuple[dict[str, Any], ...]
    wifi_captures: tuple[dict[str, Any], ...]


def plan_native_captures(
    document: Mapping[str, Any], inventory: Mapping[str, Any],
    modules: Sequence[EngineNode], links: Sequence[EngineConnection],
    module_names: Mapping[str, str], network_name: str,
    *, record_pcap: bool, record_wifi_pcap: bool,
) -> NativeCapturePlan:
    """Declare optional source-bound capture outputs, never packet outcomes."""
    ini: list[str] = []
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
    return NativeCapturePlan(
        tuple(ini), tuple(captures), tuple(wifi_captures),
    )
