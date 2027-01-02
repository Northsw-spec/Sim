"""IPv4 EIGRP policy for INET 4.7.0 Router modules.

INET owns DUAL and packet processing. This adapter configures the native
EigrpProcessDS using explicit IPv4 interface prefixes and passive ports.
"""
from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Address, IPv4Network
from typing import Any, Mapping
import xml.etree.ElementTree as ET

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .ned_source_classification import get_generic_model_contract

BINDING_ID = "inet-4.7.0-eigrp-ipv4-v1"
KIND = "network.routing.eigrp"
KINDS = frozenset({KIND + "@1"})
ROUTER = "inet.node.inet.Router"
BASE = "inet.node.base.NetworkLayerNodeBase"
PROCESS = "inet.routing.eigrp.EigrpProcessDS"
PDM = "inet.routing.eigrp.pdms.EigrpIpv4Pdm"
ROUTING_TABLE = "inet.networklayer.ipv4.Ipv4RoutingTable"
PATHS = frozenset({"hasEigrp", "eigrp.configData", "eigrp.routingTableModule",
                   "eigrp.routingTableModule6"})
SOURCE_HASHES = {
    ROUTER: "49bc65b5e68ab9abed8804b3beffada4661404b902078dd88d999e0a1bd629c6",
    BASE: "05486a5596b6fb558e10877ca4e126c65d80d3d5b9f58927b67a4019c5105fd3",
    PROCESS: "72fa3a275494052a5c6172bd138b19d89ef76f94eb0aa541d709fbd945d8c325",
    PDM: "170500c047bd19d6f06b1a472f69567ed5c9bcea8ba5bbca5200f1176bc15aa0",
    ROUTING_TABLE: "f357dba74480e7c9d5dbffefd2d2f3060eabc8bfc5b0c8c3aaf8b71e1a052655",
}


def _require(ok: bool, message: str, code: str = "UNSUPPORTED_EIGRP_PROFILE") -> None:
    if not ok:
        raise DocumentError(code, message)


def _source_contract(inventory: Mapping[str, Any]) -> None:
    declarations = {row["type"]: row for row in inventory["declarations"]}
    for name, digest in SOURCE_HASHES.items():
        _require(declarations.get(name, {}).get("sourceSha256") == digest,
                 "Pinned EIGRP source changed: " + name, "MODEL_SOURCE_DRIFT")
    router = get_generic_model_contract(ROUTER, inventory, source_index=declarations)
    base = get_generic_model_contract(BASE, inventory, source_index=declarations)
    process = get_generic_model_contract(PROCESS, inventory, source_index=declarations)
    pdm = get_generic_model_contract(PDM, inventory, source_index=declarations)
    table = get_generic_model_contract(ROUTING_TABLE, inventory, source_index=declarations)
    for model, slot, kind, value, condition in (
        (router, "eigrp", "IEigrp", '"EigrpProcessDS"', "hasEigrp"),
    ):
        matches = [s for s in model["direct"]["submodules"] if s["name"] == slot]
        _require(len(matches) == 1 and matches[0]["likeType"] == kind
                 and matches[0]["likeExpression"] == value and matches[0]["condition"] == condition,
                 "Pinned EIGRP submodule changed", "MODEL_SOURCE_DRIFT")
        parameters = {p["attributes"].get("name"): p["attributes"].get("value")
                      for p in matches[0]["parameters"]}
        _require(parameters.get("enableIPv4") == "parent.hasIpv4"
                 and parameters.get("enableIPv6") == "parent.hasIpv6",
                 "Pinned EIGRP address-family wiring changed", "MODEL_SOURCE_DRIFT")
    router_route = [p for p in router["direct"]["parameters"]
                    if p["name"] == "*.routingTableModule"]
    _require(len(router_route) == 1 and router_route[0]["isPattern"]
             and router_route[0]["declaredValue"] == '"^.ipv4.routingTable"',
             "Pinned Router routing-table default changed", "MODEL_SOURCE_DRIFT")
    sub = [s for s in process["direct"]["submodules"] if s["name"] == "eigrpIpv4Pdm"]
    _require(len(sub) == 1 and sub[0]["type"] == "EigrpIpv4Pdm"
             and sub[0]["condition"] == "enableIPv4", "Pinned EIGRP IPv4 module changed", "MODEL_SOURCE_DRIFT")
    pdm_parameters = {p["attributes"].get("name"): p["attributes"].get("value")
                      for p in sub[0]["parameters"]}
    _require(pdm_parameters.get("routingTableModule") == "parent.routingTableModule",
             "Pinned EIGRP IPv4 route-table wiring changed", "MODEL_SOURCE_DRIFT")
    for model, name, kind, default in (
        (router, "hasEigrp", "bool", "false"), (base, "hasIpv6", "bool", "false"),
        (process, "configData", "xml", 'xmldoc("config.xml")'),
        (pdm, "configData", "xml", 'xmldoc("config.xml")'),
        (table, "routerId", "string", '"auto"'),
    ):
        p = model["effective"]["parameters"].get(name, {})
        _require(p.get("type") == kind and p.get("declaredValue") == default,
                 "Pinned EIGRP dependency parameter changed: " + name, "MODEL_SOURCE_DRIFT")
    ipv6_table = process["effective"]["parameters"].get("routingTableModule6", {})
    _require(ipv6_table.get("type") == "string" and ipv6_table.get("declaredValue") is None,
             "Pinned EIGRP IPv6 routing-table parameter changed", "MODEL_SOURCE_DRIFT")


def _profiles(document: Mapping[str, Any], plan: EngineIR,
              inventory: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    facts = document["facts"]
    instances = sorted((f for f in facts if f["kind"] == KIND and f["kindVersion"] == 1),
                       key=lambda f: f["ownerId"])
    if not instances:
        return {}
    _require(inventory.get("inet", {}).get("version") == "4.7.0" and not plan.native_root,
             "EIGRP requires the pinned INET 4.7.0 graph model")
    _source_contract(inventory)
    nodes = {n.identity: n for n in plan.nodes}
    elements = {e["id"]: e for e in document["elements"]}
    addresses: dict[str, list[dict[str, Any]]] = {}
    for fact in facts:
        if fact["kind"] == "network.ipv4.address" and fact["kindVersion"] == 1:
            addresses.setdefault(fact["ownerId"], []).append(fact["data"])
    result = {}
    for fact in instances:
        owner, data = fact["ownerId"], fact["data"]
        node = nodes.get(owner)
        _require(node is not None and node.ned_type == ROUTER and owner not in result,
                 "EIGRP requires one instance per INET Router")
        _require(set(data) == {"asNumber", "maximumPaths", "variance"}, "Invalid EIGRP fields")
        for key, limit in (("asNumber", 65535), ("maximumPaths", 255), ("variance", 128)):
            _require(type(data[key]) is int and 1 <= data[key] <= limit, "Invalid EIGRP " + key)
        ports = sorted((e for e in elements.values() if e["kind"] == "network.interface"
                        and e.get("parentId") == owner), key=lambda e: e["id"])
        _require(bool(ports), "EIGRP requires addressed Ethernet interfaces")
        indices, networks, port_rows = set(), [], []
        for port in ports:
            props = port["properties"]
            binding = props.get("binding", {})
            index = binding.get("index")
            _require(props.get("mediaKind") == "network.ethernet" and props.get("adminState") == "up"
                     and binding.get("gate") == "ethg" and type(index) is int and index >= 0
                     and index not in indices, "EIGRP requires unique active Ethernet gate indices")
            indices.add(index)
            entries = addresses.get(port["id"], [])
            _require(len(entries) == 1, "EIGRP requires one explicit IPv4 address per interface")
            address, prefix = entries[0]["address"], entries[0]["prefixLength"]
            _require(type(prefix) is int and 1 <= prefix <= 32, "EIGRP requires a nonzero IPv4 prefix")
            try:
                ip = IPv4Address(address)
                network = IPv4Network((ip, prefix), strict=False)
            except ValueError as error:
                raise DocumentError("INVALID_FACT_VALUE", "Invalid EIGRP interface IPv4 address") from error
            _require(not (ip.is_multicast or ip.is_unspecified or ip.is_loopback
                          or ip.is_link_local or ip.is_reserved)
                     and (prefix >= 31 or ip not in {network.network_address, network.broadcast_address})
                     and str(ip) == address, "EIGRP requires canonical usable unicast IPv4 addresses")
            _require(not any(network.overlaps(other) for other in networks),
                     "EIGRP interface prefixes on one router must not overlap")
            networks.append(network)
            port_rows.append((port["id"], "eth" + str(index), network))
        _require(indices == set(range(node.gate_sizes.get("ethg", 0))),
                 "Every EIGRP Router Ethernet gate must have an explicit interface")
        passive = {ref["targetId"] for ref in fact["references"] if ref["role"] == "passive"}
        _require(len(passive) == len(fact["references"]) and passive <= {p[0] for p in port_rows},
                 "EIGRP passive ports must belong to this router")
        owned = {owner} | {p[0] for p in port_rows}
        for other in facts:
            if other is fact:
                continue
            touched = other.get("ownerId") in owned or any(
                ref["targetId"] in owned for ref in other.get("references", []))
            if touched and (other["kind"].startswith("network.ipv6.")
                            or other["kind"].startswith("network.routing.")
                            or other["kind"] in {"network.ipv4.static-route", "network.traffic.icmpv6"}):
                raise DocumentError("UNSUPPORTED_EIGRP_COMPOSITION",
                                    "EIGRP IPv4 cannot share this router with IPv6 or another routing protocol")
        def conflict(path: str) -> bool:
            p = path.casefold()
            return (p.rsplit(".", 1)[-1] in {
                "haseigrp", "eigrp", "hasipv4", "hasipv6", "routerid", "hasospf", "hasrip", "hasbgp"
            } or p.startswith("eigrp.") or ".eigrp." in p)
        _require(not any(conflict(key) for key in node.parameters) and not any(
            conflict(s.path) and (s.scope != "module" or s.module_id == owner)
            for s in plan.settings),
            "Raw settings conflict with typed EIGRP", "DUPLICATE_SEMANTIC_AUTHORITY")
        result[owner] = {"data": data, "ports": port_rows, "passive": passive}
    router_ids = [
        max(IPv4Address(addresses[port][0]["address"]) for port, _, _ in profile["ports"])
        for profile in result.values()
    ]
    _require(len(set(router_ids)) == len(router_ids),
             "EIGRP routers must have distinct automatically selected IPv4 router IDs")
    return result


def source_eigrp_settings(document: Mapping[str, Any], plan: EngineIR,
                         inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    """Independently project the source-owned native XML and enable switch."""
    settings = []
    for owner, profile in sorted(_profiles(document, plan, inventory).items()):
        data = profile["data"]
        root = ET.Element("Router", {"id": owner})
        routing = ET.SubElement(root, "Routing")
        protocol = ET.SubElement(routing, "EIGRP")
        process = ET.SubElement(protocol, "ProcessIPv4", {"asNumber": str(data["asNumber"])})
        ET.SubElement(process, "MaximumPath").text = str(data["maximumPaths"])
        ET.SubElement(process, "Variance").text = str(data["variance"])
        networks = ET.SubElement(process, "Networks")
        for port, name, network in sorted(profile["ports"], key=lambda row: row[1]):
            entry = ET.SubElement(networks, "Network")
            ET.SubElement(entry, "IPAddress").text = str(network.network_address)
            ET.SubElement(entry, "Wildcard").text = str(network.hostmask)
        for port, name, _ in sorted(profile["ports"], key=lambda row: row[1]):
            if port in profile["passive"]:
                ET.SubElement(process, "PassiveInterface").text = name
        settings.append(EngineSetting("module", "hasEigrp", True, module_id=owner))
        settings.append(EngineSetting("module", "eigrp.configData",
                        {"type": "xml", "value": ET.tostring(root, encoding="unicode")},
                        module_id=owner))
        # EigrpIpv4Pdm resolves this path one level below EigrpProcessDS.
        # Router's inherited ^.ipv4 path is therefore one parent short.
        settings.append(EngineSetting("module", "eigrp.routingTableModule",
                                      "^.^.ipv4.routingTable", module_id=owner))
        # INET 4.7.0 declares this required parameter even when Router.hasIpv6
        # is false and EIGRP's IPv6 PDM is disabled. Assign an empty inactive
        # module path so OMNeT++ never prompts for it in this IPv4-only profile.
        settings.append(EngineSetting("module", "eigrp.routingTableModule6", "", module_id=owner))
    return tuple(settings)


def project_v3_eigrp_to_ir(document: dict[str, Any], plan: EngineIR,
                          inventory: Mapping[str, Any]) -> EngineIR:
    settings = []
    for owner, profile in sorted(_profiles(document, plan, inventory).items()):
        data = profile["data"]
        root = ET.Element("Router", id=owner)
        process = ET.SubElement(ET.SubElement(ET.SubElement(root, "Routing"), "EIGRP"),
                                "ProcessIPv4", asNumber=str(data["asNumber"]))
        ET.SubElement(process, "MaximumPath").text = str(data["maximumPaths"])
        ET.SubElement(process, "Variance").text = str(data["variance"])
        networks = ET.SubElement(process, "Networks")
        ordered = sorted(profile["ports"], key=lambda row: row[1])
        for _, _, prefix in ordered:
            network = ET.SubElement(networks, "Network")
            ET.SubElement(network, "IPAddress").text = str(prefix.network_address)
            ET.SubElement(network, "Wildcard").text = str(prefix.hostmask)
        for port, name, _ in ordered:
            if port in profile["passive"]:
                ET.SubElement(process, "PassiveInterface").text = name
        settings.extend((
            EngineSetting("module", "hasEigrp", True, module_id=owner),
            EngineSetting("module", "eigrp.configData",
                          {"type": "xml", "value": ET.tostring(root, encoding="unicode")}, module_id=owner),
            EngineSetting("module", "eigrp.routingTableModule", "^.^.ipv4.routingTable",
                          module_id=owner),
            EngineSetting("module", "eigrp.routingTableModule6", "", module_id=owner),
        ))
    return replace(plan, settings=plan.settings + tuple(settings))
