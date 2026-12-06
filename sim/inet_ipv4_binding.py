"""Version-pinned typed IPv4 and static-route projection for INET 4.7.0.

This is a compiler adapter, not an IPv4 simulator. INET's Ipv4NetworkConfigurator
owns address assignment and routes. The mapping is explicit per physical
ethg[index] <-> registered eth{index} interface and per supported NED family.
A compiled NED/INI is NOT evidence that an engine run has passed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from typing import Any

from .domain import DocumentError, validate_document

INET_VERSION = "4.7.0"
CONFIGURATOR = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
# Deliberately narrow: a discovered NED type is not proof of an interface
# mapping. Each additional node/gate family needs its own motor test.
ETHERNET_NODE_TYPES = frozenset({
    "inet.node.inet.StandardHost",
    "inet.node.inet.Router",
    "inet.node.ospfv2.OspfRouter",
})
BINDING_ID = "inet-4.7.0-ipv4-network-configurator-v1"


def _interface_name(port: dict[str, Any], devices: dict[str, dict[str, Any]]) -> str:
    node = devices[port["deviceId"]]
    if node["binding"]["nedType"] not in ETHERNET_NODE_TYPES:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "this NED node family has no typed IPv4 Ethernet binding")
    if port["kind"] != "ethernet" or port["binding"]["gate"] != "ethg":
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "only explicit ethg Ethernet ports have an IPv4 binding")
    index = port["binding"]["index"]
    if type(index) is not int or index < 0:
        raise DocumentError("INVALID_INTERFACE", "invalid Ethernet interface index")
    return "eth" + str(index)


def has_configurator_config(
    modules: list[dict[str, Any]], settings: list[dict[str, Any]], config_id: str,
) -> bool:
    """Reject potentially competing IPv4 configurator authority."""
    return (
        any(module["id"] == config_id and "config" in module.get("parameters", {})
            for module in modules)
        or any(setting["path"] == "config" and (
            setting["scope"] != "module" or setting.get("moduleId") == config_id
        ) for setting in settings)
    )


def has_legacy_configurator_config(legacy: dict[str, Any], config_id: str) -> bool:
    return has_configurator_config(legacy["modules"], legacy["settings"], config_id)


def project_ipv4_to_inet(
    document: dict[str, Any],
    legacy: dict[str, Any],
    inventory: Mapping[str, Any],
) -> dict[str, Any]:
    """Compatibility entry point for v2; delegates to shared INET lowering."""
    return _lower_ipv4_to_inet(
        document["ipv4Addresses"], document["staticRoutes"],
        {item["id"]: item for item in document["devices"]},
        {item["id"]: item for item in document["interfaces"]},
        legacy, inventory,
    )


def _ipv4_settings(
    addresses: list[dict[str, Any]], routes: list[dict[str, Any]],
    devices: dict[str, dict[str, Any]], ports: dict[str, dict[str, Any]],
    modules: list[dict[str, Any]], settings: list[dict[str, Any]],
    inventory: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """One typed IPv4-to-INET lowering; both legacy and graph adapters use it."""
    if not addresses and not routes:
        return []
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "typed IPv4 requires exactly INET 4.7.0")
    emitted: list[dict[str, Any]] = []
    configurators = [m for m in modules if m["nedType"] == CONFIGURATOR]
    if len(configurators) != 1:
        raise DocumentError("MISSING_BINDING", "typed IPv4 requires exactly one Ipv4NetworkConfigurator")
    config_id = configurators[0]["id"]
    config_name = configurators[0].get("nedName") or (
        "m_" + hashlib.sha256(config_id.encode("utf-8")).hexdigest()[:12]
    )
    node_devices = {
        ports[address["interfaceId"]]["deviceId"] for address in addresses
    } | {route["deviceId"] for route in routes}
    if has_configurator_config(modules, settings, config_id):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                            "typed IPv4/route facts cannot coexist with a configurator config override")
    for setting in settings:
        if setting["path"].casefold().endswith("networkconfiguratormodule") and (
            setting["scope"] != "module" or setting.get("moduleId") in node_devices
        ):
            # Wildcard/pattern scope is conservatively considered conflicting;
            # a module-scoped override on an unrelated device is not.
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "typed IPv4 owns the affected node-to-network configurator binding")
    for device_id in sorted(node_devices):
        emitted.append({
            "scope": "module", "moduleId": device_id,
            "path": "ipv4.configurator.networkConfiguratorModule", "value": config_name,
        })

    root = ET.Element("config")
    assigned_ports: set[str] = set()
    for entry in sorted(addresses, key=lambda a: a["id"]):
        port_id = entry["interfaceId"]
        if port_id in assigned_ports:
            raise DocumentError("DUPLICATE_ADDRESS", "multiple primary IPv4 addresses per INET interface are not bound")
        assigned_ports.add(port_id)
        port = ports[port_id]
        address = str(ipaddress.IPv4Address(entry["address"]))
        mask = str(ipaddress.IPv4Network("0.0.0.0/" + str(entry["prefixLength"])).netmask)
        ET.SubElement(root, "interface", {
            "hosts": "{{module:" + port["deviceId"] + "}}",
            "names": _interface_name(port, devices),
            "address": address,
            "netmask": mask,
        })

    for route in sorted(routes, key=lambda r: r["id"]):
        owner = devices[route["deviceId"]]
        if owner["binding"]["nedType"] not in ETHERNET_NODE_TYPES:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "this node family cannot own a typed IPv4 route")
        target = ipaddress.IPv4Network(route["destination"], strict=True)
        args = {
            "hosts": "{{module:" + route["deviceId"] + "}}",
            "destination": str(target.network_address),
            "netmask": str(target.netmask),
            "gateway": str(ipaddress.IPv4Address(route["nextHop"])),
        }
        outgoing = route.get("outgoingInterfaceId")
        if outgoing is not None:
            port = ports[outgoing]
            if port["deviceId"] != route["deviceId"]:
                raise DocumentError("MISSING_REFERENCE", "route output interface is not owned by route device")
            args["interface"] = _interface_name(port, devices)
        if "metric" in route:
            args["metric"] = str(route["metric"])
        ET.SubElement(root, "route", args)

    # Explicit manual routing must not silently coexist with autogenerated
    # shortest-path routes, which could make a negative route case pass.
    if routes:
        existing = [s for s in settings
                    if s["scope"] == "module" and s.get("moduleId") == config_id and s["path"] == "addStaticRoutes"]
        if existing:
            if len(existing) != 1 or existing[0]["value"] is not False:
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "typed static routes require configurator.addStaticRoutes=false")
        else:
            emitted.append({"scope": "module", "moduleId": config_id,
                                       "path": "addStaticRoutes", "value": False})

    xml = ET.tostring(root, encoding="unicode", short_empty_elements=True)
    emitted.append({
        "scope": "module", "moduleId": config_id, "path": "config",
        "value": {"type": "xml", "value": xml},
    })
    return emitted


def _lower_ipv4_to_inet(
    addresses: list[dict[str, Any]], routes: list[dict[str, Any]],
    devices: dict[str, dict[str, Any]], ports: dict[str, dict[str, Any]],
    legacy: dict[str, Any], inventory: Mapping[str, Any],
) -> dict[str, Any]:
    extra = _ipv4_settings(addresses, routes, devices, ports,
                           legacy["modules"], legacy["settings"], inventory)
    legacy["settings"].extend(extra)
    return validate_document(legacy, inventory)


def project_v3_ipv4_to_inet(
    document: dict[str, Any], legacy: dict[str, Any], inventory: Mapping[str, Any],
) -> dict[str, Any]:
    """Graph fact adapter: convert owned IPv4 facts to the pinned INET writer.

    The canonical v3 model is independent of INET's legacy address/route
    configuration. No central graph code depends on these two fact types.
    """
    devices = [
        {"id": entity["id"], "binding": entity["properties"]["binding"]}
        for entity in document["elements"] if entity["kind"] == "network.device"
    ]
    interfaces = [
        {"id": entity["id"], "deviceId": entity["parentId"],
         "kind": "ethernet" if entity["properties"]["mediaKind"] == "network.ethernet" else "other",
         "adminState": entity["properties"]["adminState"],
         "binding": entity["properties"]["binding"]}
        for entity in document["elements"] if entity["kind"] == "network.interface"
    ]
    ipv4_addresses = []
    static_routes = []
    for fact in document["facts"]:
        if fact["kind"] == "network.ipv4.address":
            ipv4_addresses.append({"id": fact["id"], "interfaceId": fact["ownerId"], **fact["data"]})
        elif fact["kind"] == "network.ipv4.static-route":
            route = {"id": fact["id"], "deviceId": fact["ownerId"], **fact["data"]}
            for reference in fact["references"]:
                if reference["role"] == "outgoing-interface":
                    route["outgoingInterfaceId"] = reference["targetId"]
            static_routes.append(route)
    # No round-trip through v2 or the v2 adapter: v3 owns its facts and only
    # emits a normalized IPv4 projection for the common, pinned INET writer.
    return _lower_ipv4_to_inet(
        ipv4_addresses, static_routes,
        {item["id"]: item for item in devices},
        {item["id"]: item for item in interfaces},
        legacy, inventory,
    )

def project_v3_ipv4_to_ir(
    document: dict[str, Any], plan: "EngineIR", inventory: Mapping[str, Any],
) -> "EngineIR":
    """Graph fact adapter: convert owned IPv4 facts to the pinned INET writer.

    The canonical v3 model is independent of INET's legacy address/route
    configuration. No central graph code depends on these two fact types.
    """
    devices = [
        {"id": entity["id"], "binding": entity["properties"]["binding"]}
        for entity in document["elements"] if entity["kind"] == "network.device"
    ]
    interfaces = [
        {"id": entity["id"], "deviceId": entity["parentId"],
         "kind": "ethernet" if entity["properties"]["mediaKind"] == "network.ethernet" else "other",
         "adminState": entity["properties"]["adminState"],
         "binding": entity["properties"]["binding"]}
        for entity in document["elements"] if entity["kind"] == "network.interface"
    ]
    ipv4_addresses = []
    static_routes = []
    for fact in document["facts"]:
        if fact["kind"] == "network.ipv4.address":
            ipv4_addresses.append({"id": fact["id"], "interfaceId": fact["ownerId"], **fact["data"]})
        elif fact["kind"] == "network.ipv4.static-route":
            route = {"id": fact["id"], "deviceId": fact["ownerId"], **fact["data"]}
            for reference in fact["references"]:
                if reference["role"] == "outgoing-interface":
                    route["outgoingInterfaceId"] = reference["targetId"]
            static_routes.append(route)
    # No round-trip through v2 or the v2 adapter: v3 owns its facts and only
    # emits a normalized IPv4 projection for the common, pinned INET writer.
    from dataclasses import replace
    from .engine_ir import EngineSetting

    extras = _ipv4_settings(
        ipv4_addresses, static_routes,
        {item["id"]: item for item in devices},
        {item["id"]: item for item in interfaces},
        [node.legacy_fingerprint() for node in plan.nodes],
        [setting.legacy_fingerprint() for setting in plan.settings],
        inventory,
    )
    return replace(plan, settings=plan.settings +
                   tuple(EngineSetting.from_legacy(item) for item in extras))

