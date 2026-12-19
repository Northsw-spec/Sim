"""Pinned INET IPv6 configuration and on-link Neighbor Discovery profile.

The native IPv6 stack performs ND. This adapter emits configuration only.
The profile supports Ethernet StandardHosts and Routers with explicit /64
addresses and authored unicast static routes, or a bounded router-advertised
SLAAC link. It never synthesizes remote routes.
"""
from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .physical_bindings import resolve_port

BINDING_ID = "inet-4.7.0-ipv6-onlink-v1"
CONFIGURATOR = "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"
HOST = "inet.node.inet.StandardHost"
ROUTER = "inet.node.inet.Router"
OSPFV3_ROUTER = "inet.node.ospfv3.Ospfv3Router"
IPV6_ROUTER_TYPES = frozenset({ROUTER, OSPFV3_ROUTER})
IPV6_ENDPOINT_TYPES = frozenset({HOST, *IPV6_ROUTER_TYPES})
KIND = "network.ipv6.address"
POLICY = {
    "assignAddresses": True, "assignAddressesToHosts": True,
    "addStaticRoutes": True, "addDirectRoutes": True,
    "addDefaultRoutes": False, "addRemoteRoutes": False, "addManualRoutes": True,
}


def _profile(document: Mapping[str, Any], plan: EngineIR, inventory: Mapping[str, Any]):
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "IPv6 requires INET 4.7.0")
    configs = [node for node in plan.nodes if node.ned_type == CONFIGURATOR]
    facts = sorted((f for f in document["facts"] if f["kind"] == KIND
                    and f["kindVersion"] == 1), key=lambda f: f["id"])
    if len(configs) != 1 or not facts:
        raise DocumentError("MISSING_BINDING", "IPv6 requires one configurator and explicit addresses")
    config = configs[0]
    nodes = {n.identity: n for n in plan.nodes}
    elements = {e["id"]: e for e in document["elements"]}
    ports = {e["id"]: e for e in document["elements"] if e["kind"] == "network.interface"}
    if any(n.ned_type not in IPV6_ENDPOINT_TYPES | {CONFIGURATOR,
            "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"} for n in plan.nodes):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "IPv6 profile supports only registered hosts, routers and configurators")
    addresses = {}
    used = set()
    for fact in facts:
        port = ports.get(fact["ownerId"])
        if port is None or port["properties"]["adminState"] != "up":
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "IPv6 needs an enabled interface")
        host = nodes.get(port["parentId"])
        props = port["properties"]
        if host is None or host.ned_type not in IPV6_ENDPOINT_TYPES or props["mediaKind"] != "network.ethernet":
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "IPv6 profile requires a registered Ethernet host or router")
        binding = props["binding"]
        contract = resolve_port(host.ned_type, binding.get("gate"), "network.ethernet", inventory)
        index = binding.get("index")
        if type(index) is not int or index < 0:
            raise DocumentError("INVALID_INTERFACE", "invalid Ethernet index")
        address = ipaddress.IPv6Address(fact["data"]["address"])
        if (fact["data"]["prefixLength"] != 64 or address.is_link_local
                or address.is_multicast or address.is_unspecified or address.is_loopback
                or address.ipv4_mapped is not None or address in used or port["id"] in addresses):
            raise DocumentError("INVALID_IPV6_PROFILE", "unique unicast /64 addresses are required")
        used.add(address)
        addresses[port["id"]] = (host.identity, contract.inet_interface_prefix + str(index), address)
    active = {p["id"] for p in ports.values() if p["properties"]["adminState"] == "up"}
    if len(active) != len(ports) or active != set(addresses):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "every active interface must have one IPv6 address")
    links = [r for r in document["relations"] if r["kind"] == "network.physical-link"]
    endpoints = set()
    prefixes = set()
    peers = {}
    for link in links:
        a, b = link["sourceId"], link["targetId"]
        if a not in addresses or b not in addresses or a in endpoints or b in endpoints:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "IPv6 profile requires direct Ethernet links")
        left, right = addresses[a][2], addresses[b][2]
        prefix = ipaddress.IPv6Network((left, 64), strict=False)
        if right not in prefix or prefix in prefixes:
            raise DocumentError("INVALID_IPV6_PROFILE", "each direct link requires its own shared /64")
        prefixes.add(prefix)
        endpoints.update((a, b))
        peers[a], peers[b] = b, a
    if endpoints != set(addresses):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "every IPv6 interface must be directly connected")
    routes = []
    destinations = set()
    for fact in sorted(document["facts"], key=lambda f: f["id"]):
        if fact["kind"] != "network.ipv6.static-route" or fact["kindVersion"] != 1:
            continue
        owner = fact["ownerId"]
        outgoing = [r["targetId"] for r in fact["references"] if r["role"] == "outgoing-interface"]
        if len(outgoing) != 1 or outgoing[0] not in addresses or addresses[outgoing[0]][0] != owner:
            raise DocumentError("INVALID_FACT_REFERENCE", "IPv6 route egress must belong to its owner")
        port = outgoing[0]
        peer_host, _, peer_address = addresses[peers[port]]
        destination = ipaddress.IPv6Network(fact["data"]["destination"], strict=True)
        gateway = ipaddress.IPv6Address(fact["data"]["nextHop"])
        connected = ipaddress.IPv6Network((addresses[port][2], 64), strict=False)
        if (gateway != peer_address or nodes[peer_host].ned_type not in IPV6_ROUTER_TYPES
                or destination.network_address.is_multicast or destination.network_address.is_link_local
                or destination == connected or (owner, destination) in destinations):
            raise DocumentError("INVALID_IPV6_PROFILE",
                                "route needs a unique unicast prefix and its directly connected router as next hop")
        destinations.add((owner, destination))
        routes.append((owner, addresses[port][1], destination, gateway, fact["data"].get("metric")))
    _guard(plan, config, {value[0] for value in addresses.values()})
    routers = {n.identity for n in plan.nodes if n.ned_type in IPV6_ROUTER_TYPES}
    return config.identity, plan.resolved_ned_names()[2][config.identity], addresses, routes, routers



def _guard(plan, config, hosts):
    nodes = {n.identity: n for n in plan.nodes}
    fields = set(POLICY) | {"config"}
    if fields.intersection(config.parameters):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "IPv6 configurator is owned by typed facts")
    for host in hosts:
        params = nodes[host].parameters
        if ("hasIpv6" in params or "forwarding" in params or any(
                key.startswith("ipv6.") for key in params)):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "IPv6 host configuration is owned by typed facts")
    for setting in plan.settings:
        tail = setting.path.split(".")[-1]
        if (setting.scope != "module" and tail in fields | {"configureRoutingTable", "routes"}
                or setting.scope == "module" and setting.module_id in hosts
                and setting.path.casefold().startswith("ipv6.")
                or setting.scope == "module" and setting.module_id in hosts
                and tail in {"configureRoutingTable", "routes"}
                or setting.scope == "module" and setting.module_id == config.identity and tail in fields
                or tail == "networkConfiguratorModule" and (setting.scope != "module"
                    or setting.module_id in hosts and "ipv4." not in setting.path.casefold())
                or tail in {"hasIpv6", "forwarding"} and (setting.scope != "module"
                    or setting.module_id in hosts)):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "IPv6 settings conflict with typed facts")

def source_ipv6_ini_contract(document: Mapping[str, Any], plan: EngineIR,
                             inventory: Mapping[str, Any]):
    if any(f["kind"] == LINK_LOCAL for f in document["facts"]):
        return tuple(EngineSetting("module", "hasIpv6", True, module_id=h)
                     for h in _link_local_hosts(document, plan, inventory))
    if any(f["kind"] in SLAAC_KINDS for f in document["facts"]):
        return _source_slaac_contract(document, plan, inventory)
    config_id, path, addresses, routes, routers = _profile(document, plan, inventory)
    root = ET.Element("config")
    for port in sorted(addresses):
        host, name, address = addresses[port]
        attributes = {
            "hosts": "{{module:" + host + "}}", "names": name,
            "prefix": str(ipaddress.IPv6Network((address, 64), strict=False)),
            "address": str(address),
        }
        if host in routers:
            # INET otherwise advertises default routes and autonomous prefixes
            # even when automatic static remote routes are disabled.
            attributes.update(advOnLinkFlag="false", advAutonomousFlag="false", advDefaultLifetime="0")
        ET.SubElement(root, "interface", attributes)
    for owner, interface, destination, gateway, metric in routes:
        attrs = {"hosts": "{{module:" + owner + "}}", "destination": str(destination),
                 "gateway": str(gateway), "interface": interface}
        if metric is not None:
            attrs["metric"] = str(metric)
        ET.SubElement(root, "route", attrs)
    settings = [EngineSetting("module", key, value, module_id=config_id)
                for key, value in POLICY.items()]
    settings.append(EngineSetting("module", "config", {
        "type": "xml", "value": ET.tostring(root, encoding="unicode", short_empty_elements=True),
    }, module_id=config_id))
    nodes = {node.identity: node for node in plan.nodes}
    settings.extend(EngineSetting("module", "hasIpv6", True, module_id=host)
                    for host in sorted({v[0] for v in addresses.values()})
                    if nodes[host].ned_type != OSPFV3_ROUTER)
    settings.extend(EngineSetting("module", "ipv6.configurator.networkConfiguratorModule",
                                  path, module_id=host)
                    for host in sorted({v[0] for v in addresses.values()}))
    return tuple(settings)


def project_v3_ipv6_to_ir(document: dict[str, Any], plan: EngineIR,
                          inventory: Mapping[str, Any]) -> EngineIR:
    if any(f["kind"] == LINK_LOCAL for f in document["facts"]):
        hosts = _link_local_hosts(document, plan, inventory)
        return replace(plan, settings=plan.settings + tuple(
            EngineSetting("module", "hasIpv6", True, module_id=h) for h in hosts))
    if any(f["kind"] in SLAAC_KINDS for f in document["facts"]):
        return replace(plan, settings=plan.settings + _render_slaac(document, plan, inventory))
    config_id, path, addresses, routes, routers = _profile(document, plan, inventory)
    xml = ET.Element("config")
    for port_id in sorted(addresses):
        host, interface, address = addresses[port_id]
        attrs = {"hosts": "{{module:" + host + "}}", "names": interface,
                 "prefix": str(ipaddress.IPv6Network((address, 64), strict=False)),
                 "address": str(address)}
        if host in routers:
            attrs.update({"advOnLinkFlag": "false", "advAutonomousFlag": "false",
                          "advDefaultLifetime": "0"})
        ET.SubElement(xml, "interface", attrs)
    for owner, interface, destination, gateway, metric in routes:
        attributes = {"hosts": "{{module:" + owner + "}}", "destination": str(destination),
                      "gateway": str(gateway), "interface": interface}
        if metric is not None:
            attributes["metric"] = str(metric)
        ET.SubElement(xml, "route", attributes)
    additions = [EngineSetting("module", name, POLICY[name], module_id=config_id)
                 for name in POLICY]
    additions.append(EngineSetting("module", "config", {
        "type": "xml", "value": ET.tostring(xml, encoding="unicode", short_empty_elements=True),
    }, module_id=config_id))
    nodes = {node.identity: node for node in plan.nodes}
    for host in sorted(set(row[0] for row in addresses.values())):
        if nodes[host].ned_type != OSPFV3_ROUTER:
            additions.append(EngineSetting("module", "hasIpv6", True, module_id=host))
    for host in sorted(set(row[0] for row in addresses.values())):
        additions.append(EngineSetting("module", "ipv6.configurator.networkConfiguratorModule",
                                       path, module_id=host))
    return replace(plan, settings=plan.settings + tuple(additions))


SLAAC_KINDS = frozenset({"network.ipv6.router-advertisement", "network.ipv6.slaac-client"})
SLAAC_POLICY = {**POLICY, "assignAddressesToHosts": False, "addStaticRoutes": False,
                "addDirectRoutes": False}


def _slaac_profile(document, plan, inventory):
    """One Ethernet link, one advertising router, one dynamically addressed host."""
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "SLAAC requires INET 4.7.0")
    configs = [n for n in plan.nodes if n.ned_type == CONFIGURATOR]
    nodes = {n.identity: n for n in plan.nodes}
    ports = {e["id"]: e for e in document["elements"] if e["kind"] == "network.interface"}
    facts = document["facts"]
    ads = [f for f in facts if f["kind"] == "network.ipv6.router-advertisement"]
    clients = [f for f in facts if f["kind"] == "network.ipv6.slaac-client"]
    addresses = [f for f in facts if f["kind"] == KIND]
    routes = [f for f in facts if f["kind"] == "network.ipv6.static-route"]
    links = [r for r in document["relations"] if r["kind"] == "network.physical-link"]
    if (len(configs) != 1 or len(ports) != 2 or len(ads) != 1 or len(clients) != 1
            or len(addresses) != 1 or routes or len(links) != 1
            or any(n.ned_type not in {HOST, ROUTER, CONFIGURATOR,
                "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"} for n in plan.nodes)
            or len([n for n in plan.nodes if n.ned_type in {HOST, ROUTER}]) != 2):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "SLAAC requires one router, one host and one direct link")
    ad, client, address = ads[0], clients[0], addresses[0]
    router_port, host_port = ad["ownerId"], client["ownerId"]
    refs = [r["targetId"] for r in client["references"] if r["role"] == "advertising-interface"]
    if (router_port not in ports or host_port not in ports or router_port == host_port
            or refs != [router_port] or address["ownerId"] != router_port
            or {links[0]["sourceId"], links[0]["targetId"]} != {router_port, host_port}):
        raise DocumentError("INVALID_FACT_REFERENCE", "SLAAC client must reference its directly connected advertiser")
    interfaces = {}
    for port_id, expected in ((router_port, ROUTER), (host_port, HOST)):
        port = ports[port_id]
        props = port["properties"]
        host = nodes.get(port["parentId"])
        if (host is None or host.ned_type != expected or props["adminState"] != "up"
                or props["mediaKind"] != "network.ethernet"):
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "SLAAC requires enabled Ethernet router and host")
        binding = props["binding"]
        contract = resolve_port(host.ned_type, binding.get("gate"), "network.ethernet", inventory)
        index = binding.get("index")
        if type(index) is not int or index < 0:
            raise DocumentError("INVALID_INTERFACE", "invalid Ethernet index")
        interfaces[port_id] = (host.identity, contract.inet_interface_prefix + str(index))
    data = ad["data"]
    prefix = ipaddress.IPv6Network(data["prefix"], strict=True)
    addr = ipaddress.IPv6Address(address["data"]["address"])
    if (prefix.prefixlen != 64 or prefix.network_address.is_link_local
            or prefix.network_address.is_multicast or prefix.network_address.is_unspecified
            or addr not in prefix or addr == prefix.network_address
            or address["data"]["prefixLength"] != 64 or data["onLink"] is not True
            or not 0 <= data["preferredLifetime"] <= data["validLifetime"]
            or data["validLifetime"] == 0):
        raise DocumentError("INVALID_IPV6_PROFILE", "SLAAC requires an on-link unicast /64 and valid lifetimes")
    _guard(plan, configs[0], {v[0] for v in interfaces.values()})
    return (configs[0].identity, plan.resolved_ned_names()[2][configs[0].identity],
            interfaces[router_port], interfaces[host_port], prefix, addr, data)


def _source_slaac_contract(document, plan, inventory):
    config, path, router, host, prefix, address, data = _slaac_profile(document, plan, inventory)
    root = ET.Element("config")
    ET.SubElement(root, "interface", {
        "hosts": "{{module:" + router[0] + "}}", "names": router[1],
        "prefix": str(prefix), "address": str(address),
        "advOnLinkFlag": "true", "advAutonomousFlag": str(data["autonomous"]).lower(),
        "advValidLifetime": str(data["validLifetime"]),
        "advPreferredLifetime": str(data["preferredLifetime"]),
        "advDefaultLifetime": str(data["routerLifetime"]),
    })
    # The router has a connected route. The host learns its own prefix from RA.
    ET.SubElement(root, "route", {"hosts": "{{module:" + router[0] + "}}",
                                 "destination": str(prefix), "interface": router[1]})
    settings = [EngineSetting("module", key, value, module_id=config)
                for key, value in SLAAC_POLICY.items()]
    settings.append(EngineSetting("module", "config", {
        "type": "xml", "value": ET.tostring(root, encoding="unicode", short_empty_elements=True)
    }, module_id=config))
    for module in sorted((router[0], host[0])):
        settings.append(EngineSetting("module", "hasIpv6", True, module_id=module))
        settings.append(EngineSetting("module", "ipv6.configurator.networkConfiguratorModule",
                                      path, module_id=module))
    return tuple(settings)


def _render_slaac(document, plan, inventory):
    config, path, router, host, prefix, address, policy = _slaac_profile(document, plan, inventory)
    root = ET.Element("config")
    attrs = {"hosts": "{{module:" + router[0] + "}}", "names": router[1],
             "prefix": str(prefix), "address": str(address), "advOnLinkFlag": "true",
             "advAutonomousFlag": str(policy["autonomous"]).lower(),
             "advValidLifetime": str(policy["validLifetime"]),
             "advPreferredLifetime": str(policy["preferredLifetime"]),
             "advDefaultLifetime": str(policy["routerLifetime"])}
    ET.SubElement(root, "interface", attrs)
    ET.SubElement(root, "route", {"hosts": "{{module:" + router[0] + "}}",
                                  "destination": str(prefix), "interface": router[1]})
    settings = [EngineSetting("module", key, SLAAC_POLICY[key], module_id=config)
                for key in SLAAC_POLICY]
    settings.append(EngineSetting("module", "config", {
        "type": "xml", "value": ET.tostring(root, encoding="unicode", short_empty_elements=True)
    }, module_id=config))
    for module in sorted((router[0], host[0])):
        settings.extend((EngineSetting("module", "hasIpv6", True, module_id=module),
                         EngineSetting("module", "ipv6.configurator.networkConfiguratorModule",
                                       path, module_id=module)))
    return tuple(settings)

LINK_LOCAL = "network.ipv6.link-local"


def _link_local_hosts(document, plan, inventory):
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "IPv6 requires INET 4.7.0")
    facts = [f for f in document["facts"] if f["kind"] == LINK_LOCAL]
    if any(f["kind"].startswith("network.ipv6.") and f["kind"] != LINK_LOCAL
           for f in document["facts"]):
        raise DocumentError("CONFLICTING_ADDRESS_AUTHORITY", "link-local profile cannot mix with other IPv6 profiles")
    ports = {e["id"]: e for e in document["elements"] if e["kind"] == "network.interface"}
    nodes = {n.identity: n for n in plan.nodes}
    if not facts or len(facts) != len(ports) or {f["ownerId"] for f in facts} != set(ports):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "link-local requires one fact per interface")
    hosts = set()
    for port in ports.values():
        host = nodes.get(port["parentId"])
        props = port["properties"]
        if (host is None or host.ned_type != HOST or props["adminState"] != "up"
                or props["mediaKind"] != "network.ethernet" or host.parameters
                or props["binding"] != {"gate": "ethg", "index": 0} or host.gate_sizes != {"ethg": 1}):
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "link-local requires plain Ethernet StandardHost eth0")
        hosts.add(host.identity)
    if any(s.scope != "module" or s.module_id in hosts for s in plan.settings):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "link-local requires source-owned host settings")
    return sorted(hosts)
