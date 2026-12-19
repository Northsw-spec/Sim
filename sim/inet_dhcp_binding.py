"""Executable, source-owned DHCPv4 for a bounded Ethernet broadcast domain.

@3 is an explicit opt-in *runtime* fact version. Earlier @1/@2 DHCP
source facts remain unchanged and unbound. The adapter only projects
typed source intent to actual INET applications; neither this module nor
the v3 domain simulator fabricates DHCP packets or leases.
"""
from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
import ipaddress
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .duration_values import duration_seconds

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-checked-dhcp-ethernet-v1"
SERVER = "network.service.dhcp-server@3"
CLIENT = "network.service.dhcp-client@3"
KINDS = frozenset({SERVER, CLIENT})
SERVER_APP = "sim.observers.CheckedDhcpServer"
CLIENT_APP = "sim.observers.Rfc2131DhcpClient"
PRODUCT_NED_TYPES = frozenset({SERVER_APP, CLIENT_APP})
HOST = "inet.node.inet.StandardHost"
SWITCH = "inet.node.ethernet.EthernetSwitch"
CONFIGURATOR = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
SCENARIO_MANAGER = "inet.common.scenario.ScenarioManager"
ETH = "network.ethernet"
STATIC = "network.ipv4.address@1"
LINK_DOWN = "network.fault.link-down@2"
LINK_UP = "network.fault.link-up@1"
MAX_CLIENTS = 64
# Pinned INET 4.7.0 DhcpServer.ned declares leaseTime as signed int seconds.
MAX_NATIVE_LEASE_SECONDS = 2**31 - 1


def _key(fact: Mapping[str, Any]) -> str:
    return fact["kind"] + "@" + str(fact["kindVersion"])


def _facts(document: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    servers = [f for f in document["facts"] if _key(f) == SERVER]
    clients = [f for f in document["facts"] if _key(f) == CLIENT]
    return servers, clients


def _port(fact: Mapping[str, Any]) -> str:
    refs = [ref["targetId"] for ref in fact["references"] if ref["role"] == "interface"]
    if len(refs) != 1:
        raise DocumentError("INVALID_DHCP_BINDING", "executable DHCP needs exactly one interface reference")
    return refs[0]


def _start_time(document: Mapping[str, Any], fact: Mapping[str, Any]) -> dict[str, str]:
    """Bind DHCP boot time to the actual INET application timer.

    Start must be observable within this simulation, never silently after
    simTimeLimit. Native INET retains sole ownership of packet/lease timers.
    """
    raw = fact["data"].get("startTime", "0s")
    seconds = duration_seconds(raw)
    horizon = duration_seconds(document["simulation"]["simTimeLimit"])
    if seconds < 0 or seconds >= horizon:
        raise DocumentError(
            "UNSUPPORTED_DHCP_RUNTIME",
            "DHCP @3 startTime must be nonnegative and before simTimeLimit",
        )
    return {"type": "duration", "value": raw}


def _server_params(document: Mapping[str, Any], fact: Mapping[str, Any]) -> dict[str, Any]:
    """Produce the exact native INET parameters from the source facts."""
    data = fact["data"]
    net = ipaddress.IPv4Network(data["subnet"], strict=True)
    lo = int(ipaddress.IPv4Address(data["poolStart"]))
    hi = int(ipaddress.IPv4Address(data["poolEnd"]))
    offset = lo - int(net.network_address)
    capacity = hi - lo + 1
    # In a /24, .254 is still a usable host. Only .255 is broadcast;
    # upstream's allocator starts at network + numReservedAddresses.
    lease = duration_seconds(data["leaseTime"])
    horizon = duration_seconds(document["simulation"]["simTimeLimit"])
    if (net.prefixlen != 24 or not 1 <= offset <= 254
            or not 1 <= capacity <= 254 or hi >= int(net.broadcast_address)):
        raise DocumentError(
            "UNSUPPORTED_DHCP_RUNTIME",
            "checked DHCP requires a /24 and a valid range of 1..254 host leases",
        )
    # Native server leaseTime is a signed 32-bit integer in seconds.
    # Native INET owns T1, T2, rebinding and lease-expiry timers. The
    # product suite includes a real T1 outage / T2 recovery case.
    if (not Decimal(10) <= lease <= MAX_NATIVE_LEASE_SECONDS
            or lease != lease.to_integral_value()
            or horizon <= 0):
        raise DocumentError(
            "UNSUPPORTED_DHCP_RUNTIME",
            "checked DHCP leaseTime requires integral 10..2147483647 "
            "seconds and a positive simulation horizon",
        )
    if data.get("dnsServers"):
        raise DocumentError("UNSUPPORTED_DHCP_OPTION",
                            "pinned checked DHCP cannot author explicit DNS options")
    return {
        "numReservedAddresses": offset,
        "maxNumClients": capacity,
        "leaseTime": {"type": "duration", "value": str(int(lease)) + "s"},
    }


def _static_ip(document: Mapping[str, Any], port: str, pool: Mapping[str, Any]) -> str:
    addresses = [
        f for f in document["facts"]
        if _key(f) == STATIC and f["ownerId"] == port
    ]
    if len(addresses) != 1:
        raise DocumentError("INVALID_DHCP_BINDING",
                            "checked DHCP server needs one typed static IPv4 on the serving port")
    configured = addresses[0]["data"]
    subnet = ipaddress.IPv4Network(pool["subnet"], strict=True)
    ip = ipaddress.IPv4Address(configured["address"])
    if (configured["prefixLength"] != subnet.prefixlen
            or ip not in subnet
            or ip in (subnet.network_address, subnet.broadcast_address)
            or int(ipaddress.IPv4Address(pool["poolStart"])) <= int(ip)
               <= int(ipaddress.IPv4Address(pool["poolEnd"]))):
        raise DocumentError("INVALID_DHCP_BINDING",
                            "DHCP static server IPv4 must be a usable host outside "
                            "the pool, with the same subnet prefix")
    if pool.get("router") is not None and pool["router"] != str(ip):
        raise DocumentError("UNSUPPORTED_DHCP_OPTION",
                            "checked DHCP currently advertises only the server IPv4 as gateway")
    return str(ip)


def _validate_graph(document: Mapping[str, Any], plan: EngineIR) -> dict[str, Any]:
    servers, clients = _facts(document)
    if len(servers) != 1 or not 1 <= len(clients) <= MAX_CLIENTS:
        raise DocumentError("UNSUPPORTED_DHCP_RUNTIME",
                            "checked DHCP requires exactly one server and 1..64 client hosts")
    elements = {item["id"]: item for item in document["elements"]}
    server = servers[0]
    server_id = server["ownerId"]
    client_ids = {f["ownerId"] for f in clients}
    host_ids = client_ids | {server_id}
    if server_id in client_ids or len(client_ids) != len(clients):
        raise DocumentError("UNSUPPORTED_DHCP_RUNTIME",
                            "checked DHCP requires one distinct physical host per client")
    node_types = {node.identity: node.ned_type for node in plan.nodes}
    if any(node_types.get(host) != HOST for host in host_ids):
        raise DocumentError("UNSUPPORTED_DHCP_RUNTIME",
                            "checked DHCP @3 requires pinned INET StandardHost endpoints")
    switch_ids = {node.identity for node in plan.nodes if node.ned_type == SWITCH}
    configs = {node.identity for node in plan.nodes if node.ned_type == CONFIGURATOR}
    scenario_ids = {node.identity for node in plan.nodes
                    if node.ned_type == SCENARIO_MANAGER}
    transition_facts = [f for f in document["facts"]
                        if _key(f) in {LINK_DOWN, LINK_UP}]
    if (len(scenario_ids) > 1
            or bool(transition_facts) != (len(scenario_ids) == 1)):
        raise DocumentError(
            "UNSUPPORTED_DHCP_RUNTIME",
            "DHCP link-outage recovery requires one explicit ScenarioManager",
        )
    if (len(configs) != 1 or len(switch_ids) > 1
            or set(node_types) != host_ids | switch_ids | configs | scenario_ids):
        raise DocumentError("UNSUPPORTED_DHCP_RUNTIME",
                            "DHCP @3 supports hosts, one optional EthernetSwitch, "
                            "one configurator and an explicit ScenarioManager only for typed recovery")
    if document.get("inetOverrides", {}).get("settings"):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                            "checked DHCP forbids raw INET overrides in this bounded topology")
    for node in plan.nodes:
        if node.identity in host_ids:
            if (node.gate_sizes.get("ethg") != 1
                    or set(node.gate_sizes) != {"ethg"}
                    or "numApps" in node.parameters
                    or any(name.startswith("app[") for name in node.parameters)):
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "checked DHCP host needs one Ethernet NIC and typed-only applications")
    port_by_host = {}
    for fact in [server, *clients]:
        port_id = _port(fact)
        interface = elements[port_id]
        owner = fact["ownerId"]
        binding = interface["properties"].get("binding", {})
        if (interface.get("parentId") != owner
                or interface["kind"] != "network.interface"
                or interface["properties"].get("mediaKind") != ETH
                or interface["properties"].get("adminState") != "up"
                or binding != {"gate": "ethg", "index": 0}):
            raise DocumentError("INVALID_DHCP_BINDING",
                                "DHCP service must bind owned active Ethernet ethg[0]")
        port_by_host[owner] = port_id
    static_ports = {f["ownerId"] for f in document["facts"] if _key(f) == STATIC}
    if static_ports & {_port(f) for f in clients}:
        raise DocumentError("CONFLICTING_ADDRESS_AUTHORITY",
                            "dynamic DHCP client interface cannot also own static IPv4")
    server_ip = _static_ip(document, _port(server), server["data"])
    for fact in [server, *clients]:
        _start_time(document, fact)
    for f in document["facts"]:
        kind = _key(f)
        if kind in KINDS | {STATIC, LINK_DOWN, LINK_UP}:
            continue
        if kind == "network.traffic.icmp@2":
            destination = [ref["targetId"] for ref in f["references"]
                           if ref["role"] == "destination"]
            if (f["ownerId"] not in client_ids or destination != [server_id]
                    or f["data"]["destinationAddress"] != server_ip):
                raise DocumentError(
                    "UNSUPPORTED_DHCP_RUNTIME",
                    "DHCP-bound PingApp is supported from a client to its typed static server only",
                )
            continue
        raise DocumentError("UNSUPPORTED_DHCP_RUNTIME",
                            "checked DHCP only combines IPv4/DHCP with client-to-server ICMP")
    if static_ports != {_port(server)}:
        raise DocumentError("UNSUPPORTED_DHCP_RUNTIME",
                            "checked DHCP bounded profile requires only one static server IP")
    # Explicit physical links must cover the selected Ethernet segment.
    # An INET switch bridges all its ethg ports. IP hosts never bridge ports.
    physical = [r for r in document["relations"]
                if r["kind"] == "network.physical-link"]
    if len(physical) != (len(host_ids) if switch_ids else 1):
        raise DocumentError("INVALID_DHCP_TOPOLOGY", "DHCP Ethernet link count is incomplete")
    if len(physical) != len(document["relations"]):
        raise DocumentError("INVALID_DHCP_TOPOLOGY",
                            "checked DHCP needs only physical Ethernet links")
    linked_hosts: set[str] = set()
    switch_ports: set[str] = set()
    link_owners: dict[str, set[str]] = {}
    selected_ports = set(port_by_host.values())
    for relation in physical:
        left_id, right_id = relation["sourceId"], relation["targetId"]
        left, right = elements[left_id], elements[right_id]
        left_owner, right_owner = left["parentId"], right["parentId"]
        if left_id == right_id:
            raise DocumentError("INVALID_DHCP_TOPOLOGY",
                                "DHCP cannot connect an interface to itself")
        if not switch_ids:
            # A direct segment has exactly the selected server and client
            # NICs, not merely two interfaces on the same pair of hosts.
            if len(host_ids) != 2 or {left_id, right_id} != selected_ports:
                raise DocumentError("INVALID_DHCP_TOPOLOGY",
                                    "direct DHCP link must use the selected service interfaces")
            linked_hosts.update(host_ids)
            link_owners[relation["id"]] = {left_owner, right_owner}
            continue

        # Cable direction is immaterial for Ethernet inout gates, but its
        # exact source interface IDs are not. No unselected NIC, silently
        # disabled switch port or duplicate host connection is acceptable.
        if left_owner in host_ids and right_owner in switch_ids:
            host, host_port, switch_port = left_owner, left_id, right_id
        elif right_owner in host_ids and left_owner in switch_ids:
            host, host_port, switch_port = right_owner, right_id, left_id
        else:
            raise DocumentError("INVALID_DHCP_TOPOLOGY",
                                "DHCP switch link must join a server/client to the one switch")
        switch_iface = elements[switch_port]
        switch_props = switch_iface["properties"]
        if (host_port != port_by_host[host]
                or switch_iface["kind"] != "network.interface"
                or switch_props.get("mediaKind") != ETH
                or switch_props.get("adminState") != "up"
                or switch_props.get("binding", {}).get("gate") != "ethg"):
            raise DocumentError("INVALID_DHCP_TOPOLOGY",
                                "DHCP cable must connect selected host eth0 to active switch Ethernet")
        if host in linked_hosts or switch_port in switch_ports:
            raise DocumentError("INVALID_DHCP_TOPOLOGY",
                                "DHCP host or switch port has duplicate cable")
        linked_hosts.add(host)
        switch_ports.add(switch_port)
        link_owners[relation["id"]] = {left_owner, right_owner}
    if linked_hosts != host_ids:
        raise DocumentError("INVALID_DHCP_TOPOLOGY",
                            "some typed DHCP hosts are not physically connected")
    if transition_facts:
        downs = [f for f in transition_facts if _key(f) == LINK_DOWN]
        ups = [f for f in transition_facts if _key(f) == LINK_UP]
        if (len(downs) != 1 or len(ups) != 1
                or downs[0]["ownerId"] != ups[0]["ownerId"]):
            raise DocumentError(
                "UNSUPPORTED_DHCP_RUNTIME",
                "DHCP T2 recovery supports one server-link down/up pair",
            )
        server_link = downs[0]["ownerId"]
        owners = link_owners.get(server_link)
        if (owners is None or server_id not in owners
                or (switch_ids and not (owners - {server_id}) <= switch_ids)
                or (not switch_ids and not (owners - {server_id}) <= client_ids)):
            raise DocumentError(
                "UNSUPPORTED_DHCP_RUNTIME",
                "DHCP T2 recovery must restore the physical link serving the DHCP server",
            )
        lease = duration_seconds(server["data"]["leaseTime"])
        t1 = Decimal(int(lease * Decimal("0.5")))
        t2 = Decimal(int(lease * Decimal("0.875")))
        down_at = duration_seconds(downs[0]["data"]["at"])
        up_at = duration_seconds(ups[0]["data"]["at"])
        horizon = duration_seconds(document["simulation"]["simTimeLimit"])
        if any(duration_seconds(f["data"].get("startTime", "0s")) != 0
               for f in [server, *clients]):
            raise DocumentError(
                "UNSUPPORTED_DHCP_RUNTIME",
                "bounded DHCP T2 outage proof requires server and clients to start at 0s",
            )
        if not (0 < down_at < t1 and down_at < up_at < t2 < horizon):
            raise DocumentError(
                "UNSUPPORTED_DHCP_RUNTIME",
                "DHCP T2 recovery requires server-link loss before T1, restoration "
                "strictly before native T2, and a horizon after T2",
            )
    # Reject semantic source ambiguity, especially two leases per hardware
    # address and raw app selectors that would shadow typed DHCP settings.
    for host in host_ids:
        if any(s.scope != "module" and (s.path.startswith("app[") or s.path == "numApps")
               or s.scope == "module" and s.module_id == host
               and (s.path.startswith("app[") or s.path == "numApps")
               for s in plan.settings):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "checked DHCP host app selectors must be source owned")
    return {
        "server": server,
        "clients": sorted(clients, key=lambda x: x["id"]),
        "ports": port_by_host,
        "serverIPv4": server_ip,
        "params": _server_params(document, server),
    }


def source_dhcp_app_contract(document: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Independent source->application oracle frozen before any adapter runs."""
    servers, clients = _facts(document)
    apps: dict[str, list[dict[str, Any]]] = {}
    for fact in servers:
        p = _server_params(document, fact)
        # Native TCP/UDP application slot selected through reviewed INET IApp.
        fields = {
            "typename": SERVER_APP, "interface": "eth0",
            "numReservedAddresses": p["numReservedAddresses"],
            "maxNumClients": p["maxNumClients"],
            "gateway": fact["data"].get("router") or _source_server_ipv4(document, fact),
            "leaseTime": p["leaseTime"],
            "startTime": {"type": "duration", "value": fact["data"].get("startTime", "0s")},
        }
        apps.setdefault(fact["ownerId"], []).append(fields)
    for fact in clients:
        apps.setdefault(fact["ownerId"], []).append({
            "typename": CLIENT_APP, "interface": "eth0",
            "startTime": {"type": "duration", "value": fact["data"].get("startTime", "0s")},
        })
    return apps


def _source_server_ipv4(document: Mapping[str, Any], fact: Mapping[str, Any]) -> str:
    port = _port(fact)
    return _static_ip(document, port, fact["data"])


def project_v3_dhcp_to_ir(
    document: dict[str, Any], plan: EngineIR,
    inventory: Mapping[str, Any],
) -> EngineIR:
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "checked DHCP requires pinned INET 4.7.0")
    selected = _validate_graph(document, plan)
    server = selected["server"]
    client_facts = selected["clients"]
    p = selected["params"]
    settings: list[EngineSetting] = []
    def add(host: str, path: str, value: Any) -> None:
        settings.append(EngineSetting("module", path, value, module_id=host))
    owner = server["ownerId"]
    add(owner, "numApps", 1)
    add(owner, "app[0].typename", SERVER_APP)
    add(owner, "app[0].interface", "eth0")
    add(owner, "app[0].numReservedAddresses", p["numReservedAddresses"])
    add(owner, "app[0].maxNumClients", p["maxNumClients"])
    add(owner, "app[0].gateway", selected["serverIPv4"])
    add(owner, "app[0].leaseTime", p["leaseTime"])
    add(owner, "app[0].startTime", _start_time(document, server))
    for fact in client_facts:
        host = fact["ownerId"]
        add(host, "numApps", 1)
        add(host, "app[0].typename", CLIENT_APP)
        add(host, "app[0].interface", "eth0")
        add(host, "app[0].startTime", _start_time(document, fact))
    return replace(plan, settings=plan.settings + tuple(settings))
