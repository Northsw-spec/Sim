"""Ordinary executable v3 DHCP lab: real checked server, two physical clients.

The three physically separate INET StandardHosts share a real Ethernet
switch. Client-a additionally sends genuine PingApp traffic to the static
server after DHCP DORA. No fixtures inject leased IPv4 addresses.
"""
from __future__ import annotations

import ipaddress

HOST = "inet.node.inet.StandardHost"
SWITCH = "inet.node.ethernet.EthernetSwitch"
CONFIG = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
SCENARIO = "inet.common.scenario.ScenarioManager"
ETH_CHANNEL = "inet.node.ethernet.Eth100M"


def _node(identity: str, typ: str, *, ports: int = 0, module: bool = False,
          parameters: dict | None = None) -> dict:
    name = {
        "server": "server", "client-a": "clientA",
        "client-b": "clientB", "switch": "switch",
        "configurator": "configurator",
    }[identity]
    return {
        "id": identity,
        "kind": "network.module" if module else "network.device",
        "properties": {"binding": {
            "engine": "inet", "nedType": typ, "nedName": name,
            "gateSizes": {"ethg": ports} if ports else {},
            "parameters": parameters or {},
        }},
    }


def _port(owner: str, index: int = 0) -> dict:
    return {
        "id": owner + "-eth" + str(index),
        "kind": "network.interface", "parentId": owner,
        "properties": {
            "mediaKind": "network.ethernet", "adminState": "up",
            "binding": {"gate": "ethg", "index": index},
        },
    }


def _link(host: str, switch_index: int) -> dict:
    return {
        "id": "link-" + host,
        "kind": "network.physical-link",
        "sourceId": "switch-eth" + str(switch_index),
        "targetId": host + "-eth0",
        "properties": {
            "channelType": ETH_CHANNEL, "channelParameters": {},
        },
    }


def _dhcp_fact(identity: str, owner: str, *, server: bool = False) -> dict:
    result = {
        "id": identity,
        "kind": ("network.service.dhcp-server" if server
                 else "network.service.dhcp-client"),
        "kindVersion": 3, "ownerId": owner,
        "references": [{
            "role": "interface", "targetId": owner + "-eth0",
        }],
        "data": {},
    }
    if server:
        result["data"] = {
            "subnet": "192.0.2.0/24",
            "poolStart": "192.0.2.100",
            "poolEnd": "192.0.2.199",
            "leaseTime": "60s",
            "router": "192.0.2.1",
        }
    return result


def typed_v3_dhcp_document(*, with_ping: bool = True,
                           second_client: bool = True) -> dict:
    clients = ["client-a", "client-b"] if second_client else ["client-a"]
    nports = 1 + len(clients)
    elements = [
        _node("server", HOST, ports=1),
        *[_node(host, HOST, ports=1) for host in clients],
        _node("switch", SWITCH, ports=nports,
              parameters={"numEthInterfaces": nports}),
        _node("configurator", CONFIG, module=True),
        _port("server"),
        *[_port(host) for host in clients],
        *[_port("switch", index) for index in range(nports)],
    ]
    facts = [
        {
            "id": "static-server",
            "kind": "network.ipv4.address", "kindVersion": 1,
            "ownerId": "server-eth0",
            "data": {"address": "192.0.2.1", "prefixLength": 24},
            "references": [],
        },
        _dhcp_fact("dhcp-server", "server", server=True),
        *[_dhcp_fact("dhcp-" + host, host) for host in clients],
    ]
    if with_ping:
        facts.append({
            "id": "ping-server",
            "kind": "network.traffic.icmp", "kindVersion": 2,
            "ownerId": "client-a",
            "data": {
                "destinationAddress": "192.0.2.1",
                "startTime": "5s", "stopTime": "11s",
            },
            "references": [{"role": "destination", "targetId": "server"}],
        })
    return {
        "schemaVersion": 3, "id": "typed-v3-executable-dhcp-two-hosts",
        "revision": 0, "elements": elements,
        "relations": [_link("server", 0), *[
            _link(host, i + 1) for i, host in enumerate(clients)
        ]],
        "facts": facts,
        "simulation": {"simTimeLimit": "12s", "seed": 43},
        "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
    }


def typed_v3_dhcp_staggered_document() -> dict:
    """Server and clients boot at different times in native INET.

    No raw INI override, preassigned lease or simulated DHCP packet is used.
    """
    document = typed_v3_dhcp_document()
    document["id"] = "typed-v3-executable-dhcp-staggered-start"
    starts = {"dhcp-server": "1s", "dhcp-client-a": "2s", "dhcp-client-b": "3s"}
    for fact in document["facts"]:
        if fact["id"] in starts:
            fact["data"]["startTime"] = starts[fact["id"]]
    return document


def typed_v3_dhcp_no_offer_document() -> dict:
    """Source-controlled negative: native server starts after ICMP probes end.

    Exactly one DHCP server source startTime changes from the baseline;
    no client address, cable, seed, PingApp or raw INI override changes.
    Native DHCP startup still falls within simTimeLimit by contract.
    """
    document = typed_v3_dhcp_document()
    document["id"] = "typed-v3-executable-dhcp-no-offer-before-ping"
    for fact in document["facts"]:
        if fact["id"] == "dhcp-server":
            fact["data"]["startTime"] = "11.9s"
    return document


def typed_v3_dhcp_last_host_document() -> dict:
    """One native client receives the final usable .254 in a /24 pool.

    This exercises the checked server's real allocator at the upper
    boundary: one reserved range of 254 addresses, one eligible lease.
    """
    document = typed_v3_dhcp_document(second_client=False)
    document["id"] = "typed-v3-executable-dhcp-last-usable-host"
    server = next(f for f in document["facts"] if f["id"] == "dhcp-server")
    server["data"]["poolStart"] = "192.0.2.254"
    server["data"]["poolEnd"] = "192.0.2.254"
    return document


def typed_v3_dhcp_t1_renew_document() -> dict:
    """One real client renews at T1=15s and pings after the DHCPACK."""
    document = typed_v3_dhcp_document(second_client=False)
    document["id"] = "typed-v3-executable-dhcp-t1-renewal"
    document["simulation"]["simTimeLimit"] = "24s"
    server = next(f for f in document["facts"] if f["id"] == "dhcp-server")
    server["data"]["leaseTime"] = "30s"
    ping = next(f for f in document["facts"] if f["id"] == "ping-server")
    ping["data"].update(startTime="18s", stopTime="23s")
    return document


def typed_v3_dhcp_t2_rebind_document() -> dict:
    """Lose the server link before T1, restore it before T2, then verify rebind.

    The client keeps its native lease through a real INET ScenarioManager
    cable outage. Its T1 unicast DHCPREQUEST receives no ACK; at native T2 it
    sends a broadcast REBINDING request, receives the real server ACK and uses
    its renewed address for later PingApp traffic.
    """
    document = typed_v3_dhcp_document(second_client=False)
    document["id"] = "typed-v3-executable-dhcp-t2-rebinding-after-outage"
    document["simulation"]["simTimeLimit"] = "35s"
    server = next(f for f in document["facts"] if f["id"] == "dhcp-server")
    server["data"]["leaseTime"] = "30s"
    ping = next(f for f in document["facts"] if f["id"] == "ping-server")
    ping["data"].update(startTime="28s", stopTime="34s")
    document["elements"].append({
        "id": "scenario-manager", "kind": "network.module",
        "properties": {"binding": {
            "engine": "inet", "nedType": SCENARIO,
            "nedName": "scenarioManager", "gateSizes": {}, "parameters": {},
        }},
    })
    document["facts"].extend([
        {
            "id": "dhcp-server-link-down-before-t1",
            "kind": "network.fault.link-down", "kindVersion": 2,
            "ownerId": "link-server", "data": {"at": "14.9s"},
            "references": [],
        },
        {
            "id": "dhcp-server-link-up-before-t2",
            "kind": "network.fault.link-up", "kindVersion": 1,
            "ownerId": "link-server", "data": {"at": "25.9s"},
            "references": [],
        },
    ])
    return document


def typed_v3_dhcp_dual_t1_document() -> dict:
    """Two genuine clients renew distinct leases on one switch.

    Client A starts at t=0 (T1=15), client B starts at t=2 (T1=17).
    Both independently ping the real server only after the renewals.
    No preconfigured client IPs, mocked leases or raw INI overrides.
    """
    document = typed_v3_dhcp_document()
    document["id"] = "typed-v3-executable-dhcp-dual-t1-renewal"
    document["simulation"]["simTimeLimit"] = "24s"
    server = next(f for f in document["facts"] if f["id"] == "dhcp-server")
    server["data"]["leaseTime"] = "30s"
    second = next(f for f in document["facts"] if f["id"] == "dhcp-client-b")
    second["data"]["startTime"] = "2s"
    first_ping = next(f for f in document["facts"] if f["id"] == "ping-server")
    first_ping["data"].update(startTime="18s", stopTime="23s")
    document["facts"].append({
        "id": "ping-server-second-client",
        "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "client-b",
        "data": {"destinationAddress": "192.0.2.1",
                 "startTime": "19s", "stopTime": "23s"},
        "references": [{"role": "destination", "targetId": "server"}],
    })
    return document


def typed_v3_dhcp_expectations(*, no_offer: bool = False,
                               t1_renewal: bool = False,
                               t2_rebinding: bool = False,
                               dual_t1: bool = False,
                               last_host: bool = False) -> dict:
    """Native ICMP plus per-client DHCP state from the real INET engine."""
    if (dual_t1 and not t1_renewal) or (t2_rebinding and (t1_renewal or dual_t1)) or (
            last_host and (dual_t1 or t1_renewal or t2_rebinding)):
        raise ValueError("invalid overlapping DHCP native proof profiles")
    rubric = {
        "schemaVersion": 1,
        "assertions": [
            {
                "moduleId": "client-a", "moduleSuffix": "app[1]",
                "scalar": "Pings sent", "operator": ">=", "value": 4,
            },
            {
                "moduleId": "client-a", "moduleSuffix": "app[1]",
                "scalar": "pingRxSeq:count",
                "operator": "=" if no_offer else ">=",
                "value": 0 if no_offer else 2,
            },
        ],
    }
    def bound_ip(owner: str, ipv4: str) -> dict:
        return {
            "moduleId": owner, "moduleSuffix": "app[0]",
            "scalar": "dhcpLastBoundIpv4U32", "operator": "=",
            "value": int(ipaddress.IPv4Address(ipv4)),
        }

    if last_host:
        rubric["assertions"].append(bound_ip("client-a", "192.0.2.254"))
    if t1_renewal:
        # Count native C++ request transmissions and ACKs actually
        # accepted/bound by INET. Read back the live interface IPv4,
        # not just the address in DHCPOFFER or a Python-authored IP.
        rubric["assertions"].extend([
            {
                "moduleId": "client-a", "moduleSuffix": "app[0]",
                "scalar": "dhcpT1RenewRequestsSent", "operator": ">=",
                "value": 1,
            },
            {
                "moduleId": "client-a", "moduleSuffix": "app[0]",
                "scalar": "dhcpT1RenewAcksAccepted", "operator": ">=",
                "value": 1,
            },
            bound_ip("client-a", "192.0.2.100"),
        ])
    if dual_t1:
        rubric["assertions"].extend([
            {
                "moduleId": "client-b", "moduleSuffix": "app[1]",
                "scalar": "Pings sent", "operator": ">=", "value": 4,
            },
            {
                "moduleId": "client-b", "moduleSuffix": "app[1]",
                "scalar": "pingRxSeq:count", "operator": ">=", "value": 2,
            },
            {
                "moduleId": "client-b", "moduleSuffix": "app[0]",
                "scalar": "dhcpT1RenewRequestsSent", "operator": ">=",
                "value": 1,
            },
            {
                "moduleId": "client-b", "moduleSuffix": "app[0]",
                "scalar": "dhcpT1RenewAcksAccepted", "operator": ">=",
                "value": 1,
            },
            bound_ip("client-b", "192.0.2.101"),
        ])
    if t2_rebinding:
        # T1 must be attempted but unanswered during the source-owned link
        # outage. T2's real broadcast request must then be ACKed and bound.
        rubric["assertions"].extend([
            {
                "moduleId": "client-a", "moduleSuffix": "app[0]",
                "scalar": "dhcpT1RenewRequestsSent", "operator": ">=",
                "value": 1,
            },
            {
                "moduleId": "client-a", "moduleSuffix": "app[0]",
                "scalar": "dhcpT1RenewAcksAccepted", "operator": "=",
                "value": 0,
            },
            {
                "moduleId": "client-a", "moduleSuffix": "app[0]",
                "scalar": "dhcpT2RebindRequestsSent", "operator": ">=",
                "value": 1,
            },
            {
                "moduleId": "client-a", "moduleSuffix": "app[0]",
                "scalar": "dhcpT2RebindAcksAccepted", "operator": ">=",
                "value": 1,
            },
            bound_ip("client-a", "192.0.2.100"),
        ])
    return rubric
