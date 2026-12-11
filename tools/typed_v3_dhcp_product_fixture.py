"""Ordinary executable v3 DHCP lab: real checked server, two physical clients.

The three physically separate INET StandardHosts share a real Ethernet
switch. Client-a additionally sends genuine PingApp traffic to the static
server after DHCP DORA. No fixtures inject leased IPv4 addresses.
"""
from __future__ import annotations

HOST = "inet.node.inet.StandardHost"
SWITCH = "inet.node.ethernet.EthernetSwitch"
CONFIG = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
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


def typed_v3_dhcp_expectations(*, no_offer: bool = False,
                               t1_renewal: bool = False) -> dict:
    """A real DHCP-acquired address is required to send successful PingApp."""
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
    if t1_renewal:
        # These real C++ counters are emitted only by the compiled
        # Rfc2131DhcpClient at native finish(). Their original .sca bytes
        # are independently parsed again during evidence verification.
        # Successful ICMP or an EV_INFO message alone is not lease proof.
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
        ])
    return rubric
