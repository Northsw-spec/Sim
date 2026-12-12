"""Explicit v3 PPP and mixed Ethernet/PPP INET 4.7.0 topology fixtures.

Every port, cable, channel speed/delay, IP address and static route is an
authored fact. No inference from network shape or device name is performed.
"""
from __future__ import annotations

import copy


HOST = "inet.node.inet.StandardHost"
ROUTER = "inet.node.inet.Router"
CONFIGURATOR = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
ETHERNET_CHANNEL = "inet.node.ethernet.Eth100M"
PPP_CHANNEL = "inet.common.Cable"


def _device(identity: str, ned_type: str, gates: dict[str, int]) -> dict:
    return {"id": identity, "kind": "network.device",
            "properties": {"binding": {
                "engine": "inet", "nedType": ned_type,
                "gateSizes": gates, "parameters": {},
            }}}


def _port(identity: str, owner: str, medium: str, gate: str, index: int = 0) -> dict:
    return {"id": identity, "kind": "network.interface", "parentId": owner,
            "properties": {"mediaKind": medium, "adminState": "up",
                           "binding": {"gate": gate, "index": index}}}


def _link(identity: str, source: str, target: str, *, ppp: bool) -> dict:
    # Typed physical values are authored by the fixture. They are NOT
    # guessed from the gate or imported data by the application.
    props = (
        {"channelType": PPP_CHANNEL, "channelParameters": {
            "datarate": {"type": "quantity", "value": "100Mbps"},
            "delay": {"type": "duration", "value": "1ms"},
        }}
        if ppp else {"channelType": ETHERNET_CHANNEL, "channelParameters": {}}
    )
    return {"id": identity, "kind": "network.physical-link",
            "sourceId": source, "targetId": target, "properties": props}


def _address(identity: str, port: str, address: str) -> dict:
    return {"id": identity, "kind": "network.ipv4.address", "kindVersion": 1,
            "ownerId": port, "data": {"address": address, "prefixLength": 24},
            "references": []}


def _route(identity: str, owner: str, port: str, destination: str, gateway: str) -> dict:
    return {"id": identity, "kind": "network.ipv4.static-route", "kindVersion": 1,
            "ownerId": owner, "data": {"destination": destination, "nextHop": gateway},
            "references": [{"role": "outgoing-interface", "targetId": port}]}


def _probe(destination: str) -> dict:
    return {"id": "test-ping", "kind": "network.traffic.icmp", "kindVersion": 2,
            "ownerId": "host-a",
            "data": {"destinationAddress": destination,
                     "startTime": "1s", "stopTime": "5s"},
            "references": [{"role": "destination", "targetId": "host-b"}]}


def _document(identity: str, elements: list[dict],
              relations: list[dict], facts: list[dict]) -> dict:
    return {
        "schemaVersion": 3, "id": identity, "revision": 0,
        "elements": elements, "relations": relations, "facts": facts,
        "simulation": {"simTimeLimit": "6s", "seed": 1},
        "inetOverrides": {"settings": [], "status": "NO_OVERRIDES"},
    }


def ppp_direct_document() -> dict:
    return _document(
        "typed-v3-ppp-direct",
        [
            _device("host-a", HOST, {"pppg": 1}),
            _device("host-b", HOST, {"pppg": 1}),
            _device("ip-config", CONFIGURATOR, {}),
            _port("host-a-ppp", "host-a", "network.ppp", "pppg"),
            _port("host-b-ppp", "host-b", "network.ppp", "pppg"),
        ],
        [_link("ppp-cable", "host-a-ppp", "host-b-ppp", ppp=True)],
        [
            _address("ip-host-a", "host-a-ppp", "10.77.2.1"),
            _address("ip-host-b", "host-b-ppp", "10.77.2.2"),
            _probe("10.77.2.2"),
        ],
    )


def ethernet_ppp_document(*, missing_route: bool = False,
                          no_static_routes: bool = False) -> dict:
    if missing_route and no_static_routes:
        raise ValueError("use one deliberate missing-route control per case")
    source = _document(
        "typed-v3-ethernet-ppp",
        [
            _device("host-a", HOST, {"ethg": 1}),
            _device("router", ROUTER, {"ethg": 1, "pppg": 1}),
            _device("host-b", HOST, {"pppg": 1}),
            _device("ip-config", CONFIGURATOR, {}),
            _port("host-a-eth", "host-a", "network.ethernet", "ethg"),
            _port("router-eth", "router", "network.ethernet", "ethg"),
            _port("router-ppp", "router", "network.ppp", "pppg"),
            _port("host-b-ppp", "host-b", "network.ppp", "pppg"),
        ],
        [
            _link("ethernet-cable", "host-a-eth", "router-eth", ppp=False),
            _link("ppp-cable", "router-ppp", "host-b-ppp", ppp=True),
        ],
        [
            _address("ip-host-a", "host-a-eth", "10.77.1.2"),
            _address("ip-router-eth", "router-eth", "10.77.1.1"),
            _address("ip-router-ppp", "router-ppp", "10.77.2.1"),
            _address("ip-host-b", "host-b-ppp", "10.77.2.2"),
            _route("route-host-a", "host-a", "host-a-eth",
                   "10.77.2.0/24", "10.77.1.1"),
            _route("route-host-b", "host-b", "host-b-ppp",
                   "10.77.1.0/24", "10.77.2.1"),
            _probe("10.77.2.2"),
        ],
    )
    if missing_route:
        source["facts"] = [
            fact for fact in source["facts"] if fact["id"] != "route-host-a"
        ]
    if no_static_routes:
        source["facts"] = [
            fact for fact in source["facts"]
            if fact["kind"] != "network.ipv4.static-route"
        ]
    # The positive and both missing-route controls retain the same source
    # network ID. Test-case labels are separate from network identity.
    return copy.deepcopy(source)


def ppp_expectations(*, missing_route: bool = False) -> dict:
    assertions = [
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "Pings sent", "operator": ">=", "value": 1},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "ping loss rate (%)", "operator": "=",
         "value": 100 if missing_route else 0},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "pingRxSeq:count", "operator": "=" if missing_route else ">",
         "value": 0},
    ]
    if missing_route:
        assertions.append({
            "moduleId": "host-a", "moduleSuffix": "ipv4.ip",
            "scalar": "packetDropNoRouteFound:count", "operator": ">", "value": 0,
        })
    return {"schemaVersion": 1, "assertions": assertions}


def ethernet_hub_document(*, wrong_subnet: bool = False) -> dict:
    """Source-authored physical EthernetHub between two real INET IPv4 hosts.

    The hub is a layer-1 WireJunction with TWO authored ethg[] NED gates,
    not an IPv4 host. The negative control preserves the same physical
    topology and changes only the destination host's IPv4 address and the
    explicitly requested PingApp destination. No implicit routing is added.
    """
    destination = "10.77.2.2" if wrong_subnet else "10.77.1.2"
    return _document(
        "typed-v3-ethernet-hub",
        [
            _device("host-a", HOST, {"ethg": 1}),
            _device("ethernet-hub", "inet.node.ethernet.EthernetHub", {"ethg": 2}),
            _device("host-b", HOST, {"ethg": 1}),
            _device("ip-config", CONFIGURATOR, {}),
            _port("host-a-eth", "host-a", "network.ethernet", "ethg"),
            _port("hub-eth-0", "ethernet-hub", "network.ethernet", "ethg", 0),
            _port("hub-eth-1", "ethernet-hub", "network.ethernet", "ethg", 1),
            _port("host-b-eth", "host-b", "network.ethernet", "ethg"),
        ],
        [
            _link("host-to-hub", "host-a-eth", "hub-eth-0", ppp=False),
            _link("hub-to-host", "hub-eth-1", "host-b-eth", ppp=False),
        ],
        [
            _address("ip-host-a", "host-a-eth", "10.77.1.1"),
            _address("ip-host-b", "host-b-eth", destination),
            _probe(destination),
        ],
    )
