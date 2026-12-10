"""Research-only pinned INET DHCP experiment, WITHOUT executable v3 DHCP facts.

The v3 source is a *native NED/INI research fixture*: there are deliberately
no typed DHCP facts here. The product-level @2 DHCP source facts remain
NOT_SEMANTICALLY_BOUND. INET's original DhcpClient and DhcpServer are used
only as inputs to a real pinned engine experiment.
"""
from __future__ import annotations

import copy

SERVER_TYPE = "inet.node.inet.StandardHost"
CLIENT_TYPE = "inet.node.inet.StandardHost"
CONFIG = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
ETH = "inet.node.ethernet.Eth100M"

SOURCE_NET = "192.0.2.0/24"
SERVER_IP = "192.0.2.1"
LEASE_START = "192.0.2.100"
ETH_INTERFACE = "eth0"


def _device(identity: str, name: str, *, app_count: int) -> dict:
    return {"id": identity, "kind": "network.device", "properties": {
        "binding": {
            "engine": "inet", "nedType": SERVER_TYPE, "nedName": name,
            "gateSizes": {"ethg": 1}, "parameters": {"numApps": app_count},
        },
    }}


def _interface(identity: str, owner: str) -> dict:
    return {"id": identity, "kind": "network.interface", "parentId": owner,
            "properties": {
                "mediaKind": "network.ethernet", "adminState": "up",
                "binding": {"gate": "ethg", "index": 0},
            }}


def _setting(module: str, path: str, value: object) -> dict:
    return {"scope": "module", "moduleId": module, "path": path, "value": value}


def native_dhcp_document(*, unavailable_server: bool = False) -> dict:
    duration = lambda value: {"type": "duration", "value": value}
    # Crucial: the client rule has NO address/netmask fields. The pinned
    # configurator code treats it as an unconfigured interface at start.
    # This and a genuine DHCP lease are proven only by native observations.
    xml = (
        '<config><interface hosts="server" names="eth0" '
        'address="192.0.2.1" netmask="255.255.255.0" />'
        '<interface hosts="client" names="eth0" /></config>'
    )
    return {
        "schemaVersion": 3,
        "id": "v3-native-dhcp-" + ("no-offer" if unavailable_server else "dora-positive"),
        "revision": 0,
        "elements": [
            _device("server", "server", app_count=1),
            _device("client", "client", app_count=2),
            {"id": "configurator", "kind": "network.module",
             "properties": {"binding": {
                 "engine": "inet", "nedType": CONFIG, "nedName": "configurator",
                 "gateSizes": {}, "parameters": {
                     "assignAddresses": True, "addStaticRoutes": False,
                     "addManualRoutes": True,
                 },
             }}},
            _interface("server-if", "server"),
            _interface("client-if", "client"),
        ],
        "relations": [{
            "id": "direct-link", "kind": "network.physical-link",
            "sourceId": "server-if", "targetId": "client-if",
            "properties": {"channelType": ETH, "channelParameters": {}},
        }],
        # Explicitly NOT versioned executable DHCP facts.
        "facts": [],
        "simulation": {"simTimeLimit": "14s", "seed": 43},
        "inetOverrides": {"status": "NOT_SEMANTICALLY_BOUND", "settings": [
            _setting("configurator", "config", {"type": "xml", "value": xml}),
            _setting("server", "app[0].typename", "DhcpServer"),
            _setting("server", "app[0].interface", ETH_INTERFACE),
            _setting("server", "app[0].numReservedAddresses", 100),
            _setting("server", "app[0].maxNumClients", 100),
            _setting("server", "app[0].gateway", SERVER_IP),
            _setting("server", "app[0].leaseTime", duration("30s")),
            _setting("server", "app[0].startTime",
                     duration("100s" if unavailable_server else "0s")),
            _setting("client", "app[0].typename", "DhcpClient"),
            _setting("client", "app[0].interface", ETH_INTERFACE),
            _setting("client", "app[0].startTime", duration("0s")),
            _setting("client", "app[1].typename", "PingApp"),
            _setting("client", "app[1].destAddr", SERVER_IP),
            _setting("client", "app[1].startTime", duration("5s")),
            _setting("client", "app[1].stopTime", duration("12s")),
            _setting("client", "app[1].sendInterval", duration("1s")),
        ]},
    }


def native_dhcp_expectations(*, unavailable_server: bool = False) -> dict:
    """Ping scalars are required: matching log text alone isn't acceptance."""
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "client", "moduleSuffix": "app[1]",
         "scalar": "Pings sent", "operator": ">=", "value": 4},
        {"moduleId": "client", "moduleSuffix": "app[1]",
         "scalar": "pingRxSeq:count",
         "operator": "=" if unavailable_server else ">=",
         "value": 0 if unavailable_server else 2},
    ], "logContains": (
        ["Sending DHCPDISCOVER."]
        if unavailable_server
        else [
            "Sending DHCPDISCOVER.",
            "DHCPDISCOVER arrived. Handling it.",
            "DHCPOFFER message arrived in SELECTING state with IP address: 192.0.2.100.",
            "Sending DHCPREQUEST asking for IP 192.0.2.100 via broadcast.",
            "DHCPREQUEST arrived. Handling it.",
            "DHCPACK message arrived in REQUESTING state.",
            "The requested IP 192.0.2.100/255.255.255.0 is available. Assigning it to",
        ]
    )}
