"""Direct v3 source fixtures for bounded IPv4 static UDP translation."""
from __future__ import annotations

from tools.typed_v3_ipv4_fixture import (
    _add_interface, _add_link, _add_route, _configurator_parameters,
    _device, _new_document, port_id,
)

INSIDE_ADDRESS = "10.40.0.2"
NAT_INSIDE_ADDRESS = "10.40.0.1"
NAT_OUTSIDE_ADDRESS = "203.0.113.1"
UPSTREAM_NAT_ADDRESS = "203.0.113.254"
UPSTREAM_SERVER_ADDRESS = "198.51.100.1"
SERVER_ADDRESS = "198.51.100.2"
SERVER_PORT = 1234
NAT_FACT_ID = "nat-static-udp-address-map"


def ipv4_nat_document(*, translation_enabled: bool = True) -> dict:
    identity = ("typed-v3-static-nat-udp-positive" if translation_enabled
                else "typed-v3-static-nat-udp-no-translation")
    document = _new_document(identity, [
        _device("inside-client", "host", 1),
        _device("nat-router", "router", 2),
        _device("upstream-router", "router", 2),
        _device("echo-server", "host", 1),
        _device("configurator", "configurator", 0, _configurator_parameters()),
    ], seed=1704)
    document["simulation"]["simTimeLimit"] = "8s"
    inside_port = _add_interface(document, "inside-client", 0, INSIDE_ADDRESS)
    nat_inside_port = _add_interface(document, "nat-router", 0, NAT_INSIDE_ADDRESS)
    nat_outside_port = _add_interface(document, "nat-router", 1, NAT_OUTSIDE_ADDRESS)
    upstream_nat_port = _add_interface(document, "upstream-router", 0, UPSTREAM_NAT_ADDRESS)
    upstream_server_port = _add_interface(document, "upstream-router", 1, UPSTREAM_SERVER_ADDRESS)
    server_port = _add_interface(document, "echo-server", 0, SERVER_ADDRESS)
    _add_link(document, "inside-access-link", inside_port, nat_inside_port)
    _add_link(document, "nat-upstream-link", nat_outside_port, upstream_nat_port)
    _add_link(document, "upstream-server-link", upstream_server_port, server_port)
    _add_route(document, "inside-default-route", "inside-client", "0.0.0.0/0",
               NAT_INSIDE_ADDRESS, inside_port)
    _add_route(document, "nat-server-route", "nat-router", "198.51.100.0/24",
               UPSTREAM_NAT_ADDRESS, nat_outside_port)
    _add_route(document, "server-default-route", "echo-server", "0.0.0.0/0",
               UPSTREAM_SERVER_ADDRESS, server_port)
    if translation_enabled:
        document["facts"].append({
            "id": NAT_FACT_ID,
            "kind": "network.nat.ipv4.static-map",
            "kindVersion": 1,
            "ownerId": "nat-router",
            "data": {"protocol": "udp"},
            "references": [
                {"role": "inside-host", "targetId": "inside-client"},
                {"role": "inside-interface", "targetId": nat_inside_port},
                {"role": "outside-interface", "targetId": nat_outside_port},
            ],
        })
    document["facts"].extend([
        {
            "id": "nat-udp-echo-service", "kind": "network.service.udp-echo",
            "kindVersion": 1, "ownerId": "echo-server",
            "data": {"listenPort": SERVER_PORT}, "references": [],
        },
        {
            "id": "nat-udp-echo-traffic", "kind": "network.traffic.udp-echo",
            "kindVersion": 1, "ownerId": "inside-client",
            "data": {
                "destinationAddress": SERVER_ADDRESS,
                "destinationPort": SERVER_PORT,
                "messageBytes": 32,
                "sendInterval": "1s",
                "startTime": "2s",
                "stopTime": "3s",
            },
            "references": [{"role": "destination", "targetId": "echo-server"}],
        },
    ])
    document["inetOverrides"]["settings"].extend([
        {"scope": "module", "moduleId": "configurator",
         "path": "dumpConfig", "value": "actual-config.xml"},
        {"scope": "module", "moduleId": "configurator",
         "path": "dumpRoutes", "value": True},
    ])
    return document


def nat_observation_contract() -> dict[str, str | int]:
    """Fixed identity contract used by the independent native packet replay."""
    return {
        "insideHostId": "inside-client",
        "insideInterfaceId": port_id("nat-router", 0),
        "outsideInterfaceId": port_id("nat-router", 1),
        "insideAddress": INSIDE_ADDRESS,
        "outsideAddress": NAT_OUTSIDE_ADDRESS,
        "serverId": "echo-server",
        "serverAddress": SERVER_ADDRESS,
        "serverPort": SERVER_PORT,
    }
