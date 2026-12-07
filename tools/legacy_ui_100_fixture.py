"""The supplied 100-host / two-switch / ICMP regression topology, rebuilt
from its explicit canonical IDs, ports and physical cable mapping.

This is a SOURCE fixture for browser UI regression, not packet simulation.
The original uploaded JSON remains the reference for manual acceptance.
"""
from __future__ import annotations


def hundred_host_document() -> dict:
    elements = []
    links = []
    facts = []

    for short in ("a", "b"):
        identity = "switch-" + short
        elements.append({
            "id": identity, "kind": "network.device",
            "properties": {"binding": {
                "engine": "inet",
                "nedType": "inet.node.ethernet.EthernetSwitch",
                "nedName": "switch" + short,
                "gateSizes": {"ethg": 51},
                "parameters": {"numEthInterfaces": 51},
            }},
        })
        for i in range(51):
            elements.append({
                "id": f"{identity}-ethg-{i:03d}",
                "kind": "network.interface", "parentId": identity,
                "properties": {
                    "mediaKind": "network.ethernet", "adminState": "up",
                    "binding": {"gate": "ethg", "index": i},
                },
            })

    elements.append({
        "id": "ip-config", "kind": "network.device",
        "properties": {"binding": {
            "engine": "inet",
            "nedType": "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator",
            "nedName": "configurator", "gateSizes": {}, "parameters": {},
        }},
    })

    links.append({
        "id": "core-switch-a-switch-b", "kind": "network.physical-link",
        "sourceId": "switch-a-ethg-050", "targetId": "switch-b-ethg-050",
        "properties": {"channelType": "inet.node.ethernet.Eth100M",
                       "channelParameters": {}},
    })
    for i in range(100):
        host = f"host-{i:03d}"
        port = f"{host}-ethg-000"
        elements.append({
            "id": host, "kind": "network.device",
            "properties": {"binding": {
                "engine": "inet", "nedType": "inet.node.inet.StandardHost",
                "nedName": f"host{i:03d}",
                "gateSizes": {"ethg": 1}, "parameters": {},
            }},
        })
        elements.append({
            "id": port, "kind": "network.interface", "parentId": host,
            "properties": {"mediaKind": "network.ethernet",
                           "adminState": "up",
                           "binding": {"gate": "ethg", "index": 0}},
        })
        facts.append({
            "id": f"ipv4-host-{i:03d}", "kind": "network.ipv4.address",
            "kindVersion": 1, "ownerId": port,
            "data": {"address": f"10.77.0.{i+1}", "prefixLength": 24},
            "references": [],
        })
        target = f"switch-{'a' if i < 50 else 'b'}-ethg-{i % 50:03d}"
        links.append({
            "id": f"access-{i:03d}", "kind": "network.physical-link",
            "sourceId": port, "targetId": target,
            "properties": {"channelType": "inet.node.ethernet.Eth100M",
                           "channelParameters": {}},
        })

    facts.append({
        "id": "ping-host-000-to-host-099",
        "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "host-000",
        "data": {"destinationAddress": "10.77.0.100",
                 "startTime": "0.2s", "stopTime": "1.5s"},
        "references": [{"role": "destination", "targetId": "host-099"}],
    })
    return {
        "schemaVersion": 3,
        "id": "sim-100-hosts-2-switches-icmp-demo",
        "revision": 0,
        "elements": elements, "relations": links, "facts": facts,
        "simulation": {"simTimeLimit": "2s", "seed": 13},
        "inetOverrides": {"settings": [], "status": "NO_OVERRIDES"},
    }
