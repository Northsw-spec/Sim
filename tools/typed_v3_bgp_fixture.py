"""Explicit v3 direct eBGPv4 route-withdrawal profile for INET 4.7.0."""
from __future__ import annotations

import copy

from tools.typed_v3_mixed_fixture import ospf_icmp_document


def bgp_direct_pair_document() -> dict:
    """Two ASes, reciprocal peer facts, one connected prefix each.

    Three typed PingApp windows straddle a source-authored peer-link outage.
    No BGP route, peer, address, or packet is synthesized by this fixture.
    """
    document = ospf_icmp_document()
    document["id"] = "typed-v3-bgpv4-direct-ebgp-route-cycle"
    document["simulation"]["simTimeLimit"] = "45s"
    for element in document["elements"]:
        if element["id"] in {"router-a", "router-b"}:
            element["properties"]["binding"]["nedType"] = "inet.node.inet.Router"
    document["facts"] = [
        fact for fact in document["facts"]
        if not fact["kind"].startswith("network.routing.ospfv2.")
        and not fact["kind"].startswith("network.service.udp-echo")
        and not fact["kind"].startswith("network.traffic.udp-echo")
        and not (fact["kind"] == "network.traffic.icmp" and fact["kindVersion"] == 2)
    ]
    document["inetOverrides"]["settings"] = [
        setting for setting in document["inetOverrides"]["settings"]
        if "ospf." not in setting["path"].casefold()
        and not (setting["scope"] == "module"
                 and setting.get("moduleId") in {"host-a", "host-b"}
                 and (setting["path"] == "numApps" or setting["path"].startswith("app[")))
    ]
    for identity in ("ip-router-a-eth1", "ip-router-b-eth0"):
        fact = next(item for item in document["facts"] if item["id"] == identity)
        fact["data"]["prefixLength"] = 30

    instances = (
        {
            "id": "bgp-router-a", "kind": "network.routing.bgpv4.instance",
            "kindVersion": 1, "ownerId": "router-a",
            "data": {
                "asNumber": 64512, "routerId": "192.168.60.1",
                "advertisedNetwork": "192.168.1.0/24",
                # INET 4.7.0's BGP FSM has no collision detection for two
                # simultaneous active opens. Stagger the peers' retry timers
                # so the first retry can be accepted by the passive listener.
                "connectRetryTime": "15s", "holdTime": "9s",
                "keepAliveTime": "3s", "startDelay": "1s",
                "externalPeerStartDelayOffset": "0.5s",
            },
            "references": [
                {"role": "peering-interface", "targetId": "if-router-a-ethg-1"},
                {"role": "peer-router", "targetId": "router-b"},
                {"role": "peer-interface", "targetId": "if-router-b-ethg-0"},
            ],
        },
        {
            "id": "bgp-router-b", "kind": "network.routing.bgpv4.instance",
            "kindVersion": 1, "ownerId": "router-b",
            "data": {
                "asNumber": 64513, "routerId": "192.168.60.2",
                "advertisedNetwork": "192.168.2.0/24",
                "connectRetryTime": "3s", "holdTime": "9s",
                "keepAliveTime": "3s", "startDelay": "1s",
                "externalPeerStartDelayOffset": "0.5s",
            },
            "references": [
                {"role": "peering-interface", "targetId": "if-router-b-ethg-0"},
                {"role": "peer-router", "targetId": "router-a"},
                {"role": "peer-interface", "targetId": "if-router-a-ethg-1"},
            ],
        },
    )
    document["facts"].extend(copy.deepcopy(instances))
    for identity, start, stop in (
        ("01-before-link-loss", "8s", "12s"),
        ("02-during-link-loss", "20s", "23s"),
        ("03-after-link-restore", "41s", "44s"),
    ):
        document["facts"].append({
            "id": "bgp-ping-" + identity,
            "kind": "network.traffic.icmp", "kindVersion": 2,
            "ownerId": "host-a",
            "data": {"destinationAddress": "192.168.2.2",
                     "startTime": start, "stopTime": stop},
            "references": [{"role": "destination", "targetId": "host-b"}],
        })

    document["elements"].extend((
        {
            "id": "scenario-manager", "kind": "network.device",
            "properties": {"binding": {
                "engine": "inet", "nedType": "inet.common.scenario.ScenarioManager",
                "nedName": "scenarioManager", "gateSizes": {}, "parameters": {},
            }},
        },
        {
            "id": "routing-recorder", "kind": "network.module",
            "properties": {"binding": {
                "engine": "inet", "nedType": "inet.networklayer.ipv4.RoutingTableRecorder",
                "gateSizes": {}, "parameters": {},
            }},
        },
    ))
    document["facts"].extend((
        {
            "id": "bgp-break-peer-link", "kind": "network.fault.link-down",
            "kindVersion": 2, "ownerId": "router-core",
            "data": {"at": "15s"}, "references": [],
        },
        {
            "id": "bgp-restore-peer-link", "kind": "network.fault.link-up",
            "kindVersion": 1, "ownerId": "router-core",
            "data": {"at": "30s"}, "references": [],
        },
    ))
    return document


def bgp_expectations() -> dict:
    assertions = []
    for index, replies in enumerate((True, False, True)):
        target = {"moduleId": "host-a", "moduleSuffix": f"app[{index}]"}
        assertions.extend((
            {**target, "scalar": "Pings sent", "operator": ">=", "value": 1},
            {**target, "scalar": "pingRxSeq:count",
             "operator": ">" if replies else "=", "value": 0},
        ))
    return {"schemaVersion": 1, "assertions": assertions}
