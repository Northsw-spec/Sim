"""Source-authored bounded RIPv2 direct-router-pair proof fixtures."""
from __future__ import annotations

import copy

from tools.typed_v3_bgp_fixture import bgp_direct_pair_document


def ripv2_direct_pair_document(*, disable_router_a_peer: bool = False) -> dict:
    """Two RIPv2 routers exchange their attached /24s over explicit Ethernet.

    The negative control changes only router A's peer-interface RIP mode.
    Host default routes remain explicit and unchanged in both documents.
    """
    identity = ("typed-v3-ripv2-peer-interface-disabled" if disable_router_a_peer
                else "typed-v3-ripv2-direct-pair-positive")
    document = copy.deepcopy(bgp_direct_pair_document())
    document["id"] = identity
    document["simulation"]["simTimeLimit"] = "16s"
    document["facts"] = [
        fact for fact in document["facts"]
        if fact["kind"] in {"network.ipv4.address", "network.ipv4.static-route"}
    ]
    document["facts"].append({
        "id": "ripv2-icmp-through-learned-route",
        "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "host-a",
        "data": {"destinationAddress": "192.168.2.2",
                 "startTime": "5s", "stopTime": "11s"},
        "references": [{"role": "destination", "targetId": "host-b"}],
    })
    timers = {
        "startupTime": "0.1s", "updateInterval": "2s",
        "routeExpiryTime": "30s", "routePurgeTime": "30s",
        "holdDownTime": "0s", "triggeredUpdate": True,
        "triggeredUpdateDelay": "0.1s",
    }
    for router in ("router-a", "router-b"):
        document["facts"].append({
            "id": "ripv2-instance-" + router,
            "kind": "network.routing.ripv2.instance", "kindVersion": 1,
            "ownerId": router, "data": dict(timers), "references": [],
        })
    interface_modes = {
        "if-router-a-ethg-0": "SplitHorizonPoisonedReverse",
        "if-router-a-ethg-1": ("NoRIP" if disable_router_a_peer
                                else "SplitHorizonPoisonedReverse"),
        "if-router-b-ethg-0": "SplitHorizonPoisonedReverse",
        "if-router-b-ethg-1": "SplitHorizonPoisonedReverse",
    }
    for port_id, mode in sorted(interface_modes.items()):
        document["facts"].append({
            "id": "ripv2-interface-" + port_id,
            "kind": "network.routing.ripv2.interface", "kindVersion": 1,
            "ownerId": port_id,
            "data": {"metric": 1, "mode": mode},
            "references": [],
        })
    return document


def ripv2_expectations(*, expect_delivery: bool) -> dict:
    assertions = [
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "Pings sent", "operator": ">=", "value": 1},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "pingRxSeq:count",
         "operator": ">" if expect_delivery else "=", "value": 0},
    ]
    if expect_delivery:
        for router in ("router-a", "router-b"):
            for scalar in ("sentUpdate", "rcvdResponse"):
                assertions.append({"moduleId": router, "moduleSuffix": "rip",
                                  "scalar": scalar, "operator": ">", "value": 0})
    return {"schemaVersion": 1, "assertions": assertions}
