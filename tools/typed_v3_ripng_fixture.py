"""Source-authored bounded RIPng IPv6 router-pair acceptance cases."""
from __future__ import annotations

import copy

from tools.typed_v3_ospfv3_fixture import ospfv3_document
from sim.inet_ipv6_binding import ROUTER as IPV6_ROUTER


def ripng_direct_pair_document(*, disable_peer_interfaces: bool = False) -> dict:
    identity = ("typed-v3-ripng-peer-interfaces-disabled" if disable_peer_interfaces
                else "typed-v3-ripng-direct-pair-positive")
    document = copy.deepcopy(ospfv3_document())
    document["id"] = identity
    document["simulation"]["simTimeLimit"] = "24s"
    for element in document["elements"]:
        if element["id"] in {"router-a", "router-b"}:
            element["properties"]["binding"]["nedType"] = IPV6_ROUTER
            element["properties"]["binding"]["nedName"] = "Router" + element["id"][-1].upper()
    document["inetOverrides"]["settings"] = [
        setting for setting in document["inetOverrides"]["settings"]
        if setting["path"] != "checksumMode"
    ]
    document["facts"] = [
        fact for fact in document["facts"]
        if fact["kind"] in {"network.ipv6.address", "network.ipv6.static-route",
                             "network.traffic.icmpv6"}
    ]
    timers = {
        "startupTime": "0.1s", "updateInterval": "2s",
        "routeExpiryTime": "30s", "routePurgeTime": "30s",
        "holdDownTime": "0s", "triggeredUpdate": True,
        "triggeredUpdateDelay": "0.1s",
    }
    for router in ("router-a", "router-b"):
        document["facts"].append({
            "id": "ripng-instance-" + router,
            "kind": "network.routing.ripng.instance", "kindVersion": 1,
            "ownerId": router, "data": dict(timers), "references": [],
        })
    for router, port in (("router-a", 0), ("router-a", 1),
                         ("router-b", 0), ("router-b", 1)):
        port_id = f"if-{router}-eth{port}"
        # Disable only one side of the router link in the causal control.
        # The other router continues to emit real RIPng advertisements, so
        # the negative proof has packet evidence while route learning stays
        # disabled at the receiving peer.
        disabled_peer = router == "router-a" and port == 1
        mode = "NoRIP" if disable_peer_interfaces and disabled_peer else "SplitHorizonPoisonedReverse"
        document["facts"].append({
            "id": "ripng-interface-" + port_id,
            "kind": "network.routing.ripng.interface", "kindVersion": 1,
            "ownerId": port_id, "data": {"metric": 1, "mode": mode}, "references": [],
        })
    return document


def ripng_expectations(*, expect_delivery: bool) -> dict:
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "Pings sent", "operator": ">=", "value": 1},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "pingRxSeq:count", "operator": ">" if expect_delivery else "=", "value": 0},
    ]}
