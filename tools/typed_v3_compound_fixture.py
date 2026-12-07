"""Explicit generated NED compounds containing true INET functional modules.

Groups are source-identified graph ownership resources. They are NOT
unverified INET compound types. Boundary gates must be explicitly authored.
"""
from __future__ import annotations

from tools.typed_v3_directed_fixture import SOURCE, SINK
from tools.typed_v3_ppp_fixture import ethernet_ppp_document, ppp_direct_document


def hierarchical_document(*, east_slow: bool = False) -> dict:
    def module(identity: str, kind: str, owner: str, interval: str = "0.5s") -> dict:
        return {
            "id": identity, "kind": "network.module", "parentId": owner,
            "properties": {"binding": {
                "engine": "inet", "nedType": SOURCE if kind == "source" else SINK,
                "gateSizes": {},
                "parameters": ({
                    "packetLength": {"type": "quantity", "value": "100B"},
                    "productionInterval": {"type": "duration", "value": interval},
                } if kind == "source" else {}),
            }},
        }

    def gate(identity: str, owner: str, direction: str) -> dict:
        return {
            "id": identity, "kind": "network.gate", "parentId": owner,
            "properties": {"direction": direction,
                           "binding": {"gate": "out" if direction == "output" else "in"}},
        }

    def link(identity: str, source: str, target: str) -> dict:
        return {"id": identity, "kind": "network.directed-connection",
                "sourceId": source, "targetId": target, "properties": {}}

    return {
        "schemaVersion": 3,
        "id": "v3-ned-compound-slow-east" if east_slow else "v3-ned-compound-two-pods",
        "revision": 0,
        "elements": [
            {"id": "site", "kind": "network.group", "properties": {}},
            {"id": "west-pod", "kind": "network.group", "parentId": "site",
             "properties": {}},
            {"id": "east-pod", "kind": "network.group", "parentId": "site",
             "properties": {}},
            module("west-source", "source", "west-pod", "0.5s"),
            module("west-sink", "sink", "west-pod"),
            module("east-source", "source", "east-pod",
                   "5s" if east_slow else "0.7s"),
            module("east-sink", "sink", "east-pod"),
            gate("west-out", "west-source", "output"),
            gate("west-in", "west-sink", "input"),
            gate("east-out", "east-source", "output"),
            gate("east-in", "east-sink", "input"),
        ],
        "relations": [
            link("west-local-connection", "west-out", "west-in"),
            link("east-local-connection", "east-out", "east-in"),
        ],
        "facts": [],
        "simulation": {"simTimeLimit": "3s", "seed": 17},
        "inetOverrides": {"settings": [], "status": "NO_OVERRIDES"},
    }


def hierarchical_expectations(*, east_slow: bool = False) -> dict:
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "west-source", "scalar": "packets:count",
         "operator": ">=", "value": 3},
        {"moduleId": "west-sink", "scalar": "packets:count",
         "operator": ">=", "value": 3},
        {"moduleId": "east-source", "scalar": "packets:count",
         "operator": "=" if east_slow else ">=",
         "value": 1 if east_slow else 2},
        {"moduleId": "east-sink", "scalar": "packets:count",
         "operator": "=" if east_slow else ">=",
         "value": 1 if east_slow else 2},
    ]}

def hierarchical_physical_document(*, mixed: bool = False) -> dict:
    """Actual INET hosts/routers and explicit PPP/Ethernet cables inside one pod.

    Both group boundaries contain the physical modules; every connection stays
    within the directly owning pod. This fixture never fabricates boundary
    gates or turns a visual grouping into a network interface.
    """
    doc = ethernet_ppp_document() if mixed else ppp_direct_document()
    doc["id"] = "v3-ned-compound-mixed-physical" if mixed else "v3-ned-compound-ppp-physical"
    doc["simulation"]["seed"] = 17
    doc["elements"] = [
        {"id": "site", "kind": "network.group", "properties": {}},
        {"id": "physical-pod", "kind": "network.group",
         "parentId": "site", "properties": {}},
    ] + doc["elements"]
    for element in doc["elements"]:
        if element["kind"] == "network.device":
            element["parentId"] = "physical-pod"
    return doc


def cross_pod_document(*, slow: bool = False) -> dict:
    """Three explicitly scoped NED arcs cross sibling groups via real ports.

    The generated compound gates are source resources, not invented links or
    submodules of any existing INET type. Scope is declared for EACH arc.
    """
    doc = hierarchical_document()
    doc["id"] = "v3-ned-compound-cross-pod-slow" if slow else "v3-ned-compound-cross-pod"
    removed = {"west-sink", "west-in", "east-source", "east-out"}
    doc["elements"] = [element for element in doc["elements"]
                       if element["id"] not in removed]
    if slow:
        for element in doc["elements"]:
            if element["id"] == "west-source":
                element["properties"]["binding"]["parameters"]["productionInterval"] = {
                    "type": "duration", "value": "5s",
                }
    doc["elements"].extend([
        {"id": "west-egress", "kind": "network.gate", "parentId": "west-pod",
         "properties": {"direction": "output", "binding": {"gate": "toEast"}}},
        {"id": "east-ingress", "kind": "network.gate", "parentId": "east-pod",
         "properties": {"direction": "input", "binding": {"gate": "fromWest"}}},
    ])
    doc["relations"] = [
        {"id": "source-west-egress", "kind": "network.directed-connection",
         "sourceId": "west-out", "targetId": "west-egress",
         "properties": {"scopeGroupId": "west-pod"}},
        {"id": "west-east-bridge", "kind": "network.directed-connection",
         "sourceId": "west-egress", "targetId": "east-ingress",
         "properties": {"scopeGroupId": "site"}},
        {"id": "east-ingress-sink", "kind": "network.directed-connection",
         "sourceId": "east-ingress", "targetId": "east-in",
         "properties": {"scopeGroupId": "east-pod"}},
    ]
    return doc


def cross_pod_expectations(*, slow: bool = False) -> dict:
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "west-source", "scalar": "packets:count",
         "operator": "=" if slow else ">=", "value": 1 if slow else 3},
        {"moduleId": "east-sink", "scalar": "packets:count",
         "operator": "=" if slow else ">=", "value": 1 if slow else 3},
    ]}


def cross_pod_physical_document(*, mixed: bool = False,
                                missing_route: bool = False) -> dict:
    """Three source-authored PPP cables cross real inout NED group gates.

    The single routed physical path has exactly one authored Cable
    datarate/delay on its site-scope segment. The two inner NED arcs are
    channel-less passthroughs, not additional physical transmissions. A mixed case exercises Ethernet inside
    west-pod and PPP across west/east. The negative control removes one
    independently authored L3 route without altering physical connectivity.
    """
    if missing_route and not mixed:
        raise ValueError("the missing-route control requires the mixed router")
    doc = (ethernet_ppp_document(missing_route=missing_route) if mixed
           else ppp_direct_document())
    suffix = "mixed-missing-route" if missing_route else ("mixed" if mixed else "ppp")
    doc["id"] = "v3-ned-physical-cross-pod-" + suffix
    doc["simulation"]["seed"] = 17
    doc["elements"] = [
        {"id": "site", "kind": "network.group", "properties": {}},
        {"id": "west-pod", "kind": "network.group", "parentId": "site",
         "properties": {}},
        {"id": "east-pod", "kind": "network.group", "parentId": "site",
         "properties": {}},
    ] + doc["elements"]
    for element in doc["elements"]:
        if element["kind"] == "network.device":
            element["parentId"] = ("site" if element["id"] == "ip-config"
                                   else "east-pod" if element["id"] == "host-b"
                                   else "west-pod")
    doc["elements"].extend([
        {"id": "west-ppp-boundary", "kind": "network.gate",
         "parentId": "west-pod", "properties": {
             "direction": "inout",
             "binding": {"gate": "outsidePpp", "mediaKind": "network.ppp"},
         }},
        {"id": "east-ppp-boundary", "kind": "network.gate",
         "parentId": "east-pod", "properties": {
             "direction": "inout",
             "binding": {"gate": "insidePpp", "mediaKind": "network.ppp"},
         }},
    ])
    original = next(relation for relation in doc["relations"]
                    if relation["id"] == "ppp-cable")
    doc["relations"] = [
        relation for relation in doc["relations"] if relation["id"] != "ppp-cable"
    ]
    import copy
    doc["relations"].extend([
        {"id": "west-ppp-cable", "kind": "network.physical-link",
         "sourceId": original["sourceId"], "targetId": "west-ppp-boundary",
         "properties": {"scopeGroupId": "west-pod"}},
        {"id": "cross-pod-ppp-cable", "kind": "network.physical-link",
         "sourceId": "west-ppp-boundary", "targetId": "east-ppp-boundary",
         "properties": {**copy.deepcopy(original["properties"]),
                        "scopeGroupId": "site"}},
        {"id": "east-ppp-cable", "kind": "network.physical-link",
         "sourceId": "east-ppp-boundary", "targetId": original["targetId"],
         "properties": {"scopeGroupId": "east-pod"}},
    ])
    return doc


def cross_pod_ethernet_document(*, missing_route: bool = False) -> dict:
    """Cross-group real Ethernet between host and router; PPP stays local.

    This exercises the *other* verified physical media family, through three
    explicitly authored site-scope Eth100M transmission channel, two
    channel-less NED through arcs and two inout gates.
    """
    import copy
    doc = ethernet_ppp_document(missing_route=missing_route)
    doc["id"] = ("v3-ned-physical-cross-ethernet-missing-route" if missing_route
                 else "v3-ned-physical-cross-ethernet")
    doc["simulation"]["seed"] = 17
    doc["elements"] = [
        {"id": "site", "kind": "network.group", "properties": {}},
        {"id": "west-pod", "kind": "network.group", "parentId": "site",
         "properties": {}},
        {"id": "east-pod", "kind": "network.group", "parentId": "site",
         "properties": {}},
    ] + doc["elements"]
    for element in doc["elements"]:
        if element["kind"] == "network.device":
            element["parentId"] = ("site" if element["id"] == "ip-config"
                                   else "east-pod" if element["id"] == "host-a"
                                   else "west-pod")
    doc["elements"].extend([
        {"id": "east-eth-boundary", "kind": "network.gate",
         "parentId": "east-pod", "properties": {
             "direction": "inout",
             "binding": {"gate": "outsideEth", "mediaKind": "network.ethernet"},
         }},
        {"id": "west-eth-boundary", "kind": "network.gate",
         "parentId": "west-pod", "properties": {
             "direction": "inout",
             "binding": {"gate": "insideEth", "mediaKind": "network.ethernet"},
         }},
    ])
    original = next(relation for relation in doc["relations"]
                    if relation["id"] == "ethernet-cable")
    doc["relations"] = [
        relation for relation in doc["relations"] if relation["id"] != "ethernet-cable"
    ]
    doc["relations"].extend([
        {"id": "east-eth-cable", "kind": "network.physical-link",
         "sourceId": original["sourceId"], "targetId": "east-eth-boundary",
         "properties": {"scopeGroupId": "east-pod"}},
        {"id": "cross-pod-eth-cable", "kind": "network.physical-link",
         "sourceId": "east-eth-boundary", "targetId": "west-eth-boundary",
         "properties": {**copy.deepcopy(original["properties"]),
                        "scopeGroupId": "site"}},
        {"id": "west-eth-cable", "kind": "network.physical-link",
         "sourceId": "west-eth-boundary", "targetId": original["targetId"],
         "properties": {"scopeGroupId": "west-pod"}},
    ])
    return doc
