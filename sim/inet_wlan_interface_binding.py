"""Version-pinned Wi-Fi interface INDEX binding (not a wired NED gate).

INET AdhocHost has logical wlan[0] and an unrelated physical radioIn[]
receive gate. Binding them as an Ethernet/PPP cable would invent a medium.
An engine run and raw evidence are required before claiming radio delivery.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .domain import DocumentError
from .interface_contracts import LogicalContract, Shape

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-adhoc-logical-wlan-interface-v1"
ADHOC_HOST = "inet.node.inet.AdhocHost"
GPSR_ROUTER = "inet.node.gpsr.GpsrRouter"
DSDV_ROUTER = "inet.node.dsdv.DsdvRouter"
MANET_ROUTERS = frozenset({GPSR_ROUTER, DSDV_ROUTER})
INFRASTRUCTURE_STATION = "inet.node.inet.WirelessHost"
ACCESS_POINT = "inet.node.wireless.AccessPoint"
WLAN_MEDIA = "network.wlan"


def resolve_wlan_interface(
    node_type: str, port_binding: Mapping[str, Any],
    node_binding: Mapping[str, Any], inventory: Mapping[str, Any],
) -> str:
    """Map an explicit wlanIndex=0 to native INET wlan0.

    No radio gate, wire, MAC/IP address, or RF connectivity is inferred.
    Model and infrastructure configuration are checked independently.
    """
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", BINDING_ID + " requires pinned INET")
    if node_type not in WLAN_NODE_TYPES:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "no verified logical WLAN index adapter for " + node_type)
    if (not isinstance(port_binding, Mapping)
            or set(port_binding) != {"wlanIndex"}
            or type(port_binding["wlanIndex"]) is not int
            or port_binding["wlanIndex"] != 0):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "first WLAN binding requires an explicit wlanIndex=0")
    count = node_binding.get("parameters", {}).get("numWlanInterfaces")
    if type(count) is not int or count != 1:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "wlan0 requires exactly one source-declared INET WLAN interface")
    if set(node_binding.get("gateSizes", {})) - ({"ethg"} if node_type == ACCESS_POINT else set()):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "WLAN index must not masquerade as an INET physical gate vector")
    return "wlan0"


INFRASTRUCTURE_KIND = "network.wlan.infrastructure"
WLAN_CONTRACT = LogicalContract(
    BINDING_ID, INET_VERSION, WLAN_MEDIA, Shape((("wlanIndex", int),), ("wlanIndex",)),
    ((ADHOC_HOST, None), (GPSR_ROUTER, None), (DSDV_ROUTER, None),
     (INFRASTRUCTURE_STATION, (INFRASTRUCTURE_KIND, 1)),
     (ACCESS_POINT, (INFRASTRUCTURE_KIND, 1))), resolve_wlan_interface,
)
WLAN_NODE_TYPES = frozenset(dict(WLAN_CONTRACT.owners))
