"""Resolve explicit NED model bindings from canonical NetworkDocument v3.

The engine runner, UI service and extension selector must see exactly the
same pinned NED types. No guesswork from user-facing device names or protocol.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .domain import DocumentError


# Explicit source code sets. No user-defined build files or paths.
PRODUCT_EXTENSION_SOURCES = {
    "SimLiveScheduler": ("SimLiveScheduler",),
    "SimStpObserver": ("StpResultRecorder",),
    "SimCheckedDhcp": ("CheckedDhcpServer", "Rfc2131DhcpClient"),
    "SimDhcpv6": ("SimDhcpv6Information", "SimDhcpv6IaNa"),
    "SimDns": ("SimDns",),
    "SimNtp": ("SimNtp",),
    "SimSnmp": ("SimSnmp",),
    "SimSyslog": ("SimSyslog",),
    "SimTftp": ("SimTftp",),
    "SimStun": ("SimStun",),
    "SimHttp": ("SimHttp",),
    "SimTelnet": ("SimTelnet",),
    "SimLdap": ("SimLdap",),
    "SimFtp": ("SimFtp",),
    "SimCoap": ("SimCoap",),
    "SimModbus": ("SimModbus",),
    "SimMqtt": ("SimMqtt",),
    "SimSmtp": ("SimSmtp",),
    "SimSip": ("SimSip",),
    "SimRtp": ("SimRtp",),
    "SimMdns": ("SimMdns",),
    "SimLlmnr": ("SimLlmnr",),
    "SimSsdp": ("SimSsdp",),
    "SimBfd": ("SimBfd",),
}

# Compound and inherited ND NED declarations share the IA_NA native source.
EXTRA_NEDS = {"SimDhcpv6": ("SimIpv6NetworkLayer", "SimIpv6NeighbourDiscovery")}


def model_types_for_document(document: Mapping[str, Any]) -> set[str]:
    if type(document.get("schemaVersion")) is not int or document["schemaVersion"] != 3:
        raise DocumentError(
            "UNSUPPORTED_SCHEMA",
            "NED model resolution accepts NetworkDocument schemaVersion 3 only",
            "$.schemaVersion",
        )
    types = {
        entity["properties"]["binding"]["nedType"]
        for entity in document["elements"]
        if entity["kind"] in {"network.device", "network.module"} and "binding" in entity["properties"]
    }
    types.update(
        relation["properties"]["channelType"]
        for relation in document.get("relations", ())
        if relation.get("properties", {}).get("channelType")
    )
    root = document.get("simulation", {}).get("nativeRoot")
    if isinstance(root, Mapping) and root.get("nedType"):
        types.add(root["nedType"])
    return types


def executable_ned_types_for_document(document: Mapping[str, Any]) -> set[str]:
    """Resolve both graph nodes and source-owned compiled application classes.

    Pure source facts can invoke an INET app without adding a fake physical
    graph device. The native runner and app service must select exactly the
    same product extensions from the same trusted versioned binding registry.
    """
    required = model_types_for_document(document)
    if document.get("schemaVersion") == 3:
        from .binding_registry import GRAPH_BINDINGS
        authored = {
            fact["kind"] + "@" + str(fact["kindVersion"])
            for fact in document["facts"]
        }
        root = document.get("simulation", {}).get("nativeRoot") or {}
        root_claims = {
            app["kind"] + "@" + str(app["kindVersion"])
            for app in root.get("applications", ())
        }
        graph_types = {
            entity.get("properties", {}).get("binding", {}).get("nedType")
            for entity in document.get("elements", ())
            if entity["kind"] in {"network.device", "network.module"}
        }
        for binding in GRAPH_BINDINGS:
            if (binding.kinds & authored or binding.native_root_app_kinds & root_claims
                    or binding.activation_node_types & graph_types):
                required.update(binding.product_types)
    return required
