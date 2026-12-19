"""Typed SCTP associations and echo via INET's native IPv4 transport stack."""
from __future__ import annotations

import ipaddress
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership

BINDING_ID = "inet-4.7.0-sctp-association-echo-v1"
CLIENT = "network.traffic.sctp-association@1"
SERVER = "network.service.sctp-echo@1"
KINDS = frozenset({CLIENT, SERVER})
HOST = "inet.node.inet.StandardHost"
DEPENDENCIES = {
    "inet.applications.sctpapp.SctpClient": "applications/sctpapp/SctpClient.ned",
    "inet.applications.sctpapp.SctpServer": "applications/sctpapp/SctpServer.ned",
    "inet.transportlayer.sctp.Sctp": "transportlayer/sctp/Sctp.ned",
    "inet.node.base.TransportLayerNodeBase": "node/base/TransportLayerNodeBase.ned",
}


def _key(fact):
    return fact["kind"] + "@" + str(fact["kindVersion"])


def source_sctp_nodes(document):
    return {f["ownerId"]: {"hasSctp": True} for f in document["facts"] if _key(f) in KINDS}


def source_sctp_apps(document):
    """Derive expected app slots from source facts independently of the IR writer."""
    result = {}
    for fact in document["facts"]:
        kind = _key(fact)
        if kind not in KINDS:
            continue
        data = fact["data"]
        fields = {"inboundStreams": data["streams"], "outboundStreams": data["streams"]}
        if kind == SERVER:
            fields.update(typename="SctpServer", localPort=data["listenPort"], echo=True)
        else:
            fields.update(typename="SctpClient", connectAddress=data["destinationAddress"],
                          connectPort=data["destinationPort"], requestLength=data["messageBytes"],
                          numRequestsPerSession=data["messageCount"], numPacketsToReceive=data["messageCount"],
                          ordered=data["ordered"], startTime={"type": "duration", "value": data["startTime"]},
                          waitToClose={"type": "duration", "value": "1s"})
        result.setdefault(fact["ownerId"], []).append(fields)
    return result


def project_v3_sctp(document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any]) -> EngineIR:
    endpoints = [fact for fact in document["facts"] if _key(fact) in KINDS]
    if not endpoints:
        return plan
    declarations = {row["type"]: row.get("source") for row in inventory["declarations"]}
    if inventory.get("inet", {}).get("version") != "4.7.0" or any(
            declarations.get(name) != "src/inet/" + path for name, path in DEPENDENCIES.items()):
        raise DocumentError("MISSING_BINDING", "SCTP requires the INET 4.7.0 transport and endpoint applications")

    ports = {e["id"]: e for e in document["elements"] if e["kind"] == "network.interface"}
    addresses = {}
    for fact in document["facts"]:
        if _key(fact) == "network.ipv4.address@1":
            port = ports.get(fact["ownerId"])
            if port and port["properties"].get("adminState") == "up":
                addresses.setdefault(port["parentId"], []).append(fact["data"]["address"])

    owners = {}
    servers = {}
    nodes = {node.identity: node for node in plan.nodes}
    for fact in endpoints:
        host = fact["ownerId"]
        if host in owners:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "one SCTP application per endpoint is supported")
        assert_no_raw_application_ownership(host, plan, required_ned_type=HOST, binding_label="SCTP @1")
        if "hasSctp" in nodes[host].parameters:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "typed SCTP owns StandardHost.hasSctp")
        if len(addresses.get(host, [])) != 1:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "SCTP needs one active IPv4 address per host")
        address = ipaddress.IPv4Address(addresses[host][0])
        if address.is_multicast or address.is_loopback or address.is_unspecified or address.is_reserved:
            raise DocumentError("INVALID_FACT_VALUE", "SCTP endpoints require unicast addresses")
        owners[host] = fact
        if _key(fact) == SERVER:
            servers[host] = fact["data"]

    if any(setting.path.casefold().split(".")[-1] == "hassctp"
           and (setting.scope != "module" or setting.module_id in owners) for setting in plan.settings):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "raw transport switch conflicts with typed SCTP")

    used = set()
    settings = list(plan.settings)
    for host in sorted(owners):
        fact = owners[host]
        data = fact["data"]
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))

        def app(field, value):
            settings.append(EngineSetting("module", "app[0]." + field, value, module_id=host))

        app("inboundStreams", data["streams"])
        app("outboundStreams", data["streams"])
        if host in servers:
            app("typename", "SctpServer")
            app("localPort", data["listenPort"])
            app("echo", True)
            continue
        targets = [ref["targetId"] for ref in fact["references"] if ref["role"] == "destination"]
        if len(targets) != 1 or targets[0] not in servers:
            raise DocumentError("INVALID_FACT_REFERENCE", "SCTP destination must own the echo listener")
        target = targets[0]
        if (addresses[host] == addresses[target] or data["destinationAddress"] != addresses[target][0]
                or data["destinationPort"] != servers[target]["listenPort"]
                or data["streams"] != servers[target]["streams"]):
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "SCTP address, port and stream count must match the peer")
        if not 0 < duration_seconds(data["startTime"]) < duration_seconds(plan.time_limit):
            raise DocumentError("INVALID_DURATION", "SCTP association must start after initialization and before stop")
        used.add(target)
        app("typename", "SctpClient")
        app("connectAddress", data["destinationAddress"])
        app("connectPort", data["destinationPort"])
        app("requestLength", data["messageBytes"])
        app("numRequestsPerSession", data["messageCount"])
        app("numPacketsToReceive", data["messageCount"])
        app("ordered", data["ordered"])
        app("startTime", {"type": "duration", "value": data["startTime"]})
        # INET's zero waitToClose shuts down immediately after sending.
        # With a positive receive count the client closes on the final echo.
        app("waitToClose", {"type": "duration", "value": "1s"})
    if used != set(servers):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "each SCTP echo listener needs a client")
    updated = tuple(replace(node, parameters={**node.parameters, "hasSctp": True})
                    if node.identity in owners else node for node in plan.nodes)
    return replace(plan, nodes=updated, settings=tuple(settings))
