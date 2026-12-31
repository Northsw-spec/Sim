"""Typed IPv4 SCTP echo associations using the native INET client and server.

INET owns association establishment, streams, sequencing and retransmission.
The adapter configures independent client/server pairs and their native SCTP modules.
"""
from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Address
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership
from .ned_source_classification import get_generic_model_contract

BINDING_ID = "inet-4.7.0-sctp-echo-v1"
CLIENT = "network.traffic.sctp-association"
SERVER = "network.service.sctp-echo"
KINDS = frozenset({CLIENT + "@1", SERVER + "@1"})
HOST = "inet.node.inet.StandardHost"
TRANSPORT = "inet.node.base.TransportLayerNodeBase"
APPLICATION = "inet.node.base.ApplicationLayerNodeBase"
SCTP = "inet.transportlayer.sctp.Sctp"
CLIENT_APP = "inet.applications.sctpapp.SctpClient"
SERVER_APP = "inet.applications.sctpapp.SctpServer"
SOURCE_HASHES = {
    HOST: "25b0ac998ee06b1e3c11bc3fcb611b94e04df7250b888df473837f42bfcf9112",
    TRANSPORT: "45856da1465f6e5b6a1757bf83a285d0402dffb16f4a0fe2e87e0b8f33856244",
    APPLICATION: "7ba10fd2ff3659396a141489e8cbb13596cbbc351a6779e66f7e76c441dcbda4",
    SCTP: "cd4f04e4b588de70667b136b30e37bc6542052dd14a31f5748b40a6d83389c2a",
    CLIENT_APP: "0851ecb8eea9d0e11b03d036450772699728368f9e8acf8de92a1650c2655b83",
    SERVER_APP: "58f31759796bee633424978cdf2761adda04c76cabdf3754474c6b56c71b4b4a",
}


def _require(ok: bool, message: str, code: str = "UNSUPPORTED_SCTP_PROFILE") -> None:
    if not ok:
        raise DocumentError(code, message)


def _source_contract(inventory: Mapping[str, Any]) -> None:
    declarations = {row["type"]: row for row in inventory["declarations"]}
    for name, digest in SOURCE_HASHES.items():
        _require(declarations.get(name, {}).get("sourceSha256") == digest,
                 "Pinned SCTP source changed: " + name, "MODEL_SOURCE_DRIFT")
    models = {name: get_generic_model_contract(name, inventory, source_index=declarations)
              for name in SOURCE_HASHES}
    for model, slot, kind, condition, size in (
        (TRANSPORT, "sctp", "ISctp", "hasSctp", None),
        (APPLICATION, "app", "IApp", None, "numApps"),
    ):
        matches = [s for s in models[model]["direct"]["submodules"] if s["name"] == slot]
        _require(len(matches) == 1 and matches[0]["likeType"] == kind
                 and matches[0]["condition"] == condition
                 and matches[0]["vectorSizeExpression"] == size,
                 "Pinned SCTP submodule changed: " + slot, "MODEL_SOURCE_DRIFT")
    parameters = (
        (HOST, "hasSctp", "bool", "false"), (HOST, "numApps", "int", "0"),
        (CLIENT_APP, "connectAddress", "string", None),
        (CLIENT_APP, "connectPort", "int", None), (CLIENT_APP, "startTime", "double", "1s"),
        (CLIENT_APP, "numRequestsPerSession", "int", "1"),
        (CLIENT_APP, "numPacketsToReceive", "int", "0"),
        (CLIENT_APP, "requestLength", "int", "1452"), (CLIENT_APP, "waitToClose", "double", "0s"),
        (CLIENT_APP, "outboundStreams", "int", "1"), (CLIENT_APP, "inboundStreams", "int", "17"),
        (CLIENT_APP, "ordered", "bool", "true"), (SERVER_APP, "localPort", "int", "0"),
        (SERVER_APP, "echo", "bool", "false"), (SERVER_APP, "outboundStreams", "int", "1"),
        (SERVER_APP, "inboundStreams", "int", "17"),
    )
    for model, name, kind, default in parameters:
        p = models[model]["effective"]["parameters"].get(name, {})
        _require(p.get("type") == kind and p.get("declaredValue") == default,
                 "Pinned SCTP parameter changed: " + name, "MODEL_SOURCE_DRIFT")


def _profile(document: Mapping[str, Any], plan: EngineIR, inventory: Mapping[str, Any]) -> None:
    _require(inventory.get("inet", {}).get("version") == "4.7.0" and not plan.native_root,
             "SCTP requires the pinned INET graph model")
    _source_contract(inventory)
    facts = document["facts"]
    clients = [f for f in facts if (f["kind"], f["kindVersion"]) == (CLIENT, 1)]
    servers = [f for f in facts if (f["kind"], f["kindVersion"]) == (SERVER, 1)]
    _require(bool(clients) and len(clients) == len(servers),
             "SCTP requires one client per echo server")
    by_server = {f["ownerId"]: f for f in servers}
    client_hosts = {f["ownerId"] for f in clients}
    _require(len(by_server) == len(servers) and len(client_hosts) == len(clients)
             and not (client_hosts & set(by_server)), "SCTP endpoints must have distinct hosts")
    elements = {e["id"]: e for e in document["elements"]}
    addresses: dict[str, list[str]] = {}
    for fact in facts:
        if (fact["kind"], fact["kindVersion"]) == ("network.ipv4.address", 1):
            port = elements.get(fact["ownerId"], {})
            if port.get("properties", {}).get("adminState") == "up":
                addresses.setdefault(port.get("parentId"), []).append(fact["data"]["address"])
    for host in sorted(client_hosts | set(by_server)):
        assert_no_raw_application_ownership(
            host, plan, required_ned_type=HOST, binding_label="typed SCTP")
        node = next(n for n in plan.nodes if n.identity == host)
        _require(not any(k.casefold() == "hassctp" or k.casefold().startswith("sctp.")
                         for k in node.parameters), "Raw NED settings conflict with SCTP",
                 "DUPLICATE_SEMANTIC_AUTHORITY")
        _require(not any((s.path.casefold().rsplit(".", 1)[-1] == "hassctp"
                          or s.path.casefold().startswith("sctp.")
                          or ".sctp." in s.path.casefold())
                         and (s.scope != "module" or s.module_id == host) for s in plan.settings),
                 "Raw INI settings conflict with SCTP", "DUPLICATE_SEMANTIC_AUTHORITY")
    used_servers = set()
    for client in clients:
        _require(bool(addresses.get(client["ownerId"])), "SCTP client needs an active IPv4 address")
        targets = [r["targetId"] for r in client["references"] if r["role"] == "destination"]
        _require(len(targets) == 1 and targets[0] in by_server and targets[0] not in used_servers,
                 "Each SCTP client must reference its own echo server")
        target = targets[0]
        used_servers.add(target)
        c, s = client["data"], by_server[target]["data"]
        _require(set(c) == {"destinationAddress", "destinationPort", "streams", "messageCount",
                            "messageBytes", "ordered", "startTime"}
                 and set(s) in ({"listenPort", "streams"}, {"listenPort", "streams", "echo"}),
                 "Invalid SCTP fields")
        for data, key, limit in ((c, "destinationPort", 65535), (s, "listenPort", 65535),
                                 (c, "streams", 16), (s, "streams", 16),
                                 (c, "messageCount", 64), (c, "messageBytes", 1200)):
            _require(type(data[key]) is int and 1 <= data[key] <= limit, "Invalid SCTP " + key)
        _require(type(c["ordered"]) is bool and type(s.get("echo", True)) is bool
                 and c["streams"] == s["streams"]
                 and c["destinationPort"] == s["listenPort"], "SCTP stream or port mismatch")
        try:
            address = str(IPv4Address(c["destinationAddress"]))
        except ValueError as error:
            raise DocumentError("INVALID_FACT_VALUE", "Invalid SCTP destination IPv4") from error
        _require(address == c["destinationAddress"] and addresses.get(target, []).count(address) == 1,
                 "SCTP destination must be an active IPv4 address of the server")
        _require(0 <= duration_seconds(c["startTime"]) < duration_seconds(plan.time_limit),
                 "SCTP start time must be inside the simulation", "INVALID_DURATION")
    _require(used_servers == set(by_server), "Every SCTP server must have a client")



def source_sctp_apps(document: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    apps = {}
    for fact in document["facts"]:
        kind, data = fact["kind"], fact["data"]
        if fact["kindVersion"] != 1 or kind not in {CLIENT, SERVER}:
            continue
        streams = data["streams"]
        if kind == SERVER:
            fields = {"typename": "SctpServer", "localPort": data["listenPort"],
                      "echo": data.get("echo", True),
                      "inboundStreams": streams, "outboundStreams": streams}
        else:
            fields = {"typename": "SctpClient", "connectAddress": data["destinationAddress"],
                      "connectPort": data["destinationPort"], "inboundStreams": streams,
                      "outboundStreams": streams, "numRequestsPerSession": data["messageCount"],
                      "numPacketsToReceive": data["messageCount"], "requestLength": data["messageBytes"],
                      "ordered": data["ordered"], "startTime": {"type": "duration", "value": data["startTime"]},
                      "waitToClose": {"type": "duration", "value": "1s"}}
        apps[fact["ownerId"]] = [fields]
    return apps


def source_sctp_settings(document: Mapping[str, Any], plan: EngineIR,
                         inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    _profile(document, plan, inventory)
    settings = []
    for host, apps in sorted(source_sctp_apps(document).items()):
        settings.extend((EngineSetting("module", "hasSctp", True, module_id=host),
                         EngineSetting("module", "numApps", 1, module_id=host)))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in apps[0].items())
    return tuple(settings)


def project_v3_sctp_to_ir(document: dict[str, Any], plan: EngineIR,
                          inventory: Mapping[str, Any]) -> EngineIR:
    _profile(document, plan, inventory)
    settings = []
    for host, apps in sorted(source_sctp_apps(document).items()):
        settings.extend((EngineSetting("module", "hasSctp", True, module_id=host),
                         EngineSetting("module", "numApps", 1, module_id=host)))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in apps[0].items())
    return replace(plan, settings=plan.settings + tuple(settings))
