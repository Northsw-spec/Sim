"""Bounded IPv4 UDP multicast applications using INET's native sockets and IGMP."""
from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Address
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership

BINDING_ID = "inet-4.7.0-udp-multicast-apps-v1"
SOURCE = "network.traffic.udp-multicast"
SINK = "network.service.udp-multicast"
KINDS = frozenset({SOURCE + "@1", SINK + "@1"})
HOST = "inet.node.inet.StandardHost"
MEMBERSHIP = "network.ipv4.igmp-membership"


def _require(ok: bool, message: str, code: str = "INVALID_UDP_MULTICAST_PROFILE") -> None:
    if not ok:
        raise DocumentError(code, message)


def _group(value: str) -> str:
    try:
        ip = IPv4Address(value)
    except (ValueError, TypeError) as error:
        raise DocumentError("INVALID_FACT_VALUE", "Invalid IPv4 multicast group") from error
    _require(str(ip) == value and ip.is_multicast and ip.packed[:3] != bytes((224, 0, 0)),
             "UDP multicast requires a canonical group outside 224.0.0.0/24")
    return str(ip)


def _profiles(document: Mapping[str, Any], plan: EngineIR,
              inventory: Mapping[str, Any]) -> list[tuple[Mapping[str, Any], str, str]]:
    facts = [f for f in document["facts"] if f["kind"] in {SOURCE, SINK}
             and f["kindVersion"] == 1]
    if not facts:
        return []
    _require(inventory.get("inet", {}).get("version") == "4.7.0" and not plan.native_root,
             "UDP multicast requires the pinned INET graph model")
    elements = {e["id"]: e for e in document["elements"]}
    interfaces_by_parent: dict[str, list[Mapping[str, Any]]] = {}
    for element in elements.values():
        if element["kind"] == "network.interface":
            interfaces_by_parent.setdefault(element.get("parentId"), []).append(element)
    addressed = {f["ownerId"] for f in document["facts"]
                 if f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1}
    memberships: dict[str, list[str]] = {}
    for fact in document["facts"]:
        if fact["kind"] == MEMBERSHIP and fact["kindVersion"] == 1:
            memberships.setdefault(fact["ownerId"], []).append(_group(fact["data"]["group"]))
    owners, sinks, sources, result = set(), set(), set(), []
    for fact in sorted(facts, key=lambda f: f["id"]):
        owner, data = fact["ownerId"], fact["data"]
        assert_no_raw_application_ownership(owner, plan, required_ned_type=HOST,
                                            binding_label="UDP multicast @1")
        _require(owner not in owners, "Only one multicast application per host is supported",
                 "DUPLICATE_SEMANTIC_AUTHORITY")
        owners.add(owner)
        ports = interfaces_by_parent.get(owner, [])
        refs = fact["references"]
        _require(len(ports) == 1 and len(refs) == 1 and refs[0]["role"] == "interface"
                 and refs[0]["targetId"] == ports[0]["id"],
                 "UDP multicast requires one explicitly referenced host interface")
        port = ports[0]
        props = port["properties"]
        binding = props.get("binding", {})
        index = binding.get("index")
        _require(port["id"] in addressed and props.get("mediaKind") == "network.ethernet"
                 and props.get("adminState") == "up" and binding.get("gate") == "ethg"
                 and type(index) is int and index == 0,
                 "UDP multicast requires an addressed active eth0 interface")
        if fact["kind"] == SINK:
            _require(set(data) == {"listenPort"} and type(data["listenPort"]) is int
                     and 1 <= data["listenPort"] <= 65535, "Invalid multicast listener port")
            groups = memberships.get(port["id"], [])
            _require(len(groups) == 1, "Multicast listener requires exactly one IGMP membership")
            sinks.add((groups[0], data["listenPort"]))
        else:
            _require(set(data) == {"destinationAddress", "destinationPort", "messageBytes",
                                   "sendInterval", "startTime", "stopTime", "timeToLive"},
                     "Invalid multicast sender fields")
            group = _group(data["destinationAddress"])
            _require(type(data["destinationPort"]) is int and 1 <= data["destinationPort"] <= 65535
                     and type(data["messageBytes"]) is int and 1 <= data["messageBytes"] <= 1200
                     and type(data["timeToLive"]) is int and 2 <= data["timeToLive"] <= 255,
                     "Invalid multicast port, size or TTL")
            start, stop, interval = (duration_seconds(data[name])
                                     for name in ("startTime", "stopTime", "sendInterval"))
            _require(0 <= start < stop <= duration_seconds(plan.time_limit) and interval > 0,
                     "Multicast sender requires a positive interval and bounded send window",
                     "INVALID_DURATION")
            sources.add((group, data["destinationPort"]))
        result.append((fact, port["id"], "eth" + str(index)))
    _require(bool(sources) and bool(sinks) and sources == sinks,
             "Every multicast stream and listener must have a matching group and UDP port",
             "NOT_SEMANTICALLY_BOUND")
    return result


def source_udp_multicast_apps(document: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Independently project the exact authored fields onto one INET app per host."""
    apps = {}
    ports = {e["id"]: e for e in document["elements"] if e["kind"] == "network.interface"}
    for fact in document["facts"]:
        if fact["kind"] not in {SOURCE, SINK} or fact["kindVersion"] != 1:
            continue
        data = fact["data"]
        refs = [r["targetId"] for r in fact["references"] if r["role"] == "interface"]
        if len(refs) != 1 or refs[0] not in ports:
            raise DocumentError("INVALID_FACT_REFERENCE", "Multicast requires one host interface")
        interface = "eth" + str(ports[refs[0]]["properties"]["binding"]["index"])
        if fact["kind"] == SINK:
            fields = {"typename": "UdpSink", "localPort": data["listenPort"]}
        else:
            fields = {
                "typename": "UdpBasicApp", "destAddresses": data["destinationAddress"],
                "destPort": data["destinationPort"], "multicastInterface": interface,
                "timeToLive": data["timeToLive"],
                "messageLength": {"type": "quantity", "value": str(data["messageBytes"]) + "B"},
                **{name: {"type": "duration", "value": data[name]}
                   for name in ("sendInterval", "startTime", "stopTime")},
            }
        apps[fact["ownerId"]] = [fields]
    return apps


def project_v3_udp_multicast(document: dict[str, Any], plan: EngineIR,
                             inventory: Mapping[str, Any]) -> EngineIR:
    settings = []
    for fact, _port, interface in _profiles(document, plan, inventory):
        owner, data = fact["ownerId"], fact["data"]
        if fact["kind"] == SINK:
            values = [("typename", "UdpSink"), ("localPort", data["listenPort"])]
        else:
            values = [
                ("typename", "UdpBasicApp"), ("destAddresses", data["destinationAddress"]),
                ("destPort", data["destinationPort"]), ("multicastInterface", interface),
                ("timeToLive", data["timeToLive"]),
                ("messageLength", {"type": "quantity", "value": str(data["messageBytes"]) + "B"}),
                *((name, {"type": "duration", "value": data[name]})
                  for name in ("sendInterval", "startTime", "stopTime")),
            ]
        settings.append(EngineSetting("module", "numApps", 1, module_id=owner))
        settings.extend(EngineSetting("module", "app[0]." + name, value, module_id=owner)
                        for name, value in values)
    return replace(plan, settings=plan.settings + tuple(settings))
