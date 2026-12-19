"""Bounded, typed eBGPv4 configuration for pinned INET 4.7.0.

INET owns the BGP state machine, TCP sessions, route selection and simulated
time. This adapter only projects an explicitly reciprocal pair of routers,
their typed IPv4 interfaces, and one explicitly advertised connected prefix
per router into INET's documented BGPConfig XML and module parameters.
"""
from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from dataclasses import replace
from decimal import Decimal
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-bgpv4-direct-ebgp-pair-v1"
KIND = "network.routing.bgpv4.instance"
VERSION = 1
FACT = KIND + "@" + str(VERSION)
KINDS = frozenset({FACT})
IPV4_KIND = "network.ipv4.address@1"
IPV4_STATIC_ROUTE_KIND = "network.ipv4.static-route@1"
ROUTER = "inet.node.inet.Router"
MAX_ASN = 2**31 - 1  # INET 4.7.0's BgpConfigReader parses AS IDs with atoi().


def _key(fact: Mapping[str, Any]) -> str:
    return fact["kind"] + "@" + str(fact["kindVersion"])


def _facts(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [fact for fact in document["facts"] if _key(fact) == FACT]


def _references(fact: Mapping[str, Any], role: str) -> list[str]:
    return [ref["targetId"] for ref in fact["references"] if ref["role"] == role]


def _address(document: Mapping[str, Any], interface_id: str) -> tuple[ipaddress.IPv4Address, int]:
    rows = [fact for fact in document["facts"]
            if _key(fact) == IPV4_KIND and fact["ownerId"] == interface_id]
    if len(rows) != 1:
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "BGP peer and advertised interfaces require exactly one typed IPv4 address",
        )
    data = rows[0]["data"]
    try:
        return ipaddress.IPv4Address(data["address"]), data["prefixLength"]
    except (TypeError, ValueError) as error:
        raise DocumentError("INVALID_FACT_VALUE", "BGP interface IPv4 source is invalid") from error


def _seconds(value: Any, name: str) -> Decimal:
    try:
        return duration_seconds(value)
    except (TypeError, ValueError) as error:
        raise DocumentError("INVALID_FACT_VALUE", "BGP " + name + " is not a valid duration") from error


def _model(document: Mapping[str, Any], plan: EngineIR) -> list[dict[str, Any]]:
    """Validate the first adapter version's explicit two-router profile."""
    facts = sorted(_facts(document), key=lambda fact: fact["ownerId"])
    if len(facts) != 2 or facts[0]["ownerId"] == facts[1]["ownerId"]:
        raise DocumentError(
            "UNSUPPORTED_BGP_PROFILE",
            "BGPv4 @1 supports exactly two distinct, reciprocally configured routers",
        )
    nodes = {node.identity: node for node in plan.nodes}
    elements = {item["id"]: item for item in document["elements"]}
    by_owner = {fact["ownerId"]: fact for fact in facts}
    if len(by_owner) != len(facts):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "BGP instance is duplicated on a router")
    router_ids = set(by_owner)
    if {node.identity for node in plan.nodes if node.ned_type == ROUTER} != router_ids:
        raise DocumentError(
            "UNSUPPORTED_BGP_PROFILE",
            "BGPv4 @1 requires exactly the two typed Router modules in its direct eBGP pair",
        )
    if any(_key(fact) == IPV4_STATIC_ROUTE_KIND and fact["ownerId"] in router_ids
           for fact in document["facts"]):
        raise DocumentError(
            "UNSUPPORTED_BGP_COMPOSITION",
            "BGPv4 @1 does not combine with router-owned static routes",
        )

    normalized: list[dict[str, Any]] = []
    for fact in facts:
        owner = fact["ownerId"]
        node = nodes.get(owner)
        if node is None or node.ned_type != ROUTER:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "BGP instance owner must be inet Router")
        if any(name.casefold() == "hasbgp" for name in node.parameters):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "typed BGP owns Router.hasBgp")
        peer_routers = _references(fact, "peer-router")
        local_interfaces = _references(fact, "peering-interface")
        peer_interfaces = _references(fact, "peer-interface")
        if (len(peer_routers) != 1 or len(local_interfaces) != 1 or len(peer_interfaces) != 1
                or peer_routers[0] == owner or peer_routers[0] not in by_owner):
            raise DocumentError("INVALID_BGP_BINDING", "BGP pair needs explicit local and peer endpoints")
        local_interface, peer_interface = local_interfaces[0], peer_interfaces[0]
        local_port, remote_port = elements.get(local_interface), elements.get(peer_interface)
        peer_owner = peer_routers[0]
        if (local_port is None or remote_port is None
                or local_port.get("kind") != "network.interface"
                or remote_port.get("kind") != "network.interface"
                or local_port.get("parentId") != owner
                or remote_port.get("parentId") != peer_owner
                or local_port["properties"].get("mediaKind") != "network.ethernet"
                or remote_port["properties"].get("mediaKind") != "network.ethernet"
                or local_port["properties"].get("adminState") != "up"
                or remote_port["properties"].get("adminState") != "up"):
            raise DocumentError(
                "INVALID_BGP_BINDING",
                "BGP peer references must name active Ethernet interfaces on the explicit routers",
            )
        local_binding = local_port["properties"].get("binding")
        remote_binding = remote_port["properties"].get("binding")
        if (not isinstance(local_binding, Mapping) or local_binding.get("gate") != "ethg"
                or type(local_binding.get("index")) is not int
                or not isinstance(remote_binding, Mapping) or remote_binding.get("gate") != "ethg"
                or type(remote_binding.get("index")) is not int):
            raise DocumentError("INVALID_BGP_BINDING", "BGP peer ports must map to explicit ethg indices")

        local_address, local_prefix = _address(document, local_interface)
        remote_address, remote_prefix = _address(document, peer_interface)
        try:
            local_link = ipaddress.IPv4Network((local_address, local_prefix), strict=False)
            remote_link = ipaddress.IPv4Network((remote_address, remote_prefix), strict=False)
            advertised = ipaddress.IPv4Network(fact["data"]["advertisedNetwork"], strict=True)
            router_id = ipaddress.IPv4Address(fact["data"]["routerId"])
        except (TypeError, ValueError) as error:
            raise DocumentError("INVALID_FACT_VALUE", "BGP IPv4 network or router ID is invalid") from error
        if (local_prefix != 30 or remote_prefix != 30 or local_link != remote_link
                or local_address == remote_address or local_address in {local_link.network_address,
                                                                         local_link.broadcast_address}
                or remote_address in {remote_link.network_address, remote_link.broadcast_address}):
            raise DocumentError(
                "UNSUPPORTED_BGP_PROFILE",
                "BGPv4 @1 requires an explicit directly connected Ethernet /30 peer link",
            )
        if router_id.is_unspecified or router_id.is_multicast or router_id.is_loopback:
            raise DocumentError("INVALID_FACT_VALUE", "BGP routerId must be a nonzero unicast IPv4 address")
        # INET 4.7.0's BgpSession::sendOpenMessage() sets an IPv4 OPEN's
        # BGP Identifier from the TCP socket's local address. Its routerId
        # parameter does not select the identifier for IPv4 sessions.
        if router_id != local_address:
            raise DocumentError(
                "UNSUPPORTED_BGP_PROFILE",
                "INET 4.7.0 derives the IPv4 BGP Identifier from the peer-interface address; "
                "typed routerId must match that address",
            )
        if any(row["routerId"] == str(router_id) for row in normalized):
            raise DocumentError("DUPLICATE_FACT", "BGP router IDs must be unique in the peer pair")

        data = fact["data"]
        asn = data["asNumber"]
        if type(asn) is not int or not 1 <= asn <= MAX_ASN:
            raise DocumentError("INVALID_FACT_VALUE", "BGP AS number is outside INET 4.7.0's safe range")
        timers: dict[str, Any] = {}
        connect = _seconds(data["connectRetryTime"], "connectRetryTime")
        hold = _seconds(data["holdTime"], "holdTime")
        keepalive = _seconds(data["keepAliveTime"], "keepAliveTime")
        start = _seconds(data["startDelay"], "startDelay")
        offset = _seconds(data["externalPeerStartDelayOffset"], "externalPeerStartDelayOffset")
        horizon = _seconds(document["simulation"]["simTimeLimit"], "simTimeLimit")
        if (connect < 1 or connect != connect.to_integral_value()
                or hold < 3 or hold != hold.to_integral_value()
                or keepalive < 1 or keepalive != keepalive.to_integral_value()
                or keepalive * 3 > hold or start < 0 or offset < 0
                or start + offset + 1 >= horizon):
            raise DocumentError(
                "UNSUPPORTED_BGP_PROFILE",
                "BGP timers require integral positive retry/hold/keepalive values, keepalive <= hold/3, "
                "and explicit startup delays within simTimeLimit",
            )
        timers = {
            "connectRetryTime": data["connectRetryTime"],
            "holdTime": data["holdTime"],
            "keepAliveTime": data["keepAliveTime"],
            "startDelay": data["startDelay"],
            "externalPeerStartDelayOffset": data["externalPeerStartDelayOffset"],
        }
        if advertised.prefixlen < 1 or advertised.prefixlen > 30:
            raise DocumentError("UNSUPPORTED_BGP_PROFILE", "BGPv4 @1 advertises IPv4 prefixes from /1 to /30")
        # A BGP Network entry is accepted by INET only if the prefix already
        # exists in the source-owned routing table. @1 binds it to a typed,
        # directly attached LAN interface on the same router.
        originates = []
        for address_fact in document["facts"]:
            if _key(address_fact) != IPV4_KIND:
                continue
            port = elements.get(address_fact["ownerId"])
            if (port and port.get("parentId") == owner
                    and address_fact["ownerId"] != local_interface):
                address, prefix = _address(document, address_fact["ownerId"])
                if ipaddress.IPv4Network((address, prefix), strict=False) == advertised:
                    originates.append(address_fact["ownerId"])
        if len(set(originates)) != 1 or advertised == local_link:
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "BGP advertisedNetwork must equal one explicit connected LAN prefix on its router",
            )
        normalized.append({
            "owner": owner, "peerOwner": peer_owner,
            "localInterface": local_interface, "peerInterface": peer_interface,
            "localAddress": str(local_address), "peerAddress": str(remote_address),
            "routerId": str(router_id), "asNumber": asn,
            "advertisedNetwork": str(advertised), "advertisedAddress": str(advertised.network_address),
            "timers": timers,
        })

    by_router = {item["owner"]: item for item in normalized}
    advertised_networks = [ipaddress.IPv4Network(item["advertisedNetwork"])
                           for item in normalized]
    if (len(set(advertised_networks)) != 2
            or advertised_networks[0].overlaps(advertised_networks[1])):
        raise DocumentError(
            "UNSUPPORTED_BGP_PROFILE",
            "BGPv4 @1 requires two distinct, non-overlapping advertised IPv4 prefixes",
        )
    for item in normalized:
        peer = by_router[item["peerOwner"]]
        if (peer["peerOwner"] != item["owner"]
                or peer["localInterface"] != item["peerInterface"]
                or peer["peerInterface"] != item["localInterface"]
                or peer["peerAddress"] != item["localAddress"]
                or peer["localAddress"] != item["peerAddress"]
                or peer["asNumber"] == item["asNumber"]):
            raise DocumentError("INVALID_BGP_BINDING", "BGP peer facts must describe one reciprocal eBGP session")
        if (_seconds(item["timers"]["connectRetryTime"], "connectRetryTime")
                == _seconds(peer["timers"]["connectRetryTime"], "connectRetryTime")):
            raise DocumentError(
                "UNSUPPORTED_BGP_PROFILE",
                "INET 4.7.0 eBGP peers require distinct connectRetryTime values to avoid simultaneous active opens",
            )
        advertised = ipaddress.IPv4Network(item["advertisedNetwork"])
        for address_fact in document["facts"]:
            if _key(address_fact) != IPV4_KIND:
                continue
            port = elements.get(address_fact["ownerId"])
            if port is None or port.get("parentId") != item["peerOwner"]:
                continue
            address, prefix = _address(document, address_fact["ownerId"])
            if ipaddress.IPv4Network((address, prefix), strict=False).overlaps(advertised):
                raise DocumentError(
                    "UNSUPPORTED_BGP_PROFILE",
                    "a learned BGP prefix must not overlap the peer router's connected networks",
                )

    links = [relation for relation in document["relations"]
             if relation["kind"] == "network.physical-link"
             and {relation["sourceId"], relation["targetId"]}
             == {normalized[0]["localInterface"], normalized[0]["peerInterface"]}]
    if len(links) != 1:
        raise DocumentError("INVALID_BGP_TOPOLOGY", "BGP peers must share exactly one explicit physical link")
    inter_router_links = []
    for relation in document["relations"]:
        if relation["kind"] != "network.physical-link":
            continue
        source = elements.get(relation["sourceId"], {})
        target = elements.get(relation["targetId"], {})
        source_owner, target_owner = source.get("parentId"), target.get("parentId")
        if source_owner in router_ids and target_owner in router_ids and source_owner != target_owner:
            inter_router_links.append(relation)
    if len(inter_router_links) != 1 or inter_router_links[0] != links[0]:
        raise DocumentError(
            "UNSUPPORTED_BGP_PROFILE",
            "BGPv4 @1 supports only one physical cable between the two peer routers",
        )
    for fact in document["facts"]:
        if _key(fact).startswith("network.routing.ospfv2.") and fact["ownerId"] in router_ids:
            raise DocumentError("UNSUPPORTED_BGP_COMPOSITION", "BGPv4 @1 does not combine with typed OSPF on these routers")
    for setting in plan.settings:
        if setting.path.casefold().startswith("bgp."):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "typed BGP owns all BGP module settings and the shared bgpConfig XML",
            )
    return normalized


def source_bgp_node_contract(document: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Independently declare the exact Router parameter effect of BGP facts."""
    expected: dict[str, dict[str, Any]] = {}
    for fact in _facts(document):
        owner = fact["ownerId"]
        if owner in expected:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "BGP instance is duplicated on a router")
        expected[owner] = {"hasBgp": True}
    return expected


def _source_xml(model: list[dict[str, Any]]) -> str:
    root = ET.Element("BGPConfig")
    for item in sorted(model, key=lambda row: row["asNumber"]):
        as_element = ET.SubElement(root, "AS", {"id": str(item["asNumber"])})
        router = ET.SubElement(as_element, "Router", {"interAddr": item["localAddress"]})
        ET.SubElement(router, "Network", {"address": item["advertisedAddress"]})
    session = ET.SubElement(root, "Session", {"id": "1"})
    for item in sorted(model, key=lambda row: row["localAddress"]):
        ET.SubElement(session, "Router", {"exterAddr": item["localAddress"]})
    return ET.tostring(root, encoding="unicode", short_empty_elements=True)


def source_bgp_ini_contract(
    document: Mapping[str, Any], plan: EngineIR,
    inventory: Mapping[str, Any],
) -> tuple[EngineSetting, ...]:
    """Produce source-owned module settings independently of IR rendering."""
    facts = _facts(document)
    if not facts:
        return ()
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "BGP adapter requires pinned INET 4.7.0")
    model = _model(document, plan)
    shared_config = {"type": "xml", "value": _source_xml(model)}
    settings: list[EngineSetting] = []
    for item in sorted(model, key=lambda row: row["owner"]):
        settings.extend((
            EngineSetting("module", "bgp.bgpConfig", shared_config, module_id=item["owner"]),
            EngineSetting("module", "bgp.routerId", item["routerId"], module_id=item["owner"]),
            EngineSetting("module", "bgp.connectRetryTime",
                          {"type": "duration", "value": item["timers"]["connectRetryTime"]},
                          module_id=item["owner"]),
            EngineSetting("module", "bgp.holdTime",
                          {"type": "duration", "value": item["timers"]["holdTime"]},
                          module_id=item["owner"]),
            EngineSetting("module", "bgp.keepAliveTime",
                          {"type": "duration", "value": item["timers"]["keepAliveTime"]},
                          module_id=item["owner"]),
            EngineSetting("module", "bgp.startDelay",
                          {"type": "duration", "value": item["timers"]["startDelay"]},
                          module_id=item["owner"]),
            EngineSetting("module", "bgp.ExternalPeerStartDelayOffset",
                          {"type": "duration", "value": item["timers"]["externalPeerStartDelayOffset"]},
                          module_id=item["owner"]),
        ))
    return tuple(settings)


def _render_xml(model: list[dict[str, Any]]) -> str:
    # Kept separate from _source_xml so an adapter serialization regression
    # cannot validate itself through the independent source oracle.
    bgp = ET.Element("BGPConfig")
    for item in sorted(model, key=lambda row: (row["asNumber"], row["owner"])):
        as_node = ET.SubElement(bgp, "AS", id=str(item["asNumber"]))
        speaker = ET.SubElement(as_node, "Router", interAddr=item["localAddress"])
        ET.SubElement(speaker, "Network", address=item["advertisedAddress"])
    link = ET.SubElement(bgp, "Session", id="1")
    for item in sorted(model, key=lambda row: (row["localAddress"], row["owner"])):
        ET.SubElement(link, "Router", exterAddr=item["localAddress"])
    return ET.tostring(bgp, encoding="unicode", short_empty_elements=True)


def project_v3_bgpv4_to_ir(document: dict[str, Any], plan: EngineIR,
                          inventory: Mapping[str, Any]) -> EngineIR:
    facts = _facts(document)
    if not facts:
        return plan
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "BGP adapter requires pinned INET 4.7.0")
    model = _model(document, plan)
    owners = {item["owner"] for item in model}
    changes: dict[str, dict[str, Any]] = {}
    for item in model:
        node = next(node for node in plan.nodes if node.identity == item["owner"])
        changes[node.identity] = {**node.parameters, "hasBgp": True}
    nodes = tuple(replace(node, parameters=changes[node.identity])
                  if node.identity in owners else node for node in plan.nodes)

    shared_config = {"type": "xml", "value": _render_xml(model)}
    settings: list[EngineSetting] = []
    for item in sorted(model, key=lambda row: row["owner"]):
        settings.append(EngineSetting(
            "module", "bgp.bgpConfig", shared_config, module_id=item["owner"],
        ))
        values = (
            ("bgp.routerId", item["routerId"], None),
            ("bgp.connectRetryTime", None, item["timers"]["connectRetryTime"]),
            ("bgp.holdTime", None, item["timers"]["holdTime"]),
            ("bgp.keepAliveTime", None, item["timers"]["keepAliveTime"]),
            ("bgp.startDelay", None, item["timers"]["startDelay"]),
            ("bgp.ExternalPeerStartDelayOffset", None,
             item["timers"]["externalPeerStartDelayOffset"]),
        )
        for path, literal, duration in values:
            value = literal if duration is None else {"type": "duration", "value": duration}
            settings.append(EngineSetting("module", path, value, module_id=item["owner"]))
    return replace(plan, nodes=nodes, settings=plan.settings + tuple(settings))
