"""Static Ethernet memberships and INET's built-in IGMPv2 querier."""
from dataclasses import replace
from ipaddress import IPv4Address, IPv4Network

from . import inet_pim_binding as pim
from .domain import DocumentError
from .engine_ir import EngineSetting

GROUP = "network.ipv4.igmp-membership"
QUERIER = "network.ipv4.igmp-querier"
ROUTER = "inet.node.inet.Router"
HOST = "inet.node.inet.StandardHost"
BINDING_ID = "inet-4.7.0-igmpv2-querier-v1"
PREFIX = "ipv4.igmp."


def _ports(document, inventory):
    if inventory.get("inet", {}).get("version") != "4.7.0" or not any(
        item["type"] == "inet.networklayer.ipv4.Igmpv2" and
        item.get("source") == "src/inet/networklayer/ipv4/Igmpv2.ned"
        for item in inventory["declarations"]
    ):
        raise DocumentError("MISSING_BINDING", "IGMPv2 requires INET 4.7.0 Igmpv2")
    addressed = {f["ownerId"] for f in document["facts"] if f["kind"] == "network.ipv4.address"}
    return {e["id"]: e for e in document["elements"] if e["kind"] == "network.interface"
            and e["id"] in addressed and e["properties"]["adminState"] == "up"
            and e["properties"]["mediaKind"] == "network.ethernet"}


def memberships(document, inventory):
    facts = [f for f in document["facts"] if f["kind"] == GROUP and f["kindVersion"] == 1]
    if not facts:
        return []
    ports = _ports(document, inventory)
    hosts = {e["id"] for e in document["elements"] if e["kind"] == "network.device"
             and e["properties"]["binding"]["nedType"] == HOST}
    groups = set()
    for fact in facts:
        port = fact["ownerId"]
        if port not in ports or ports[port]["parentId"] not in hosts:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "IGMP membership needs an addressed active host Ethernet port")
        address = IPv4Address(fact["data"]["group"])
        if not address.is_multicast or address in IPv4Network("224.0.0.0/24"):
            raise DocumentError("INVALID_MULTICAST_GROUP", "IGMP reports require a non-link-local multicast group")
        pair = (port, str(address))
        if pair in groups:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "duplicate group on the same interface")
        groups.add(pair)
    return sorted(groups)


def _routers(document):
    routers = {}
    for fact in document["facts"]:
        if fact["kind"] != QUERIER or fact["kindVersion"] != 1:
            continue
        owner = fact["ownerId"]
        if owner in routers:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "duplicate IGMP querier")
        data = fact["data"]
        if data["responseSeconds"] >= data["querySeconds"]:
            raise DocumentError("INVALID_DURATION", "IGMP response window must be shorter than query interval")
        routers[owner] = data
    return routers


def source_nodes(document):
    nodes = {owner: {"multicastForwarding": True} for owner in _routers(document)}
    for owner in pim.policies(document):
        nodes[owner] = {"multicastForwarding": True, "hasPim": True}
    return nodes


def source_settings(document, plan, inventory):
    settings = []
    for owner, data in sorted(_routers(document).items()):
        fields = {
            "ipv4.igmp.typename": "Igmpv2", "ipv4.igmp.enabled": True,
            "ipv4.igmp.queryInterval": {"type": "duration", "value": str(data["querySeconds"]) + "s"},
            "ipv4.igmp.queryResponseInterval": {"type": "duration", "value": str(data["responseSeconds"]) + "s"},
            "ipv4.igmp.robustnessVariable": data["robustness"],
        }
        settings.extend(EngineSetting("module", path, value, module_id=owner)
                        for path, value in fields.items())
    if pim.policies(document):
        settings.extend(pim.source_settings(document, inventory, _ports(document, inventory)))
    return tuple(settings)


def project(document, plan, inventory):
    routers = _routers(document)
    pim_routers = pim.policies(document)
    if not routers and not pim_routers:
        return plan
    ports = _ports(document, inventory)
    addressed = {port["parentId"] for port in ports.values()}
    nodes = {n.identity: n for n in plan.nodes}
    settings = list(plan.settings)
    for owner in sorted(routers.keys() | pim_routers.keys()):
        node = nodes.get(owner)
        if node is None or node.ned_type != ROUTER or owner not in addressed:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "IGMP and PIM require an addressed Ethernet router")
        if {"multicastForwarding", "hasPim"} & node.parameters.keys() or any(
            (s.scope != "module" or s.module_id == owner) and
            (s.path.startswith((PREFIX, "pim.")) or s.path in {"multicastForwarding", "hasPim"}) for s in plan.settings
        ):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "conflicting raw multicast configuration")
        parameters = {**node.parameters, "multicastForwarding": True}
        if owner in pim_routers:
            parameters["hasPim"] = True
        nodes[owner] = replace(node, parameters=parameters)
        if owner not in routers:
            continue
        data = routers[owner]
        for name, value in (("typename", "Igmpv2"), ("enabled", True),
                            ("queryInterval", {"type": "duration", "value": f"{data['querySeconds']}s"}),
                            ("queryResponseInterval", {"type": "duration", "value": f"{data['responseSeconds']}s"}),
                            ("robustnessVariable", data["robustness"])):
            settings.append(EngineSetting("module", PREFIX + name, value, module_id=owner))
    settings.extend(pim.render(document, inventory, ports))
    return replace(plan, nodes=tuple(nodes.values()), settings=tuple(settings))
