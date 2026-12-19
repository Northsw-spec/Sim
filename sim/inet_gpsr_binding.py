"""GPSR and DSDV routing on INET's dedicated MANET routing slot."""
from dataclasses import replace
from ipaddress import IPv4Address

from .domain import DocumentError
from .engine_ir import EngineSetting
from .inet_wlan_interface_binding import MANET_ROUTER

BINDING_ID = "inet-4.7.0-gpsr-wlan-v1"
KIND = "network.routing.gpsr"
DSDV = "network.routing.dsdv"


def _nodes(document):
    nodes = {}
    protocols = set()
    for fact in document["facts"]:
        if fact["kind"] not in {KIND, DSDV} or fact["kindVersion"] != 1:
            continue
        protocols.add(fact["kind"])
        owner = fact["ownerId"]
        if owner in nodes:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "one MANET configuration per node")
        data = fact["data"]
        if fact["kind"] == DSDV:
            if data["lifetimeSeconds"] <= data["helloSeconds"]:
                raise DocumentError("INVALID_DURATION", "DSDV route lifetime must exceed its HELLO interval")
        elif data["validitySeconds"] < 2 * data["beaconSeconds"]:
            raise DocumentError("INVALID_DURATION", "GPSR neighbor lifetime must span at least two beacon intervals")
        nodes[owner] = data
    # Both modules register Protocol::manet and parse different packet formats.
    if len(protocols) > 1:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "GPSR and DSDV cannot share the same radio medium")
    return sorted(nodes.items()), DSDV in protocols


def source_settings(document, plan, inventory):
    expected = []
    members, dsdv = _nodes(document)
    for owner, data in members:
        fields = {
            "routing.typename": "Dsdv",
            "routing.interfaceTableModule": "^.interfaceTable",
            "routing.routingTableModule": "^.ipv4.routingTable",
            "routing.manetPurgeRoutingTables": True,
            "routing.helloInterval": {"type": "duration", "value": str(data["helloSeconds"]) + "s"},
            "routing.routeLifetime": {"type": "duration", "value": str(data["lifetimeSeconds"]) + "s"},
        } if dsdv else {
            "routing.typename": "Gpsr", "routing.interfaces": "wlan0",
            "routing.planarizationMode": data["planarization"],
            "routing.beaconInterval": {"type": "duration", "value": str(data["beaconSeconds"]) + "s"},
            "routing.neighborValidityInterval": {"type": "duration", "value": str(data["validitySeconds"]) + "s"},
        }
        expected.extend(EngineSetting("module", path, value, module_id=owner)
                        for path, value in fields.items())
    return tuple(expected)


def project(document, plan, inventory):
    members, dsdv = _nodes(document)
    if not members:
        return plan
    declarations = {entry["type"]: entry.get("source") for entry in inventory["declarations"]}
    module = "dsdv.Dsdv" if dsdv else "gpsr.Gpsr"
    if (inventory["inet"]["version"] != "4.7.0"
            or declarations.get(MANET_ROUTER) != "src/inet/node/inet/ManetRouter.ned"
            or declarations.get("inet.routing." + module) != "src/inet/routing/" + module.replace(".", "/") + ".ned"):
        raise DocumentError("MISSING_BINDING", "missing pinned INET 4.7.0 MANET routing module")
    nodes = {node.identity: node for node in plan.nodes}
    owners = dict(members)
    interfaces = {}
    for e in document["elements"]:
        if e["kind"] == "network.interface" and e["parentId"] in owners:
            props = e["properties"]
            if (props["mediaKind"] != "network.wlan" or props["adminState"] != "up"
                    or props["binding"].get("wlanIndex") != 0 or e["parentId"] in interfaces):
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "MANET routing needs exactly one active wlan0")
            interfaces[e["parentId"]] = e["id"]
    addresses = {}
    for fact in document["facts"]:
        if fact["kind"] == "network.ipv4.address":
            addresses.setdefault(fact["ownerId"], []).append(fact["data"]["address"])
        if fact.get("ownerId") in owners and fact["kind"] in {"network.routing.aodv", "network.ipv4.static-route"}:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "conflicting routing on MANET node")
    settings = list(plan.settings)
    positions, used_ips = set(), set()
    for owner, data in members:
        node = nodes.get(owner)
        if node is None or node.ned_type != MANET_ROUTER or node.ned_position is None:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "MANET routing requires a positioned ManetRouter")
        position = node.ned_position
        if not dsdv and position in positions:
            raise DocumentError("INVALID_FACT_VALUE", "GPSR nodes require distinct positions")
        positions.add(position)
        ips = addresses.get(interfaces.get(owner), [])
        address = IPv4Address(ips[0]) if len(ips) == 1 else None
        if (address is None or address in used_ips or address.is_loopback or address.is_reserved
                or address.is_multicast or address.is_unspecified):
            raise DocumentError("MISSING_BINDING", "MANET routing requires a unique IPv4 unicast address on wlan0")
        used_ips.add(address)
        if node.parameters.get("forwarding") is False or node.parameters.get("hasIpv4") is False or any(
            (s.scope != "module" or s.module_id == owner) and
            (s.path.startswith(("routing.", "routingApp.")) or s.path == "ipv4.routingTable.routerId")
            for s in plan.settings
        ):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "MANET routing requires IPv4 forwarding and its own routing slot")
        if dsdv:
            for field, value in (
                ("typename", "Dsdv"), ("interfaceTableModule", "^.interfaceTable"),
                ("routingTableModule", "^.ipv4.routingTable"), ("manetPurgeRoutingTables", True),
                ("helloInterval", {"type": "duration", "value": f"{data['helloSeconds']}s"}),
                ("routeLifetime", {"type": "duration", "value": f"{data['lifetimeSeconds']}s"}),
            ):
                settings.append(EngineSetting("module", "routing." + field, value, module_id=owner))
            continue
        for field, value in (("typename", "Gpsr"), ("interfaces", "wlan0"),
                             ("planarizationMode", data["planarization"]),
                             ("beaconInterval", {"type": "duration", "value": f"{data['beaconSeconds']}s"}),
                             ("neighborValidityInterval", {"type": "duration", "value": f"{data['validitySeconds']}s"})):
            settings.append(EngineSetting("module", "routing." + field, value, module_id=owner))
    return replace(plan, settings=tuple(settings))
