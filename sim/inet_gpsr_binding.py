"""Position-based routing on INET's dedicated MANET routing slot."""
from dataclasses import replace
from ipaddress import IPv4Address

from .domain import DocumentError
from .engine_ir import EngineSetting
from .inet_wlan_interface_binding import MANET_ROUTER

BINDING_ID = "inet-4.7.0-gpsr-wlan-v1"
KIND = "network.routing.gpsr"


def _nodes(document):
    nodes = {}
    for fact in document["facts"]:
        if fact["kind"] != KIND or fact["kindVersion"] != 1:
            continue
        owner = fact["ownerId"]
        if owner in nodes:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "one GPSR configuration per node")
        data = fact["data"]
        if data["validitySeconds"] < 2 * data["beaconSeconds"]:
            raise DocumentError("INVALID_DURATION", "GPSR neighbor lifetime must span at least two beacon intervals")
        nodes[owner] = data
    return sorted(nodes.items())


def source_settings(document, plan, inventory):
    expected = []
    for owner, data in _nodes(document):
        fields = {
            "routing.typename": "Gpsr", "routing.interfaces": "wlan0",
            "routing.planarizationMode": data["planarization"],
            "routing.beaconInterval": {"type": "duration", "value": str(data["beaconSeconds"]) + "s"},
            "routing.neighborValidityInterval": {"type": "duration", "value": str(data["validitySeconds"]) + "s"},
        }
        expected.extend(EngineSetting("module", path, value, module_id=owner)
                        for path, value in fields.items())
    return tuple(expected)


def project(document, plan, inventory):
    members = _nodes(document)
    if not members:
        return plan
    declarations = {entry["type"]: entry.get("source") for entry in inventory["declarations"]}
    if (inventory["inet"]["version"] != "4.7.0"
            or declarations.get(MANET_ROUTER) != "src/inet/node/inet/ManetRouter.ned"
            or declarations.get("inet.routing.gpsr.Gpsr") != "src/inet/routing/gpsr/Gpsr.ned"):
        raise DocumentError("MISSING_BINDING", "GPSR requires INET 4.7.0 ManetRouter and Gpsr")
    nodes = {node.identity: node for node in plan.nodes}
    owners = dict(members)
    interfaces = {}
    for e in document["elements"]:
        if e["kind"] == "network.interface" and e["parentId"] in owners:
            props = e["properties"]
            if (props["mediaKind"] != "network.wlan" or props["adminState"] != "up"
                    or props["binding"].get("wlanIndex") != 0 or e["parentId"] in interfaces):
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "GPSR needs exactly one active wlan0")
            interfaces[e["parentId"]] = e["id"]
    addresses = {}
    for fact in document["facts"]:
        if fact["kind"] == "network.ipv4.address":
            addresses.setdefault(fact["ownerId"], []).append(fact["data"]["address"])
        if fact.get("ownerId") in owners and fact["kind"] in {"network.routing.aodv", "network.ipv4.static-route"}:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "conflicting routing on GPSR node")
    settings = list(plan.settings)
    positions, used_ips = set(), set()
    for owner, data in members:
        node = nodes.get(owner)
        if node is None or node.ned_type != MANET_ROUTER or node.ned_position is None:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "GPSR requires a positioned ManetRouter")
        position = node.ned_position
        if position in positions:
            raise DocumentError("INVALID_FACT_VALUE", "GPSR nodes require distinct positions")
        positions.add(position)
        ips = addresses.get(interfaces.get(owner), [])
        address = IPv4Address(ips[0]) if len(ips) == 1 else None
        if (address is None or address in used_ips or address.is_loopback or address.is_reserved
                or address.is_multicast or address.is_unspecified):
            raise DocumentError("MISSING_BINDING", "GPSR requires a unique IPv4 unicast address on wlan0")
        used_ips.add(address)
        if node.parameters.get("forwarding") is False or node.parameters.get("hasIpv4") is False or any(
            (s.scope != "module" or s.module_id == owner) and
            (s.path.startswith(("routing.", "routingApp.")) or s.path == "ipv4.routingTable.routerId")
            for s in plan.settings
        ):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "GPSR requires IPv4 forwarding and its own routing slot")
        for field, value in (("typename", "Gpsr"), ("interfaces", "wlan0"),
                             ("planarizationMode", data["planarization"]),
                             ("beaconInterval", {"type": "duration", "value": f"{data['beaconSeconds']}s"}),
                             ("neighborValidityInterval", {"type": "duration", "value": f"{data['validitySeconds']}s"})):
            settings.append(EngineSetting("module", "routing." + field, value, module_id=owner))
    return replace(plan, settings=tuple(settings))
