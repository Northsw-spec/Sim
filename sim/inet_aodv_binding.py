"""On-demand IPv4 routing via INET Aodv on stationary AdhocHost radios."""
from dataclasses import replace
from ipaddress import IPv4Address

from .domain import DocumentError
from .engine_ir import EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership
from .inet_wlan_interface_binding import ADHOC_HOST

BINDING_ID = "inet-4.7.0-aodv-wlan-v1"
KIND = "network.routing.aodv"
CONNECTED = "ipv4.routingTable.netmaskRoutes"


def _instances(document):
    result = {}
    for fact in document["facts"]:
        if fact["kind"] != KIND or fact["kindVersion"] != 1:
            continue
        owner = fact["ownerId"]
        if owner in result:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "one AODV instance per radio node")
        result[owner] = fact["data"]
    return result


def source_apps(document):
    return {owner: [{
        "typename": "Aodv", "interface": "wlan0", "useHelloMessages": data["hello"],
        "destinationOnlyFlag": data["destinationOnly"], "rreqRetries": data["retries"],
        "activeRouteTimeout": {"type": "duration", "value": str(data["lifetimeSeconds"]) + "s"},
    }] for owner, data in _instances(document).items()}


def source_settings(document, plan, inventory):
    expected = []
    for owner, apps in sorted(source_apps(document).items()):
        expected.append(EngineSetting("module", CONNECTED, "", module_id=owner))
        expected.append(EngineSetting("module", "numApps", 1, module_id=owner))
        expected.extend(EngineSetting("module", "app[0]." + key, value, module_id=owner)
                        for key, value in apps[0].items())
    return tuple(expected)


def project(document, plan, inventory):
    instances = _instances(document)
    if not instances:
        return plan
    if inventory["inet"]["version"] != "4.7.0" or not any(
        item["type"] == "inet.routing.aodv.Aodv" and item.get("source") == "src/inet/routing/aodv/Aodv.ned"
        for item in inventory["declarations"]
    ):
        raise DocumentError("MISSING_BINDING", "AODV requires the INET 4.7.0 routing application")
    nodes = {node.identity: node for node in plan.nodes}
    ports = {}
    for element in document["elements"]:
        if element["kind"] == "network.interface" and element["parentId"] in instances:
            props = element["properties"]
            if (props["mediaKind"] != "network.wlan" or props["adminState"] != "up"
                    or props["binding"].get("wlanIndex") != 0 or element["parentId"] in ports):
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "AODV requires one active wlan0")
            ports[element["parentId"]] = element["id"]
    addresses = {}
    for fact in document["facts"]:
        if fact["kind"] == "network.ipv4.address":
            addresses.setdefault(fact["ownerId"], []).append(fact["data"]["address"])
        if fact["kind"] == "network.ipv4.static-route" and fact["ownerId"] in instances:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "static routes can bypass AODV discovery")
    settings = list(plan.settings)
    for owner, data in sorted(instances.items()):
        assert_no_raw_application_ownership(owner, plan, required_ned_type=ADHOC_HOST, binding_label="AODV")
        ips = addresses.get(ports.get(owner), [])
        if len(ips) != 1 or owner not in ports:
            raise DocumentError("MISSING_BINDING", "AODV requires a single IPv4 address on wlan0")
        ip = IPv4Address(ips[0])
        if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_reserved:
            raise DocumentError("INVALID_FACT_VALUE", "AODV requires unicast IPv4")
        if any(nodes[owner].parameters.get(key) is False for key in ("hasUdp", "hasIpv4", "forwarding")):
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "AODV requires IPv4 forwarding and UDP")
        # A connected subnet route would satisfy the lookup before the RREQ hook.
        settings.append(EngineSetting("module", CONNECTED, "", module_id=owner))
        settings.append(EngineSetting("module", "numApps", 1, module_id=owner))
        for field, value in (("typename", "Aodv"), ("interface", "wlan0"),
                             ("useHelloMessages", data["hello"]),
                             ("destinationOnlyFlag", data["destinationOnly"]),
                             ("rreqRetries", data["retries"]),
                             ("activeRouteTimeout", {"type": "duration", "value": f"{data['lifetimeSeconds']}s"})):
            settings.append(EngineSetting("module", "app[0]." + field, value, module_id=owner))
    return replace(plan, settings=tuple(settings))
