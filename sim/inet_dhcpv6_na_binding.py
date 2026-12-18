"""One direct DHCPv6 IA_NA exchange before T1, with native INET DAD."""
from dataclasses import replace
import ipaddress

from .domain import DocumentError
from .engine_ir import EngineSetting
from .inet_dhcpv6_binding import _direct_profile
from .inet_icmp_traffic_binding import _seconds

BINDING_ID = "inet-4.7.0-dhcpv6-ia-na-v1"
SERVER = "network.service.dhcpv6-na-server"
CLIENT = "network.service.dhcpv6-na-client"
KINDS = frozenset({SERVER + "@1", CLIENT + "@1"})
APP = "sim.observers.SimDhcpv6IaNa"
LAYER = "sim.observers.SimIpv6NetworkLayer"
ND = "sim.observers.SimIpv6NeighbourDiscovery"
PRODUCT_TYPES = frozenset({APP, LAYER, ND})


def _profile(document, plan, inventory):
    server, client = _direct_profile(document, plan, inventory, SERVER, CLIENT)
    data = server["data"]
    address = ipaddress.IPv6Address(data["address"])
    horizon = _seconds(document["simulation"]["simTimeLimit"])
    start = _seconds(client["data"]["startTime"])
    if (address.is_unspecified or address.is_loopback or address.is_link_local
            or address.is_multicast or address.ipv4_mapped is not None
            or address.scope_id is not None or not 0 <= start < horizon - 4
            or not horizon < data["t1"] < data["t2"] < data["preferredLifetime"] <= data["validLifetime"]):
        raise DocumentError("INVALID_DHCPV6_PROFILE",
                            "IA_NA requires unicast, DAD time and a run ending before T1")
    return server, client


def source_na_apps(document):
    result = {}
    for fact in document["facts"]:
        data = fact["data"]
        if fact["kind"] == SERVER:
            result[fact["ownerId"]] = [{"typename": APP, "server": True,
                "respond": data["respond"], "address": str(ipaddress.IPv6Address(data["address"])),
                "t1": data["t1"], "t2": data["t2"], "preferredLifetime": data["preferredLifetime"],
                "validLifetime": data["validLifetime"]}]
        elif fact["kind"] == CLIENT:
            result[fact["ownerId"]] = [{"typename": APP, "iaid": data["iaid"],
                "startTime": {"type": "duration", "value": data["startTime"]}}]
    return result


def source_na_settings(document, plan, inventory):
    server, client = _profile(document, plan, inventory)
    apps = source_na_apps(document)
    settings = [EngineSetting("module", "ipv6.typename", LAYER, module_id=client["ownerId"])]
    for fact in (server, client):
        host = fact["ownerId"]
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in apps[host][0].items())
    return tuple(settings)


def project_v3_dhcpv6_na(document, plan, inventory):
    server, client = _profile(document, plan, inventory)
    data = server["data"]
    settings = [EngineSetting("module", "ipv6.typename", LAYER, module_id=client["ownerId"])]
    for fact, parameters in (
        (server, (("typename", APP), ("server", True), ("respond", data["respond"]),
                  ("address", str(ipaddress.IPv6Address(data["address"]))), ("t1", data["t1"]),
                  ("t2", data["t2"]), ("preferredLifetime", data["preferredLifetime"]),
                  ("validLifetime", data["validLifetime"]))),
        (client, (("typename", APP), ("iaid", client["data"]["iaid"]),
                  ("startTime", {"type": "duration", "value": client["data"]["startTime"]}))),
    ):
        settings.append(EngineSetting("module", "numApps", 1, module_id=fact["ownerId"]))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=fact["ownerId"])
                        for key, value in parameters)
    return replace(plan, settings=plan.settings + tuple(settings))
