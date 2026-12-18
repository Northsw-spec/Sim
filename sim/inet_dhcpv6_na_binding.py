"""One direct DHCPv6 IA_NA exchange before T1, with native INET DAD."""
from dataclasses import replace
import ipaddress

from .domain import DocumentError
from .engine_ir import EngineSetting
from .duration_values import duration_seconds
from .dhcpv6_topology import direct_dhcpv6_profile

BINDING_ID = "inet-4.7.0-dhcpv6-ia-na-v1"
SERVER = "network.service.dhcpv6-na-server"
CLIENT = "network.service.dhcpv6-na-client"
KINDS = frozenset({SERVER + "@1", CLIENT + "@1", SERVER + "@2", CLIENT + "@2"})
APP = "sim.observers.SimDhcpv6IaNa"
LAYER = "sim.observers.SimIpv6NetworkLayer"
ND = "sim.observers.SimIpv6NeighbourDiscovery"
PRODUCT_TYPES = frozenset({APP, LAYER, ND})


def _profile(document, plan, inventory):
    version = 2 if any(f["kind"] in {SERVER, CLIENT} and f["kindVersion"] == 2
                       for f in document["facts"]) else 1
    server, client = direct_dhcpv6_profile(document, plan, inventory, SERVER, CLIENT, version)
    data = server["data"]
    address = ipaddress.IPv6Address(data["address"])
    horizon = duration_seconds(document["simulation"]["simTimeLimit"])
    start = duration_seconds(client["data"]["startTime"])
    if (address.is_unspecified or address.is_loopback or address.is_link_local
            or address.is_multicast or address.ipv4_mapped is not None
            or address.scope_id is not None or not 3 <= start < horizon - 4
            or not 4 <= data["t1"] < data["t2"] < data["preferredLifetime"] <= data["validLifetime"]):
        raise DocumentError("INVALID_DHCPV6_PROFILE", "invalid IA_NA address, timing or DAD window")
    if version == 1 and not horizon < data["t1"]:
        raise DocumentError("INVALID_DHCPV6_PROFILE", "version 1 must end before T1")
    if version == 2 and (not data["respond"] or not start + data["validLifetime"] < horizon < start + 2 * data["t1"]
                         or document["relations"][0]["properties"]["channelType"] != "inet.node.ethernet.Eth100M"
                         or document["relations"][0]["properties"]["channelParameters"]):
        raise DocumentError("INVALID_DHCPV6_PROFILE",
                            "version 2 requires an initial lease, default direct link and one bounded renewal cycle")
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
            if fact["kindVersion"] == 2:
                result[fact["ownerId"]][0].update(answerRenew=data["answerRenew"], answerRebind=data["answerRebind"])
        elif fact["kind"] == CLIENT:
            result[fact["ownerId"]] = [{"typename": APP, "iaid": data["iaid"],
                "startTime": {"type": "duration", "value": data["startTime"]}}]
            if fact["kindVersion"] == 2:
                result[fact["ownerId"]][0]["manageLease"] = True
    return result


def source_na_settings(document, plan, inventory):
    server, client = _profile(document, plan, inventory)
    apps = source_na_apps(document)
    settings = [EngineSetting("module", "ipv6.typename", LAYER, module_id=client["ownerId"])]
    for fact in (server, client):
        host = fact["ownerId"]
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        values = {k: v for k, v in apps[host][0].items() if k not in {"answerRenew", "answerRebind", "manageLease"}}
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in values.items())
    if server["kindVersion"] == 2:
        for host, key in ((server["ownerId"], "answerRenew"), (server["ownerId"], "answerRebind"),
                          (client["ownerId"], "manageLease")):
            settings.append(EngineSetting("module", "app[0]." + key, apps[host][0][key], module_id=host))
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
    if server["kindVersion"] == 2:
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for host, key, value in ((server["ownerId"], "answerRenew", data["answerRenew"]),
                                                 (server["ownerId"], "answerRebind", data["answerRebind"]),
                                                 (client["ownerId"], "manageLease", True)))
    return replace(plan, settings=plan.settings + tuple(settings))
