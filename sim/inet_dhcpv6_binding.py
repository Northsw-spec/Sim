"""Bounded DHCPv6 information service over native INET UDP/IPv6."""
from dataclasses import replace
import ipaddress

from .domain import DocumentError
from .engine_ir import EngineSetting
from .duration_values import duration_seconds
from .dhcpv6_topology import direct_dhcpv6_profile

BINDING_ID = "inet-4.7.0-dhcpv6-information-v1"
SERVER = "network.service.dhcpv6-information-server"
CLIENT = "network.service.dhcpv6-information-client"
KINDS = frozenset({SERVER + "@1", CLIENT + "@1"})
APP = "sim.observers.SimDhcpv6Information"
PRODUCT_TYPES = frozenset({APP})


def _profile(document, plan, inventory):
    server, client = direct_dhcpv6_profile(document, plan, inventory, SERVER, CLIENT)
    dns = ipaddress.IPv6Address(server["data"]["dnsAddress"])
    start = duration_seconds(client["data"]["startTime"])
    if (dns.is_unspecified or dns.is_multicast or dns.is_link_local or dns.is_loopback
            or dns.ipv4_mapped is not None
            or not 3 <= start < duration_seconds(document["simulation"]["simTimeLimit"])):
        raise DocumentError("INVALID_DHCPV6_PROFILE", "requires global DNS and a start within the run")
    return server, client


def source_dhcpv6_apps(document):
    apps = {}
    for fact in document["facts"]:
        if fact["kind"] == SERVER:
            values = {"typename": APP, "server": True,
                      "dnsAddress": str(ipaddress.IPv6Address(fact["data"]["dnsAddress"]))}
        elif fact["kind"] == CLIENT:
            values = {"typename": APP, "requestDns": fact["data"]["requestDns"],
                      "startTime": {"type": "duration", "value": fact["data"]["startTime"]}}
        else:
            continue
        apps[fact["ownerId"]] = [values]
    return apps


def project_v3_dhcpv6(document, plan, inventory):
    server, client = _profile(document, plan, inventory)
    settings = []
    for fact, parameters in (
        (server, (("typename", APP), ("server", True),
                  ("dnsAddress", str(ipaddress.IPv6Address(server["data"]["dnsAddress"]))))),
        (client, (("typename", APP), ("requestDns", client["data"]["requestDns"]),
                  ("startTime", {"type": "duration", "value": client["data"]["startTime"]}))),
    ):
        host = fact["ownerId"]
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        for key, value in parameters:
            settings.append(EngineSetting("module", "app[0]." + key, value, module_id=host))
    return replace(plan, settings=plan.settings + tuple(settings))
