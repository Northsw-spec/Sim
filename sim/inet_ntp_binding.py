"""Unicast NTPv4 sampling between IPv4 StandardHosts."""
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership

BINDING_ID = "inet-4.7.0-ntpv4-udp-v1"
SERVER = "network.service.ntp-server@2"
CLIENT = "network.traffic.ntp-query@1"
KINDS = frozenset({SERVER, CLIENT})
APP = "sim.observers.SimNtp"


def source_apps(document):
    ports = {e["id"]: e["parentId"] for e in document["elements"]
             if e["kind"] == "network.interface" and e["properties"].get("adminState") == "up"}
    addresses = {}
    endpoints = {}
    for fact in document["facts"]:
        owner = fact["ownerId"]
        kind = f'{fact["kind"]}@{fact["kindVersion"]}'
        if kind == "network.ipv4.address@1" and owner in ports:
            addresses.setdefault(ports[owner], []).append(fact["data"]["address"])
        if kind in KINDS:
            if owner in endpoints:
                raise DocumentError("INVALID_NTP_PROFILE", "Only one NTP role per host is supported")
            endpoints[owner] = (kind, fact)

    apps = {}
    for owner, (kind, fact) in endpoints.items():
        if len(addresses.get(owner, [])) != 1:
            raise DocumentError("INVALID_NTP_PROFILE", "Each NTP endpoint needs one active IPv4 address")
        data = fact["data"]
        if kind == SERVER:
            app = {"typename": APP, "server": True, "offsetMs": data["offsetMs"]}
        else:
            target = next((r["targetId"] for r in fact["references"] if r["role"] == "destination"), None)
            if target not in endpoints or endpoints[target][0] != SERVER or len(addresses.get(target, [])) != 1:
                raise DocumentError("INVALID_FACT_REFERENCE", "Select an IPv4 NTP server as destination")
            start = duration_seconds(data["startTime"])
            horizon = duration_seconds(document["simulation"]["simTimeLimit"])
            if start <= 0 or start + 16 * (data["samples"] - 1) >= horizon:
                raise DocumentError("INVALID_NTP_PROFILE", "All NTP polls must start inside the simulation")
            app = {"typename": APP, "server": False, "serverAddress": addresses[target][0],
                   "samples": data["samples"], "startTime": {"type": "duration", "value": data["startTime"]}}
        apps[owner] = [app]
    return apps


def source_settings(document: Mapping[str, Any], _plan: EngineIR,
                        _inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    settings = []
    for host, apps in sorted(source_apps(document).items()):
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in apps[0].items())
    return tuple(settings)


def project(document: dict[str, Any], plan: EngineIR,
                         inventory: Mapping[str, Any]) -> EngineIR:
    for owner in source_apps(document):
        assert_no_raw_application_ownership(owner, plan, required_ned_type="inet.node.inet.StandardHost",
                                            binding_label="NTP")
    return replace(plan, settings=plan.settings + source_settings(document, plan, inventory))
