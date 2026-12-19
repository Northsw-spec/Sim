"""Modbus TCP read transactions between IPv4 StandardHosts."""
import re
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership, ipv4_endpoints

BINDING_ID = "inet-4.7.0-modbus-read-v1"
SERVER = "network.service.modbus-server@1"
CLIENT = "network.traffic.modbus-read@1"
KINDS = frozenset({SERVER, CLIENT})
APP = "sim.observers.SimModbus"


def source_apps(document):
    endpoints, addresses = ipv4_endpoints(document, KINDS, "MODBUS")
    apps = {}
    assigned = set()
    for owner, (kind, fact) in endpoints.items():
        data = fact["data"]
        app = {"typename": APP, "server": kind == SERVER, "localAddress": addresses[owner],
               "localPort": data["localPort"]}
        app["registerAddress"] = data["registerAddress"]
        if kind == SERVER:
            values = data["registerValues"].split(",")
            if not 1 <= len(values) <= 125 or any(
                not re.fullmatch("[0-9]{1,5}", v) or int(v) > 65535 for v in values
            ):
                raise DocumentError("INVALID_MODBUS_PROFILE", "Use 1–125 comma-separated unsigned 16-bit integers")
            if data["registerAddress"] + len(values) > 65536:
                raise DocumentError("INVALID_MODBUS_PROFILE", "Register bank exceeds address 65535")
            app["registerValues"] = data["registerValues"]
        else:
            app["quantity"] = data["quantity"]
            target = next((r["targetId"] for r in fact["references"] if r["role"] == "destination"), None)
            if target not in endpoints or endpoints[target][0] != SERVER or addresses[target] == addresses[owner]:
                raise DocumentError("INVALID_FACT_REFERENCE", "Select a Modbus server with a distinct IPv4 address")
            if target in assigned:
                raise DocumentError("INVALID_MODBUS_PROFILE", "This profile supports one read per server")
            assigned.add(target)
            start = duration_seconds(data["startTime"])
            if not 0 < start < duration_seconds(document["simulation"]["simTimeLimit"]):
                raise DocumentError("INVALID_MODBUS_PROFILE", "Schedule MODBUS inside the simulation")
            app.update(serverAddress=addresses[target], serverPort=endpoints[target][1]["data"]["localPort"],
                       startTime={"type": "duration", "value": data["startTime"]})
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
                                            binding_label="MODBUS")
    return replace(plan, settings=plan.settings + source_settings(document, plan, inventory))
