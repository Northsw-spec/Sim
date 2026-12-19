"""SNMPv2c system group sampling between IPv4 StandardHosts."""
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership, ipv4_endpoints

BINDING_ID = "inet-4.7.0-snmpv2c-udp-v1"
SERVER = "network.service.snmp-agent@1"
CLIENT = "network.traffic.snmp-get@1"
KINDS = frozenset({SERVER, CLIENT})
APP = "sim.observers.SimSnmp"


def source_apps(document):
    endpoints, addresses = ipv4_endpoints(document, KINDS, "SNMP")
    apps = {}
    for owner, (kind, fact) in endpoints.items():
        data = fact["data"]
        if kind == SERVER:
            name = data["systemName"]
            if not (1 <= len(name) <= 48 and name.isascii()
                    and all(c.isalnum() or c in ".-_" for c in name)):
                raise DocumentError("INVALID_SNMP_PROFILE", "Use a system name of 1–48 ASCII letters, digits, dots, underscores or hyphens")
            app = {"typename": APP, "server": True, "systemName": data["systemName"]}
        else:
            target = next((r["targetId"] for r in fact["references"] if r["role"] == "destination"), None)
            if target not in endpoints or endpoints[target][0] != SERVER:
                raise DocumentError("INVALID_FACT_REFERENCE", "Select an IPv4 SNMP agent as destination")
            start = duration_seconds(data["startTime"])
            horizon = duration_seconds(document["simulation"]["simTimeLimit"])
            if start <= 0 or start + data["intervalSeconds"] * (data["samples"] - 1) >= horizon:
                raise DocumentError("INVALID_SNMP_PROFILE", "All SNMP polls must start inside the simulation")
            app = {"typename": APP, "server": False, "serverAddress": addresses[target],
                   "intervalSeconds": data["intervalSeconds"], "samples": data["samples"],
                    "startTime": {"type": "duration", "value": data["startTime"]}}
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
                                            binding_label="SNMP")
    return replace(plan, settings=plan.settings + source_settings(document, plan, inventory))
