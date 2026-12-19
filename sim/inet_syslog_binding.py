"""Syslog message delivery between IPv4 StandardHosts."""
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership, ipv4_endpoints

BINDING_ID = "inet-4.7.0-syslog-udp-v1"
SERVER = "network.service.syslog-collector@1"
CLIENT = "network.traffic.syslog-send@1"
KINDS = frozenset({SERVER, CLIENT})
APP = "sim.observers.SimSyslog"


def source_apps(document):
    endpoints, addresses = ipv4_endpoints(document, KINDS, "SYSLOG")
    apps = {}
    for owner, (kind, fact) in endpoints.items():
        data = fact["data"]
        if kind == SERVER:
            app = {"typename": APP, "server": True, "maxSeverity": data["maxSeverity"]}
        else:
            target = next((r["targetId"] for r in fact["references"] if r["role"] == "destination"), None)
            if target not in endpoints or endpoints[target][0] != SERVER:
                raise DocumentError("INVALID_FACT_REFERENCE", "Select a Syslog collector as destination")
            start = duration_seconds(data["startTime"])
            horizon = duration_seconds(document["simulation"]["simTimeLimit"])
            if start <= 0 or start + data["messageCount"] - 1 >= horizon:
                raise DocumentError("INVALID_SYSLOG_PROFILE", "All Syslog messages must be scheduled inside the simulation")
            message = data["messageText"]
            if not (1 <= len(message) <= 320 and message.isascii() and message.isprintable() and message.strip()):
                raise DocumentError("INVALID_SYSLOG_PROFILE", "Use 1–320 printable ASCII characters for Syslog")
            app = {"typename": APP, "server": False, "serverAddress": addresses[target],
                   "senderAddress": addresses[owner], "facility": data["facility"],
                   "severity": data["severity"], "messageText": message,
                   "messageCount": data["messageCount"], "startTime": {"type": "duration", "value": data["startTime"]}}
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
                                            binding_label="SYSLOG")
    return replace(plan, settings=plan.settings + source_settings(document, plan, inventory))
