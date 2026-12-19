"""TFTP octet reads between IPv4 StandardHosts."""
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership, ipv4_endpoints

BINDING_ID = "inet-4.7.0-tftp-read-v1"
SERVER = "network.service.tftp-server@1"
CLIENT = "network.traffic.tftp-read@1"
KINDS = frozenset({SERVER, CLIENT})
APP = "sim.observers.SimTftp"


def source_apps(document):
    endpoints, addresses = ipv4_endpoints(document, KINDS, "TFTP")
    apps = {}
    busy = set()
    for owner, (kind, fact) in endpoints.items():
        data = fact["data"]
        name = data["fileName"]
        if not (1 <= len(name) <= 127 and name.isascii() and name.isprintable() and name.strip()):
            raise DocumentError("INVALID_TFTP_PROFILE", "Use a printable ASCII file name of 1–127 bytes")
        app = {"typename": APP, "server": kind == SERVER, "fileName": name}
        if kind == SERVER:
            text = data["fileText"]
            if len(text) > 8192 or not text.isascii() or any(
                not ch.isprintable() and ch != "\n" for ch in text
            ):
                raise DocumentError("INVALID_TFTP_PROFILE", "Use up to 8192 ASCII bytes with LF line breaks")
            app["fileText"] = text
        else:
            target = next((r["targetId"] for r in fact["references"] if r["role"] == "destination"), None)
            if target not in endpoints or endpoints[target][0] != SERVER or target in busy:
                raise DocumentError("INVALID_FACT_REFERENCE", "Select a dedicated TFTP server for each client")
            busy.add(target)
            start = duration_seconds(data["startTime"])
            if not 0 < start < duration_seconds(document["simulation"]["simTimeLimit"]):
                raise DocumentError("INVALID_TFTP_PROFILE", "Schedule TFTP inside the simulation")
            app.update(serverAddress=addresses[target], startTime={"type": "duration", "value": data["startTime"]})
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
                                            binding_label="TFTP")
    return replace(plan, settings=plan.settings + source_settings(document, plan, inventory))
