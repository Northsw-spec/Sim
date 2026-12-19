"""Link-local multicast name resolution between IPv4 StandardHosts."""
import re
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership, ipv4_endpoints

BINDING_ID = "inet-4.7.0-llmnr-lookup-v1"
SERVER = "network.service.llmnr-responder@1"
CLIENT = "network.traffic.llmnr-lookup@1"
KINDS = frozenset({SERVER, CLIENT})
APP = "sim.observers.SimLlmnr"


def source_apps(document):
    endpoints, addresses = ipv4_endpoints(document, KINDS, "LLMNR")
    interfaces = {e["id"]: e for e in document["elements"]
                  if e["kind"] == "network.interface" and e["properties"].get("adminState") == "up"}
    ports = {interfaces[f["ownerId"]]["parentId"]: interfaces[f["ownerId"]]
             for f in document["facts"] if f["kind"] == "network.ipv4.address" and f["ownerId"] in interfaces}
    apps = {}
    for host, (kind, fact) in endpoints.items():
        data = fact["data"]
        label = data["hostLabel"]
        if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label):
            raise DocumentError("INVALID_LLMNR_PROFILE", "Supply a single hostname label without a domain suffix")
        port = ports[host]["properties"]
        binding = port.get("binding", {})
        if port.get("mediaKind") != "network.ethernet" or binding.get("gate") != "ethg" or "index" not in binding:
            raise DocumentError("INVALID_LLMNR_PROFILE", "LLMNR requires an addressed Ethernet interface")
        app = {"typename": APP, "responder": kind == SERVER, "hostLabel": label.lower(),
               "interfaceName": "eth" + str(binding["index"]), "localAddress": addresses[host]}
        if kind == CLIENT:
            start = duration_seconds(data["startTime"])
            if not 0 < start < duration_seconds(document["simulation"]["simTimeLimit"]):
                raise DocumentError("INVALID_LLMNR_PROFILE", "Schedule lookup inside the simulation")
            app["startTime"] = {"type": "duration", "value": data["startTime"]}
        apps[host] = [app]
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
                                            binding_label="LLMNR")
    return replace(plan, settings=plan.settings + source_settings(document, plan, inventory))
