"""LDAPv3 search transactions between IPv4 StandardHosts."""
import re
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership, ipv4_endpoints

BINDING_ID = "inet-4.7.0-ldap-search-v1"
SERVER = "network.service.ldap-server@1"
CLIENT = "network.traffic.ldap-search@1"
KINDS = frozenset({SERVER, CLIENT})
APP = "sim.observers.SimLdap"


def source_apps(document):
    endpoints, addresses = ipv4_endpoints(document, KINDS, "LDAP")
    apps = {}
    assigned = set()
    for owner, (kind, fact) in endpoints.items():
        data = fact["data"]
        app = {"typename": APP, "server": kind == SERVER, "localAddress": addresses[owner],
               "localPort": data["localPort"]}
        dn = data["baseDn"]
        if len(dn) > 48 or not re.fullmatch(r"(?:cn|ou|dc)=[a-z0-9_-]+(?:,(?:cn|ou|dc)=[a-z0-9_-]+)*", dn.lower(), re.ASCII):
            raise DocumentError("INVALID_LDAP_PROFILE", "Use a simple DN such as cn=router,dc=lab,dc=test (max 48 characters)")
        app["baseDn"] = dn.lower()
        if kind == SERVER:
            text = data["description"]
            if not (1 <= len(text) <= 40 and text.isascii() and text.isprintable()):
                raise DocumentError("INVALID_LDAP_PROFILE", "Use 1–40 printable ASCII characters")
            app["description"] = text
        else:
            target = next((r["targetId"] for r in fact["references"] if r["role"] == "destination"), None)
            if target not in endpoints or endpoints[target][0] != SERVER or addresses[target] == addresses[owner]:
                raise DocumentError("INVALID_FACT_REFERENCE", "Select an LDAP server with a distinct IPv4 address")
            if target in assigned:
                raise DocumentError("INVALID_LDAP_PROFILE", "This profile supports one lookup per server")
            assigned.add(target)
            start = duration_seconds(data["startTime"])
            if not 0 < start < duration_seconds(document["simulation"]["simTimeLimit"]):
                raise DocumentError("INVALID_LDAP_PROFILE", "Schedule LDAP inside the simulation")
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
                                            binding_label="LDAP")
    return replace(plan, settings=plan.settings + source_settings(document, plan, inventory))
