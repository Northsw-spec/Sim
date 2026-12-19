"""SMTP mail transactions between IPv4 StandardHosts."""
import re
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership, ipv4_endpoints

BINDING_ID = "inet-4.7.0-smtp-send-v1"
SERVER = "network.service.smtp-server@1"
CLIENT = "network.traffic.smtp-send@1"
KINDS = frozenset({SERVER, CLIENT})
APP = "sim.observers.SimSmtp"


def source_apps(document):
    endpoints, addresses = ipv4_endpoints(document, KINDS, "SMTP")
    apps = {}
    assigned = set()
    for owner, (kind, fact) in endpoints.items():
        data = fact["data"]
        app = {"typename": APP, "server": kind == SERVER, "localAddress": addresses[owner],
               "localPort": data["localPort"]}
        for field in (("mailbox",) if kind == SERVER else ("mailbox", "senderAddress")):
            address = data[field]
            if not re.fullmatch(r"[a-zA-Z0-9_+-]{1,64}@[a-zA-Z0-9-]{1,63}(?:[.][a-zA-Z0-9-]{1,63})+", address) or len(address) > 254:
                raise DocumentError("INVALID_SMTP_PROFILE", "Use a simple ASCII mailbox such as user@example.test")
            local, domain = address.split("@")
            if any(label.startswith("-") or label.endswith("-") for label in domain.split(".")):
                raise DocumentError("INVALID_SMTP_PROFILE", "Invalid SMTP domain label")
            app[field] = local + "@" + domain.lower()
        if kind == CLIENT:
            text = data["messageText"]
            if not (1 <= len(text) <= 900 and text.isascii() and text.isprintable()):
                raise DocumentError("INVALID_SMTP_PROFILE", "Use 1–900 printable ASCII characters")
            app["messageText"] = text
            target = next((r["targetId"] for r in fact["references"] if r["role"] == "destination"), None)
            if target not in endpoints or endpoints[target][0] != SERVER or addresses[target] == addresses[owner]:
                raise DocumentError("INVALID_FACT_REFERENCE", "Select an SMTP server with a distinct IPv4 address")
            if target in assigned:
                raise DocumentError("INVALID_SMTP_PROFILE", "This profile supports one SMTP transaction per server")
            assigned.add(target)
            start = duration_seconds(data["startTime"])
            if not 0 < start < duration_seconds(document["simulation"]["simTimeLimit"]):
                raise DocumentError("INVALID_SMTP_PROFILE", "Schedule SMTP inside the simulation")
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
                                            binding_label="SMTP")
    return replace(plan, settings=plan.settings + source_settings(document, plan, inventory))
