"""Single-hop asynchronous BFD between IPv4 StandardHosts."""
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership, ipv4_endpoints

BINDING_ID = "inet-4.7.0-bfd-session-v1"
KINDS = frozenset({"network.protocol.bfd@1"})
APP = "sim.observers.SimBfd"


def source_apps(document):
    endpoints, addresses = ipv4_endpoints(document, KINDS, "BFD")
    active = {e["id"]: e["parentId"] for e in document["elements"]
              if e["kind"] == "network.interface" and e["properties"].get("adminState") == "up"}
    ports = {active[f["ownerId"]]: f["ownerId"] for f in document["facts"]
             if f["kind"] == "network.ipv4.address" and f["ownerId"] in active}
    links = {frozenset((r["sourceId"], r["targetId"])) for r in document["relations"]
             if r["kind"] == "network.physical-link"}
    peers = {host: fact["references"][0]["targetId"] for host, (_, fact) in endpoints.items()}
    apps = {}
    for host, (_, fact) in endpoints.items():
        peer = peers[host]
        if peer == host or peers.get(peer) != host or addresses[host] == addresses[peer]:
            raise DocumentError("INVALID_BFD_PROFILE", "BFD requires reciprocal peers with distinct addresses")
        if frozenset((ports[host], ports[peer])) not in links:
            raise DocumentError("INVALID_BFD_PROFILE", "Connect the two addressed BFD interfaces directly")
        data = fact["data"]
        pause, resume = data["pauseSecond"], data["resumeSecond"]
        if (pause or resume) and not 0 < pause < resume < duration_seconds(document["simulation"]["simTimeLimit"]):
            raise DocumentError("INVALID_BFD_PROFILE", "Use 0/0 or a transmit pause inside the simulation")
        apps[host] = [{"typename": APP, "peerAddress": addresses[peer],
                       "discriminator": data["discriminator"], "intervalMs": data["intervalMs"],
                       "multiplier": data["multiplier"], "pauseSecond": pause, "resumeSecond": resume}]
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
                                            binding_label="BFD")
    return replace(plan, settings=plan.settings + source_settings(document, plan, inventory))
