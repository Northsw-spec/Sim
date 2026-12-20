"""RTP PCMU streams between IPv4 StandardHosts."""
from dataclasses import replace
from decimal import Decimal
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership, ipv4_endpoints

BINDING_ID = "inet-4.7.0-rtp-pcmu-v1"
RECEIVER = "network.service.rtp-receiver@1"
SENDER = "network.traffic.rtp-pcmu@1"
RTCP = "network.traffic.rtp-rtcp-pcmu@1"
IPFIX = "network.traffic.rtp-ipfix-pcmu@1"
NETFLOW = "network.traffic.rtp-netflow9-pcmu@1"
KINDS = frozenset({RECEIVER, SENDER, RTCP, IPFIX, NETFLOW})
APP = "sim.observers.SimRtp"


def source_apps(document):
    endpoints, addresses = ipv4_endpoints(document, KINDS, "RTP")
    apps = {}
    assigned = set()
    controls = {}
    for owner, (kind, fact) in endpoints.items():
        data = fact["data"]
        app = {"typename": APP, "receiver": kind == RECEIVER, "localAddress": addresses[owner],
               "localPort": data["localPort"]}
        if kind in (SENDER, RTCP, IPFIX, NETFLOW):
            target = next((r["targetId"] for r in fact["references"] if r["role"] == "destination"), None)
            if target not in endpoints or endpoints[target][0] != RECEIVER or addresses[target] == addresses[owner]:
                raise DocumentError("INVALID_FACT_REFERENCE", "Select an RTP receiver with a distinct IPv4 address")
            if target in assigned:
                raise DocumentError("INVALID_RTP_PROFILE", "Use a separate RTP receiver for each stream")
            assigned.add(target)
            if kind == SENDER:
                # A plain stream also has a known source, without a reporting socket.
                controls[target] = dict(controlPeer=addresses[owner], mediaPeerPort=data["localPort"])
            else:
                src, dst = data["senderControlPort"], data["receiverControlPort"]
                media_port = endpoints[target][1]["data"]["localPort"]
                if src == data["localPort"] or dst == media_port:
                    code = {IPFIX: "INVALID_IPFIX_PROFILE", NETFLOW: "INVALID_NETFLOW_PROFILE",
                            RTCP: "INVALID_RTCP_PROFILE"}[kind]
                    raise DocumentError(code,
                                        "Use different media and reporting ports on each host")
                controls[owner] = dict(controlPort=src, peerControlPort=dst, controlPeer=addresses[target],
                                       mediaPeerPort=media_port, reportSeconds=data["reportSeconds"])
                controls[target] = dict(controlPort=dst, peerControlPort=src, controlPeer=addresses[owner],
                                        mediaPeerPort=data["localPort"], reportSeconds=data["reportSeconds"])
                if kind in (IPFIX, NETFLOW):
                    key = "observationDomain" if kind == IPFIX else "netflowSourceId"
                    for host in (owner, target):
                        controls[host][key] = data[key]
            app["packetCount"] = data["packetCount"]
            start = duration_seconds(data["startTime"])
            last = start + Decimal("0.020") * (data["packetCount"] - 1)
            if start <= 0 or last >= duration_seconds(document["simulation"]["simTimeLimit"]):
                raise DocumentError("INVALID_RTP_PROFILE", "Schedule all RTP frames inside the simulation")
            app.update(receiverAddress=addresses[target], receiverPort=endpoints[target][1]["data"]["localPort"],
                       startTime={"type": "duration", "value": data["startTime"]})
        apps[owner] = [app]
    for host, settings in controls.items():
        apps[host][0].update(settings)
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
                                            binding_label="RTP")
    return replace(plan, settings=plan.settings + source_settings(document, plan, inventory))
