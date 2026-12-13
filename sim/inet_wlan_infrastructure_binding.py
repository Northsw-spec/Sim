"""One stationary INET 4.7.0 infrastructure BSS with an Ethernet uplink."""

from dataclasses import replace
import re

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .inet_wlan_interface_binding import ACCESS_POINT, INFRASTRUCTURE_STATION, INFRASTRUCTURE_KIND
from .inet_wireless_boundary import SCALAR_MEDIUM, STATIONARY_SETTINGS, WIRELESS_NODES

BINDING_ID = "inet-4.7.0-wlan-infrastructure-v1"
KIND = INFRASTRUCTURE_KIND
KINDS = frozenset({KIND + "@1"})
SETTINGS = {
    ACCESS_POINT: {
        "wlan[0].mgmt.typename": "Ieee80211MgmtAp",
        "wlan[0].agent.typename": "",
    },
    INFRASTRUCTURE_STATION: {
        "wlan[0].mgmt.typename": "Ieee80211MgmtSta",
        "wlan[0].agent.typename": "Ieee80211AgentSta",
    },
}
SSID_PATHS = {
    ACCESS_POINT: "wlan[0].mgmt.ssid",
    INFRASTRUCTURE_STATION: "wlan[0].agent.defaultSsid",
}
CLAIMS = frozenset({
    *SSID_PATHS.values(), "wlan[0].mgmt.typename", "wlan[0].agent.typename",
    "wlan[0].radio.bandName", "wlan[0].radio.channelNumber",
    "wlan[0].agent.channelsToScan", "wlan[0].mac.address",
})


def source_wlan_infrastructure_settings(document, plan, inventory):
    """Bind the explicit radio configuration and let INET perform association."""
    nodes = {node.identity: node for node in plan.nodes}
    owners = {}
    addresses = set()
    ssids = set()
    settings = []
    for fact in document["facts"]:
        if fact["kind"] != KIND or fact["kindVersion"] != 1:
            continue
        owner = fact["ownerId"]
        node = nodes.get(owner)
        if node is None or node.ned_type not in SETTINGS or node.ned_type in owners:
            raise DocumentError("UNSUPPORTED_WLAN_PROFILE",
                                "infrastructure WLAN requires one WirelessHost and one AccessPoint")
        owners[node.ned_type] = owner
        data = fact["data"]
        # The INET station agent tokenizes defaultSsid on whitespace.
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", data["ssid"]):
            raise DocumentError("INVALID_WLAN_SSID", "expected a single 1–32 byte SSID token")
        ssids.add(data["ssid"])
        address = data["macAddress"].lower()
        if (not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", address)
                or int(address[:2], 16) & 1 or address == "00:00:00:00:00:00"
                or address in addresses):
            raise DocumentError("INVALID_WLAN_MAC", "WLAN requires distinct nonzero unicast MAC addresses")
        addresses.add(address)
        values = {
            **SETTINGS[node.ned_type],
            SSID_PATHS[node.ned_type]: data["ssid"],
            "wlan[0].radio.bandName": data["band"],
            "wlan[0].radio.channelNumber": data["channelIndex"],
            "wlan[0].mac.address": address,
        }
        if node.ned_type == INFRASTRUCTURE_STATION:
            values["wlan[0].agent.channelsToScan"] = str(data["channelIndex"])
        settings.extend(EngineSetting("module", path, value, module_id=owner)
                        for path, value in values.items())

    if not settings:
        return ()
    if owners.keys() != SETTINGS.keys() or {
        node.identity for node in plan.nodes if node.ned_type in WIRELESS_NODES
    } != set(owners.values()):
        raise DocumentError("UNSUPPORTED_WLAN_PROFILE", "declare both the station and AP WLAN facts")
    if len(ssids) != 1:
        raise DocumentError("UNSUPPORTED_WLAN_PROFILE",
                            "this single-BSS profile requires the same explicit SSID on both radios")
    media = [node for node in plan.nodes if node.ned_type == SCALAR_MEDIUM]
    if len(media) != 1 or media[0].parameters or media[0].gate_sizes:
        raise DocumentError("UNSUPPORTED_WLAN_PROFILE",
                            "infrastructure WLAN requires the unmodified scalar radio medium")
    ap = owners[ACCESS_POINT]
    ports = [element for element in document["elements"]
             if element["kind"] == "network.interface"
             and element.get("parentId") in owners.values()]
    for owner in owners.values():
        logical_ports = [port for port in ports if port["parentId"] == owner
                         and port["properties"]["mediaKind"] == "network.wlan"]
        if len(logical_ports) != 1:
            raise DocumentError("UNSUPPORTED_WLAN_PROFILE", "each radio requires one explicit WLAN interface")
    uplinks = [link for link in plan.connections
               if any(endpoint.node_id == ap and endpoint.gate == "ethg"
                      for endpoint in (link.source, link.target))]
    if len(uplinks) != 1 or nodes[ap].gate_sizes != {"ethg": 1}:
        raise DocumentError("UNSUPPORTED_WLAN_PROFILE", "AP requires one explicit Ethernet uplink")
    station = owners[INFRASTRUCTURE_STATION]
    if nodes[station].gate_sizes:
        raise DocumentError("UNSUPPORTED_WLAN_PROFILE", "station supports only its declared radio")
    for setting in document["inetOverrides"]["settings"]:
        if (setting["scope"] != "module"
                or setting["moduleId"] == media[0].identity
                or (setting["moduleId"] in owners.values()
                    and setting["path"] not in STATIONARY_SETTINGS)):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "typed infrastructure WLAN forbids competing radio overrides")
    for owner in owners.values():
        if set(nodes[owner].parameters) != {"numWlanInterfaces"}:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "typed infrastructure WLAN owns radio configuration")
    return tuple(settings)


def project_wlan_infrastructure(document, plan: EngineIR, inventory) -> EngineIR:
    return replace(plan, settings=plan.settings + source_wlan_infrastructure_settings(
        document, plan, inventory))
