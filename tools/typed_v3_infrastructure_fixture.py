"""Pinned INET 4.7 infrastructure-Wi-Fi bridge research, source-authored.

This fixture tests an actual WirelessHost -> AccessPoint -> Ethernet-host
path, with a matching versus nonmatching STA SSID. It does NOT claim an
independently observed association handshake, IEEE 802.11 frame-level
proof, or a product-level SSID configuration fact.

One physical Eth100M cable exists ONLY between AP and wired sink.
Wireless medium connectivity is never fabricated as an OMNeT++ cable.
"""
from __future__ import annotations

RADIO = "inet.physicallayer.wireless.ieee80211.packetlevel.Ieee80211ScalarRadioMedium"
AP = "inet.node.wireless.AccessPoint"
WIFI_STA = "inet.node.inet.WirelessHost"
WIRED_HOST = "inet.node.inet.StandardHost"
CONFIG = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
ETH_CHANNEL = "inet.node.ethernet.Eth100M"
SSID = "SimLabInfrastructure"


def infrastructure_document(*, ssid_mismatch: bool = False) -> dict:
    def device(identity: str, kind: str, name: str, *,
               x: int | None = None, gates: dict | None = None,
               params: dict | None = None) -> dict:
        binding = {
            "engine": "inet", "nedType": kind, "nedName": name,
            "gateSizes": gates if gates is not None else {},
            "parameters": params if params is not None else {},
        }
        if x is not None:
            binding["nedPosition"] = {"x": x, "y": 120}
        return {"id": identity, "kind": "network.device",
                "properties": {"binding": binding}}

    def module(identity: str, kind: str, name: str) -> dict:
        return {"id": identity, "kind": "network.module",
                "properties": {"binding": {
                    "engine": "inet", "nedType": kind, "nedName": name,
                    "gateSizes": {}, "parameters": {},
                }}}

    def eth_port(identity: str, owner: str) -> dict:
        return {"id": identity, "kind": "network.interface",
                "parentId": owner, "properties": {
                    "mediaKind": "network.ethernet", "adminState": "up",
                    "binding": {"gate": "ethg", "index": 0},
                }}

    def setting(identity: str, path: str, value: object) -> dict:
        return {"scope": "module", "moduleId": identity, "path": path, "value": value}

    duration = lambda value: {"type": "duration", "value": value}
    quantity = lambda value: {"type": "quantity", "value": value}

    return {
        "schemaVersion": 3,
        "id": ("v3-infra-ssid-mismatch" if ssid_mismatch
               else "v3-infra-ssid-matched"),
        "revision": 0,
        "elements": [
            device("host-a", WIFI_STA, "hostA", x=180,
                   params={"numWlanInterfaces": 1, "numApps": 1}),
            device("access-point", AP, "accessPoint", x=220,
                   gates={"ethg": 1}, params={"numWlanInterfaces": 1}),
            device("host-b", WIRED_HOST, "hostB",
                   gates={"ethg": 1}, params={"numApps": 1}),
            module("medium", RADIO, "radioMedium"),
            module("ip-config", CONFIG, "configurator"),
            eth_port("ap-eth0", "access-point"),
            eth_port("host-b-eth0", "host-b"),
        ],
        "relations": [{
            "id": "ap-to-wired",
            "kind": "network.physical-link",
            "sourceId": "ap-eth0", "targetId": "host-b-eth0",
            "properties": {"channelType": ETH_CHANNEL, "channelParameters": {}},
        }],
        # Explicitly native INET NED/INI *research*, not typed IPv4/SSID facts.
        "facts": [],
        "simulation": {"simTimeLimit": "16s", "seed": 17},
        "inetOverrides": {"status": "NOT_SEMANTICALLY_BOUND", "settings": [
            *[setting(device_id, path, value)
              for device_id in ("host-a", "access-point")
              for path, value in (
                  ("mobility.typename", "StationaryMobility"),
                  ("mobility.initFromDisplayString", True),
                  ("mobility.updateFromDisplayString", False),
              )],
            setting("host-a", "wlan[0].mgmt.typename", "Ieee80211MgmtSta"),
            setting("host-a", "wlan[0].agent.typename", "Ieee80211AgentSta"),
            setting("host-a", "wlan[0].agent.defaultSsid",
                    "SimLabWrongSsid" if ssid_mismatch else SSID),
            setting("access-point", "wlan[0].mgmt.typename", "Ieee80211MgmtAp"),
            setting("access-point", "wlan[0].mgmt.ssid", SSID),
            setting("access-point", "wlan[0].mgmt.numAuthSteps", 2),
            setting("host-a", "app[0].typename", "UdpBasicApp"),
            setting("host-a", "app[0].destAddresses", "hostB"),
            setting("host-a", "app[0].destPort", 1000),
            setting("host-a", "app[0].messageLength", quantity("100B")),
            setting("host-a", "app[0].sendInterval", duration("250ms")),
            setting("host-a", "app[0].startTime", duration("5s")),
            setting("host-a", "app[0].stopTime", duration("14s")),
            setting("host-b", "app[0].typename", "UdpSink"),
            setting("host-b", "app[0].localPort", 1000),
            # GlobalArp is research-only; these cases DO NOT prove
            # ordinary wireless ARP exchange or 802.11 handshake frames.
            {"scope": "pattern", "pattern": "**",
             "path": "arp.typename", "value": "GlobalArp"},
        ]},
    }


def infrastructure_expectations(*, ssid_mismatch: bool = False) -> dict:
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "packetSent:count", "operator": ">=", "value": 4},
        {"moduleId": "host-b", "moduleSuffix": "app[0]",
         "scalar": "packetReceived:count",
         "operator": "=" if ssid_mismatch else ">=",
         "value": 0 if ssid_mismatch else 4},
        # Native INET WLAN station management agent stats, not fabricated
        # association messages or an inferred PHY/MAC packet trace.
        # Positive: 3 management command confirmations accepted, none
        # rejected. SSID mismatch: no accepted confirmations, repeated
        # unsuccessful requests. The pinned evidence archive originally
        # observed (sent, accepted, dropped) = (3,3,0) vs (40,0,39).
        {"moduleId": "host-a", "moduleSuffix": "wlan[0].agent",
         "scalar": "sentRequest:count", "operator": ">=", "value": 3},
        {"moduleId": "host-a", "moduleSuffix": "wlan[0].agent",
         "scalar": "acceptConfirm:count",
         "operator": "=" if ssid_mismatch else ">=",
         "value": 0 if ssid_mismatch else 3},
        {"moduleId": "host-a", "moduleSuffix": "wlan[0].agent",
         "scalar": "dropConfirm:count",
         "operator": ">=" if ssid_mismatch else "=",
         "value": 3 if ssid_mismatch else 0},
    ]}



def infrastructure_pcap_document(*, ssid_mismatch: bool = False) -> dict:
    """Normal INET infrastructure source; the runner exclusively owns PCAP.

    No native PCAP INI setting is permissible inside any source document.
    Runner-owned record_wifi_pcap is an explicit, bounded external opt-in.
    """
    doc = infrastructure_document(ssid_mismatch=ssid_mismatch)
    doc["id"] = ("v3-infra-wifi-pcap-ssid-mismatch" if ssid_mismatch
                 else "v3-infra-wifi-pcap-ssid-matched")
    return doc


def infrastructure_native_arp_document(*, ssid_mismatch: bool = False) -> dict:
    """Isolate real INET IPv4 Arp traffic, not the GlobalArp shared oracle.

    The topology/seed/SSID/traffic stay the same as the prior positive and
    negative experiments. The sole protocol substitution is Arp rather
    than GlobalArp; only the station SSID differs between these two cases.
    """
    doc = infrastructure_document(ssid_mismatch=ssid_mismatch)
    doc["id"] = ("v3-infra-native-arp-wrong-ssid" if ssid_mismatch
                 else "v3-infra-native-arp-matched-ssid")
    configured = [
        setting for setting in doc["inetOverrides"]["settings"]
        if setting["path"] == "arp.typename"
    ]
    if (len(configured) != 1
            or configured[0].get("scope") != "pattern"
            or configured[0].get("pattern") != "**"
            or configured[0].get("value") != "GlobalArp"):
        raise ValueError("unexpected inherited ARP override")
    # Explicit INET's real local Arp (not GlobalArp). This pins the
    # research-mode module type even if future upstream defaults change.
    configured[0]["value"] = "Arp"
    return doc


def infrastructure_native_arp_expectations(*, ssid_mismatch: bool = False) -> dict:
    """The original UDP + association negative controls, with local ARP.

    Native ARP counters and *captured Ethernet frame bytes* are verified
    separately after the same engine run's raw manifest SHA replay.
    """
    rubric = infrastructure_expectations(ssid_mismatch=ssid_mismatch)
    rubric["assertions"].extend([
        # An unassociated STA does not even initiate native local ARP:
        # original negative engine proof observed 0 requests and 0
        # resolution attempts (versus one successful exchange when paired).
        {"moduleId": "host-a", "moduleSuffix": "ipv4.arp",
         "scalar": "arpRequestSent:count",
         "operator": "=" if ssid_mismatch else ">=",
         "value": 0 if ssid_mismatch else 1},
        {"moduleId": "host-b", "moduleSuffix": "ipv4.arp",
         "scalar": "arpReplySent:count",
         "operator": "=" if ssid_mismatch else ">=",
         "value": 0 if ssid_mismatch else 1},
    ])
    return rubric
