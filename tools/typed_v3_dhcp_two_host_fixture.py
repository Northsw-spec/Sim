"""Source-controlled legacy-v1 native research, never a v3 DHCP adapter.

Build an actual EthernetSwitch with two independent StandardHost DHCP
clients. The first client owns .100 before a second, separate client's
Option-50 DISCOVER deliberately requests .100 after t=2s.
"""
from __future__ import annotations

import copy

from tools.typed_v3_dhcp_native_fixture import (
    CLIENT_TYPE, ETH, ETH_INTERFACE, SERVER_IP, native_dhcp_document,
)

SWITCH = "inet.node.ethernet.EthernetSwitch"
CLAIMANT = "challenger"
CLAIMANT_START = "2s"
MAX_TIME = "3s"


def native_two_host_dhcp_document() -> dict:
    document = copy.deepcopy(native_dhcp_document())
    document["id"] = "legacy-inet-dhcp-two-physical-host-collision"
    document["simTimeLimit"] = MAX_TIME
    document["modules"].extend([
        {
            "id": CLAIMANT, "nedType": CLIENT_TYPE, "nedName": CLAIMANT,
            "gateSizes": {"ethg": 1}, "parameters": {"numApps": 1},
        },
        {
            "id": "switch", "nedType": SWITCH, "nedName": "switch",
            "gateSizes": {"ethg": 3},
            "parameters": {"numEthInterfaces": 3},
        },
    ])
    document["links"] = [
        {
            "id": "switch-server",
            "source": {"moduleId": "switch", "gate": "ethg", "index": 0},
            "destination": {"moduleId": "server", "gate": "ethg", "index": 0},
            "channelType": ETH, "channelParameters": {},
        },
        {
            "id": "switch-owner",
            "source": {"moduleId": "switch", "gate": "ethg", "index": 1},
            "destination": {"moduleId": "client", "gate": "ethg", "index": 0},
            "channelType": ETH, "channelParameters": {},
        },
        {
            "id": "switch-claimant",
            "source": {"moduleId": "switch", "gate": "ethg", "index": 2},
            "destination": {"moduleId": CLAIMANT, "gate": "ethg", "index": 0},
            "channelType": ETH, "channelParameters": {},
        },
    ]
    doc_settings = document["settings"]
    config = [s for s in doc_settings if s.get("moduleId") == "configurator"
              and s["path"] == "config"]
    if len(config) != 1:
        raise RuntimeError("two-host research lost original static address authority")
    original_xml = config[0]["value"]["value"]
    needle = '<interface hosts="client" names="eth0" />'
    if original_xml.count(needle) != 1:
        raise RuntimeError("unexpected client unaddressed interface contract")
    config[0]["value"]["value"] = original_xml.replace(
        needle, needle + '<interface hosts="challenger" names="eth0" />')
    doc_settings.extend([
        {
            "scope": "module", "moduleId": CLAIMANT,
            "path": "app[0].typename", "value": "DhcpClient",
        },
        {
            "scope": "module", "moduleId": CLAIMANT,
            "path": "app[0].interface", "value": ETH_INTERFACE,
        },
        {
            "scope": "module", "moduleId": CLAIMANT,
            "path": "app[0].startTime",
            "value": {"type": "duration", "value": CLAIMANT_START},
        },
    ])
    return document
