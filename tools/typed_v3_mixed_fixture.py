"""Mixed protocol v3 experiments; actual protocol behavior lives in pinned INET."""
from __future__ import annotations

from tools.typed_v3_ospf_fixture import typed_ospf_document
from tools.typed_v3_ospf_negative_fixture import typed_ospf_area_mismatch_document
from tools.typed_v3_vlan_fixture import typed_vlan_document, typed_vlan_bad_tag_document


def ospf_icmp_document(*, area_mismatch: bool = False):
    """OSPF chooses forwarding; INET PingApp emits and measures traffic."""
    doc = typed_ospf_area_mismatch_document() if area_mismatch else typed_ospf_document()
    doc["id"] = "typed-v3-mixed-ospf-icmp-" + ("mismatch" if area_mismatch else "ok")
    doc["inetOverrides"]["settings"] = [
        setting for setting in doc["inetOverrides"]["settings"]
        if not (setting["scope"] == "module" and setting.get("moduleId") == "host-a"
                and (setting["path"] == "numApps" or setting["path"].startswith("app[")))
    ]
    doc["facts"].append({
        "id": "mixed-icmp-probe", "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "host-a",
        "data": {"destinationAddress": "192.168.2.2",
                 "startTime": "35s", "stopTime": "45s"},
        "references": [{"role": "destination", "targetId": "host-b"}],
    })
    return doc


def vlan_rstp_icmp_document(*, bad_tag: bool = False):
    """Three distinct typed adapters on the same Ethernet topology."""
    doc = typed_vlan_bad_tag_document() if bad_tag else typed_vlan_document()
    doc["id"] = "typed-v3-mixed-vlan-rstp-icmp-" + ("bad-tag" if bad_tag else "ok")
    doc["simulation"]["simTimeLimit"] = "30s"
    doc["inetOverrides"]["settings"] = [
        setting for setting in doc["inetOverrides"]["settings"]
        if not (setting["scope"] == "module"
                and setting.get("moduleId") in {"host-a", "host-b"}
                and (setting["path"] == "numApps" or setting["path"].startswith("app[")))
    ]
    # The pinned RSTP reference explicitly enables IEEE 802.2 LLC.
    # The older VLAN-only fixture sets it to empty. Replace this ONE
    # explicit setting with the verified service type, never infer it.
    llc = [setting for setting in doc["inetOverrides"]["settings"]
           if setting["scope"] == "pattern" and setting["pattern"] == "**"
           and setting["path"] == "llc.typename"]
    if len(llc) != 1 or llc[0]["value"] != "":
        raise ValueError("unexpected inherited VLAN-only LLC configuration")
    llc[0]["value"] = "Ieee8022Llc"
    # RSTP in INET 4.7.0 requires a network-level L2 configurator. The
    # positive standalone RSTP reference includes this exact NED module;
    # VLAN-only fixtures do not. Never infer or silently invent it at compile.
    doc["elements"].append({
        "id": "mixed-l2-config", "kind": "network.device",
        "properties": {"binding": {
            "engine": "inet",
            "nedType": "inet.linklayer.configurator.common.L2NetworkConfigurator",
            "nedName": "l2NetworkConfigurator",
            "gateSizes": {}, "parameters": {},
        }},
    })
    for switch in ("switch-a", "switch-b"):
        doc["facts"].append({
            "id": "mixed-rstp-" + switch,
            "kind": "network.layer2.stp.instance", "kindVersion": 1,
            "ownerId": switch, "data": {"protocol": "rstp"}, "references": [],
        })
    doc["facts"].append({
        "id": "mixed-vlan-icmp", "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "host-a",
        "data": {"destinationAddress": "10.42.0.2",
                 "startTime": "15s", "stopTime": "25s"},
        "references": [{"role": "destination", "targetId": "host-b"}],
    })
    return doc


def expectations(source: str, *, negative: bool = False):
    assertions = [
        {"moduleId": source, "moduleSuffix": "app[0]",
         "scalar": "Pings sent", "operator": ">=", "value": 5},
        {"moduleId": source, "moduleSuffix": "app[0]",
         "scalar": "pingRxSeq:count", "operator": "=" if negative else ">",
         "value": 0},
        {"moduleId": source, "moduleSuffix": "app[0]",
         "scalar": "ping loss rate (%)", "operator": "=",
         "value": 100 if negative else 0},
    ]
    return {"schemaVersion": 1, "assertions": assertions}
