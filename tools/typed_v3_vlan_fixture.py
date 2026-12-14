"""Proven G3 802.1Q policy, migrated to explicit versioned v3 source facts."""
from __future__ import annotations

import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def typed_vlan_document():
    # Direct, reviewable canonical v3 source; no product-time v1/v2 bridge.
    doc=json.loads((ROOT/"tests/fixtures/v3/native-base/vlan-two-switch.json").read_text(encoding="utf-8"))
    if "migrationMetadata" in doc:
        raise ValueError("canonical v3 VLAN source must not carry migration provenance")
    # This native v3 product fixture does not inherit legacy G3 catalogue approval.
    doc["id"]="typed-v3-vlan-two-switch"
    # Convert only the known explicit IPv4 configurator addresses.
    doc["facts"].extend([
        {"id":"vlan-ip-host-a","kind":"network.ipv4.address","kindVersion":1,
         "ownerId":next(e["id"] for e in doc["elements"]
                        if e["kind"]=="network.interface" and e["parentId"]=="host-a"),
         "data":{"address":"10.42.0.1","prefixLength":24},"references":[]},
        {"id":"vlan-ip-host-b","kind":"network.ipv4.address","kindVersion":1,
         "ownerId":next(e["id"] for e in doc["elements"]
                        if e["kind"]=="network.interface" and e["parentId"]=="host-b"),
         "data":{"address":"10.42.0.2","prefixLength":24},"references":[]},
    ])
    policies={}
    settings=[]
    names={
        "bridging.vlanPolicy.inboundFilter.acceptedVlanIds":"inboundFilter",
        "bridging.vlanPolicy.outboundFilter.acceptedVlanIds":"outboundFilter",
        "bridging.vlanPolicy.outboundMapper.mappedVlanIds":"outboundMapper",
    }
    for entry in doc["inetOverrides"]["settings"]:
        path=entry["path"]
        if path=="config" and entry["scope"]=="module" and entry.get("moduleId")=="configurator":
            continue
        if path.startswith("bridging.vlanPolicy."):
            if entry["scope"]!="module":
                raise ValueError("unexpected global VLAN policy in the G3 reference")
            device=entry["moduleId"]
            if path=="bridging.vlanPolicy.typename":
                if entry["value"]!="VlanPolicyLayer":
                    raise ValueError("unexpected VLAN policy type in G3 reference")
                continue
            if path not in names:
                raise ValueError("unsupported VLAN configuration field: "+path)
            policies.setdefault(device,{})[names[path]]=entry["value"]["value"]
            continue
        settings.append(entry)
    doc["inetOverrides"]["settings"]=settings
    for device,config in sorted(policies.items()):
        doc["facts"].append({
            "id":"vlan-policy-"+device,
            "kind":"network.layer2.vlan.policy","kindVersion":1,
            "ownerId":device,"data":config,"references":[],
        })
    return doc

def typed_vlan_bad_tag_document():
    """Configured host-b egress VLAN 81 is rejected by switch-b ingress VLAN 42."""
    doc = typed_vlan_document()
    doc["id"] = "typed-v3-vlan-bad-tag"
    fact = next(f for f in doc["facts"] if f["id"] == "vlan-policy-host-b")
    fact["data"]["outboundMapper"]["eth0"]["-1"] = 81
    fact["data"]["outboundFilter"]["eth0"] = [81]
    return doc
