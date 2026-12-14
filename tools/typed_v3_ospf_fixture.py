"""Explicit v3 OSPF routing fixture derived from a pinned, independently run G3 case."""
from __future__ import annotations
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def typed_ospf_document():
    # Direct, reviewable canonical v3 source; no product-time v1/v2 bridge.
    doc=json.loads((ROOT/"tests/fixtures/v3/native-base/ospfv2-path.json").read_text(encoding="utf-8"))
    if "migrationMetadata" in doc:
        raise ValueError("canonical v3 OSPF source must not carry migration provenance")
    # This native v3 product fixture does not inherit legacy G3 catalogue approval.
    doc["id"]="typed-v3-ospfv2-path"
    doc["inetOverrides"]["settings"]=[
        item for item in doc["inetOverrides"]["settings"]
        if not (item["path"]=="config" and item["scope"]=="module" and item.get("moduleId")=="configurator")
        and item["path"]!="ospf.ospfConfig"
    ]
    address_rows=[
        ("host-a",0,"192.168.1.1"),
        ("router-a",0,"192.168.1.2"),
        ("router-a",1,"192.168.60.1"),
        ("router-b",0,"192.168.60.2"),
        ("router-b",1,"192.168.2.1"),
        ("host-b",0,"192.168.2.2"),
    ]
    ports={(e["parentId"],e["properties"]["binding"]["index"]):e["id"]
           for e in doc["elements"] if e["kind"]=="network.interface"}
    for node,index,address in address_rows:
        doc["facts"].append({
            "id":f"ip-{node}-eth{index}","kind":"network.ipv4.address","kindVersion":1,
            "ownerId":ports[(node,index)],"data":{"address":address,"prefixLength":24},
            "references":[],
        })
    for host,gateway in (("host-a","192.168.1.2"),("host-b","192.168.2.1")):
        doc["facts"].append({
            "id":f"default-{host}","kind":"network.ipv4.static-route","kindVersion":1,
            "ownerId":host,"data":{"destination":"0.0.0.0/0","nextHop":gateway},
            "references":[{"role":"outgoing-interface","targetId":ports[(host,0)]}],
        })
    area="0.0.0.0"
    doc["facts"].append({
        "id":"ospf-area-0","kind":"network.routing.ospfv2.area","kindVersion":1,
        "data":{"areaId":area,"ranges":["192.168.1.0/24","192.168.2.0/24","192.168.60.0/24"]},
        "references":[],
    })
    for router,configs in (
        ("router-a",[(0,"broadcast",1,1),(1,"point-to-point",2,None)]),
        ("router-b",[(0,"point-to-point",2,None),(1,"broadcast",1,2)]),
    ):
        doc["facts"].append({
            "id":f"ospf-{router}","kind":"network.routing.ospfv2.instance","kindVersion":1,
            "ownerId":router,"data":{"areaId":area,"rfc1583Compatible":True},
            "references":[],
        })
        for index,mode,cost,priority in configs:
            data={"areaId":area,"networkType":mode,"cost":cost}
            if priority is not None:data["priority"]=priority
            doc["facts"].append({
                "id":f"ospf-{router}-eth{index}","kind":"network.routing.ospfv2.interface","kindVersion":1,
                "ownerId":ports[(router,index)],"data":data,"references":[],
            })
    return doc



def nested_typed_ospf_document():
    """Same source OSPF/IP/cables as the proven flat baseline, in true NED pods.

    This is not a visual group: generated site/pod compound ownership
    changes the runtime module path. Every physical link stays inside
    the one owned pod; no implicit bridge or boundary gate is invented.
    """
    doc = typed_ospf_document()
    doc["id"] = "typed-v3-ospfv2-nested-routers"
    groups = [
        {"id": "ospf-site", "kind": "network.group", "properties": {}},
        {"id": "ospf-pod", "kind": "network.group",
         "parentId": "ospf-site", "properties": {}},
    ]
    doc["elements"] = groups + doc["elements"]
    for element in doc["elements"]:
        if element["kind"] in {"network.device", "network.module"}:
            element["parentId"] = "ospf-pod"
    return doc
