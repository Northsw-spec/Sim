"""Lossless v1/v2 migration into the canonical v3 resource graph.

Migration alone never proves native protocol execution and never creates
an alternate simulator. Validation is resolved lazily at call time to keep
source ingress independent of legacy compatibility conversion.
"""
from __future__ import annotations

import copy
import hashlib
from collections.abc import Mapping
from typing import Any

MIGRATION_COLLECTIONS = (
    "devices", "interfaces", "links", "ipv4Addresses", "staticRoutes",
    "vlans", "ospfInstances", "services", "traffic", "faults",
)


def _legacy_topology(doc: dict[str, Any]) -> dict[str, Any]:
    elements = {item["id"]: item for item in doc["elements"]}
    modules = []
    for element in doc["elements"]:
        if element["kind"] == "network.device" and "binding" in element["properties"]:
            binding = element["properties"]["binding"]
            modules.append({"id": element["id"], **copy.deepcopy({k: v for k, v in binding.items() if k != "engine"})})
    links = []
    for item in doc["relations"]:
        if item["kind"] != "network.physical-link":
            continue
        def endpoint(port_id: str) -> dict[str, Any]:
            port = elements[port_id]
            return {"moduleId": port["parentId"], "gate": port["properties"]["binding"]["gate"],
                    "index": port["properties"]["binding"]["index"]}
        links.append({"id": item.get("sourceIdentity", {}).get("id", item["id"]), "source": endpoint(item["sourceId"]),
                      "destination": endpoint(item["targetId"]), **copy.deepcopy(item["properties"])})
    legacy = {"schemaVersion": 1, "id": doc["id"], "revision": doc["revision"],
              "modules": modules, "links": links,
              "settings": copy.deepcopy(doc["inetOverrides"]["settings"]),
              "simTimeLimit": doc["simulation"]["simTimeLimit"], "seed": doc["simulation"]["seed"]}
    if "provenance" in doc:
        legacy["provenance"] = copy.deepcopy(doc["provenance"])
    return legacy


def migrate_v2_to_v3(document: Any, inventory: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Lossless, nonmutating v2 migration; retains all seven fact families."""
    from .semantic import validate_v2
    from .semantic_v3 import validate_v3
    old = validate_v2(document, inventory)
    # v2 IDs were only unique inside their own collection. Map them into
    # one canonical graph namespace *before* generating any cross-reference.
    # Device IDs take priority because legacy NED/INI module references use
    # them verbatim. Source identities remain explicit on any remapped item.
    used: set[str] = set()
    ids: dict[tuple[str, str], str] = {}
    for collection in MIGRATION_COLLECTIONS:
        for item in old[collection]:
            original = item["id"]
            assigned = original
            if assigned in used:
                digest = hashlib.sha256((collection + "\0" + original).encode("utf-8")).hexdigest()[:20]
                assigned = "mig-" + digest
                number = 0
                while assigned in used:
                    number += 1
                    assigned = "mig-" + digest + "-" + str(number)
            used.add(assigned)
            ids[(collection, original)] = assigned

    def mapped(collection: str, source_id: str) -> str:
        return ids[(collection, source_id)]

    def trace(collection: str, source_id: str) -> dict[str, Any]:
        if mapped(collection, source_id) == source_id:
            return {}
        return {"sourceIdentity": {"collection": collection, "id": source_id}}

    elements = [
        {"id": mapped("devices", d["id"]), "kind": "network.device",
         "properties": {"binding": copy.deepcopy(d["binding"])}, **trace("devices", d["id"])}
        for d in old["devices"]
    ]
    elements += [
        {"id": mapped("interfaces", p["id"]), "kind": "network.interface",
         "parentId": mapped("devices", p["deviceId"]),
         "properties": {"mediaKind": "network.ethernet" if p["kind"] == "ethernet" else "network.other",
                        "adminState": p["adminState"], "binding": copy.deepcopy(p["binding"])},
         **trace("interfaces", p["id"])}
        for p in old["interfaces"]
    ]
    relations = [
        {"id": mapped("links", link["id"]), "kind": "network.physical-link",
         "sourceId": mapped("interfaces", link["sourceInterfaceId"]),
         "targetId": mapped("interfaces", link["destinationInterfaceId"]),
         "properties": copy.deepcopy(link["binding"]), **trace("links", link["id"])}
        for link in old["links"]
    ]
    facts = []
    for address in old["ipv4Addresses"]:
        facts.append({"id": mapped("ipv4Addresses", address["id"]),
                      "kind": "network.ipv4.address", "ownerId": mapped("interfaces", address["interfaceId"]),
                      "data": {"address": address["address"], "prefixLength": address["prefixLength"]},
                      "references": [], **trace("ipv4Addresses", address["id"])})
    for route in old["staticRoutes"]:
        facts.append({"id": mapped("staticRoutes", route["id"]),
                      "kind": "network.ipv4.static-route", "ownerId": mapped("devices", route["deviceId"]),
                      "data": {key: copy.deepcopy(route[key]) for key in ("destination", "nextHop", "metric") if key in route},
                      "references": ([{"role": "outgoing-interface",
                                       "targetId": mapped("interfaces", route["outgoingInterfaceId"])}]
                                     if route.get("outgoingInterfaceId") is not None else []),
                      **trace("staticRoutes", route["id"])})
    for vlan in old["vlans"]:
        facts.append({"id": mapped("vlans", vlan["id"]), "kind": "network.layer2.vlan",
                      "data": {"vlanId": vlan["vlanId"]},
                      "references": [{"role": "member." + m["mode"],
                                      "targetId": mapped("interfaces", m["interfaceId"])}
                                     for m in vlan["memberships"]], **trace("vlans", vlan["id"])})
    for ospf in old["ospfInstances"]:
        facts.append({"id": mapped("ospfInstances", ospf["id"]), "kind": "network.routing.ospfv2",
                      "ownerId": mapped("devices", ospf["deviceId"]),
                      "data": {"routerId": ospf["routerId"], "areaId": ospf["areaId"]},
                      "references": [{"role": "participating-interface", "targetId": mapped("interfaces", port)}
                                     for port in ospf["interfaceIds"]], **trace("ospfInstances", ospf["id"])})
    for service in old["services"]:
        facts.append({"id": mapped("services", service["id"]), "kind": "network.service." + service["kind"],
                      "ownerId": mapped("devices", service["deviceId"]),
                      "data": copy.deepcopy(service["configuration"]), "references": [],
                      **trace("services", service["id"])})
    for traffic in old["traffic"]:
        facts.append({"id": mapped("traffic", traffic["id"]), "kind": "network.traffic." + traffic["kind"],
                      "ownerId": mapped("devices", traffic["sourceDeviceId"]),
                      "data": copy.deepcopy(traffic["parameters"]),
                      "references": [{"role": "destination", "targetId": mapped("devices", traffic["destinationDeviceId"])}],
                      **trace("traffic", traffic["id"])})
    for fault in old["faults"]:
        owner_collection = {"device": "devices", "interface": "interfaces", "link": "links"}[fault["target"]["entity"]]
        facts.append({"id": mapped("faults", fault["id"]), "kind": "network.fault." + fault["kind"],
                      "ownerId": mapped(owner_collection, fault["target"]["id"]),
                      "data": copy.deepcopy(fault["parameters"]), "references": [],
                      **trace("faults", fault["id"])})
    for fact in facts:
        fact["kindVersion"] = 1
    new = {"schemaVersion": 3, "id": old["id"], "revision": old["revision"],
           "elements": elements, "relations": relations, "facts": facts,
           "simulation": copy.deepcopy(old["simulation"]), "inetOverrides": copy.deepcopy(old["inetOverrides"]),
           "migrationMetadata": {"sourceSchemaVersion": 2, "namingPolicy": "legacy-ordered-v1"}}
    if "provenance" in old:
        new["provenance"] = copy.deepcopy(old["provenance"])
    return validate_v3(new, inventory)


def migrate_v1_to_v3(document: Any, inventory: Mapping[str, Any] | None = None) -> dict[str, Any]:
    from .semantic import migrate_v1_to_v2
    from .semantic_v3 import validate_v3
    result = migrate_v2_to_v3(migrate_v1_to_v2(document, inventory), inventory)
    result["migrationMetadata"]["sourceSchemaVersion"] = 1
    return validate_v3(result, inventory)


