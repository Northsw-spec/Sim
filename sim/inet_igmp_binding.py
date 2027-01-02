"""Bounded IGMPv2 policy and Ethernet host memberships for INET 4.7.0.

INET generates and processes IGMP messages. Membership XML belongs to the IPv4
configurator adapter. This adapter selects IGMPv2 and owns its native policy.
"""
from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Address
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .ned_source_classification import get_generic_model_contract

BINDING_ID = "inet-4.7.0-igmpv2-v1"
QUERIER = "network.ipv4.igmp-querier"
MEMBERSHIP = "network.ipv4.igmp-membership"
KINDS = frozenset({QUERIER + "@1", MEMBERSHIP + "@1"})
HOST = "inet.node.inet.StandardHost"
ROUTER = "inet.node.inet.Router"
MULTICAST_ROUTER = "inet.node.inet.MulticastRouter"
BASE = "inet.node.base.NetworkLayerNodeBase"
IPV4 = "inet.networklayer.ipv4.Ipv4NetworkLayer"
IGMP = "inet.networklayer.ipv4.Igmpv2"
PATHS = frozenset({
    "multicastForwarding", "ipv4.igmp.typename", "ipv4.igmp.enabled",
    "ipv4.igmp.checksumMode", "ipv4.igmp.robustnessVariable",
    "ipv4.igmp.queryInterval", "ipv4.igmp.queryResponseInterval",
})
SOURCE_HASHES = {
    HOST: "25b0ac998ee06b1e3c11bc3fcb611b94e04df7250b888df473837f42bfcf9112",
    ROUTER: "49bc65b5e68ab9abed8804b3beffada4661404b902078dd88d999e0a1bd629c6",
    MULTICAST_ROUTER: "81ca748bc62e2c265c291b80d110b5015fded85201f7ebd4369f3a89f3d6146a",
    BASE: "05486a5596b6fb558e10877ca4e126c65d80d3d5b9f58927b67a4019c5105fd3",
    IPV4: "d5cc366a5b5fdef57e3ca177af000bd6a4c188223b8d5cc85b8b70096c867dbb",
    IGMP: "be83c467dac52b7a14870da80e977116d9356bef77d27a58129747323ed7feed",
    "inet.networklayer.ipv4.IIgmp": "e7d7bd4b83d7d1f5d333977bab2fd86177f165ab0aa346ff342e3d53100901e0",
}


def _require(ok: bool, message: str, code: str = "INVALID_IGMP_PROFILE") -> None:
    if not ok:
        raise DocumentError(code, message)


def _source_contract(inventory: Mapping[str, Any], owner_type: str) -> None:
    declarations = {row["type"]: row for row in inventory["declarations"]}
    for name in (owner_type, BASE, IPV4, IGMP, "inet.networklayer.ipv4.IIgmp"):
        _require(declarations.get(name, {}).get("sourceSha256") == SOURCE_HASHES[name],
                 "Pinned IGMP source changed: " + name, "MODEL_SOURCE_DRIFT")
    owner = get_generic_model_contract(owner_type, inventory, source_index=declarations)
    base = get_generic_model_contract(BASE, inventory, source_index=declarations)
    ipv4 = get_generic_model_contract(IPV4, inventory, source_index=declarations)
    igmp = get_generic_model_contract(IGMP, inventory, source_index=declarations)
    _require(BASE in {row["type"] for row in owner["sourceLineage"]},
             "IGMP owner no longer inherits NetworkLayerNodeBase", "MODEL_SOURCE_DRIFT")
    for model, slot, interface, default in (
        (base, "ipv4", "INetworkLayer", '"Ipv4NetworkLayer"'),
        (ipv4, "igmp", "IIgmp", '"Igmpv2"'),
    ):
        matches = [item for item in model["direct"]["submodules"] if item["name"] == slot]
        _require(len(matches) == 1 and matches[0]["likeType"] == interface
                 and matches[0]["likeExpression"] == default and matches[0]["typenameHasDefault"],
                 "Pinned IGMP submodule changed: " + slot, "MODEL_SOURCE_DRIFT")
    _require("IIgmp" in igmp["direct"]["implements"], "Pinned IGMP interface changed",
             "MODEL_SOURCE_DRIFT")
    for name, kind, unit in (("enabled", "bool", None), ("checksumMode", "string", None),
                             ("robustnessVariable", "int", None), ("queryInterval", "double", "s"),
                             ("queryResponseInterval", "double", "s")):
        param = igmp["effective"]["parameters"].get(name, {})
        _require(param.get("type") == kind and param.get("unit") == unit,
                 "Pinned IGMP parameter changed: " + name, "MODEL_SOURCE_DRIFT")
    _require(base["effective"]["parameters"].get("multicastForwarding", {}).get("type") == "bool",
             "Pinned multicast forwarding parameter changed", "MODEL_SOURCE_DRIFT")


def _policies(document: Mapping[str, Any], plan: EngineIR,
              inventory: Mapping[str, Any]) -> dict[str, dict[str, Any] | None]:
    facts = [fact for fact in document["facts"]
             if fact["kind"] in {QUERIER, MEMBERSHIP} and fact["kindVersion"] == 1]
    if not facts:
        return {}
    _require(document["schemaVersion"] == 3 and not plan.native_root
             and inventory.get("inet", {}).get("version") == "4.7.0",
             "IGMP requires NetworkDocument v3 and INET 4.7.0")
    elements = {item["id"]: item for item in document["elements"]}
    interfaces_by_parent: dict[str, list[Mapping[str, Any]]] = {}
    for element in elements.values():
        if element["kind"] == "network.interface" and element["properties"].get("adminState") == "up":
            interfaces_by_parent.setdefault(element.get("parentId"), []).append(element)
    nodes = {node.identity: node for node in plan.nodes}
    addresses = {fact["ownerId"] for fact in document["facts"]
                 if fact["kind"] == "network.ipv4.address" and fact["kindVersion"] == 1}
    policies: dict[str, dict[str, Any] | None] = {}
    memberships: set[tuple[str, str]] = set()
    checked_types = set()

    def conflicts(path: str) -> bool:
        path = path.casefold()
        return (path in {"hasipv4", "ipv4", "ipv4.typename", "ipv4.igmp",
                         "multicastforwarding", "typename", "igmp.typename"}
                or path.startswith("ipv4.igmp.")
                or path.endswith((".ipv4.typename", ".igmp.typename"))
                or path.split(".")[-1] in {
                    "robustnessvariable", "queryinterval", "queryresponseinterval",
                    "groupmembershipinterval", "otherquerierpresentinterval",
                    "startupqueryinterval", "startupquerycount", "unsolicitedreportinterval",
                })

    for fact in sorted(facts, key=lambda row: row["id"]):
        owner, data = fact["ownerId"], fact["data"]
        _require(not fact["references"], "IGMP facts do not accept references")
        if fact["kind"] == QUERIER:
            node_id = owner
            _require(node_id not in policies, "Only one IGMP querier is allowed per router")
            _require(set(data) == {"querySeconds", "responseSeconds", "robustness"},
                     "Unexpected IGMP querier fields")
            for key, low, high in (("querySeconds", 2, 3600), ("responseSeconds", 1, 25),
                                   ("robustness", 2, 10)):
                _require(type(data[key]) is int and low <= data[key] <= high,
                         "Invalid IGMP " + key)
            _require(data["responseSeconds"] < data["querySeconds"],
                     "IGMP response time must be shorter than the query interval")
            _require(node_id in nodes and nodes[node_id].ned_type in {ROUTER, MULTICAST_ROUTER},
                     "IGMP querier requires an INET Router or MulticastRouter")
            policies[node_id] = dict(data)
            ports = interfaces_by_parent.get(node_id, [])
            _require(bool(ports) and all(
                port["id"] in addresses and port["properties"].get("mediaKind") == "network.ethernet"
                and port["properties"].get("binding", {}).get("gate") == "ethg" for port in ports),
                "IGMP querier requires explicitly addressed active Ethernet interfaces")
        else:
            port = elements.get(owner, {})
            props = port.get("properties", {})
            node_id = port.get("parentId")
            _require(port.get("kind") == "network.interface" and owner in addresses
                     and props.get("adminState") == "up" and props.get("mediaKind") == "network.ethernet"
                     and props.get("binding", {}).get("gate") == "ethg"
                     and node_id in nodes and nodes[node_id].ned_type == HOST,
                     "IGMP membership requires an addressed active StandardHost Ethernet interface")
            _require(set(data) == {"group"}, "Unexpected IGMP membership fields")
            try:
                address = IPv4Address(data["group"])
            except (ValueError, TypeError) as error:
                raise DocumentError("INVALID_IGMP_PROFILE", "Invalid IGMP group address") from error
            _require(address.is_multicast and address.packed[:3] != bytes((224, 0, 0))
                     and str(address) == data["group"], "IGMP group must be outside 224.0.0.0/24")
            key = (owner, str(address))
            _require(key not in memberships, "Duplicate IGMP membership on one interface")
            memberships.add(key)
            policies.setdefault(node_id, None)

    for node_id in policies:
        node = nodes[node_id]
        if node.ned_type not in checked_types:
            _source_contract(inventory, node.ned_type)
            checked_types.add(node.ned_type)
        _require(not any(conflicts(key) for key in node.parameters) and not any(
            conflicts(setting.path) and (setting.scope != "module" or setting.module_id == node_id)
            for setting in plan.settings),
            "Raw settings conflict with typed IGMP policy", "DUPLICATE_SEMANTIC_AUTHORITY")
    return policies


def source_igmp_settings(document: Mapping[str, Any], plan: EngineIR,
                         inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    settings = []
    for owner, policy in sorted(_policies(document, plan, inventory).items()):
        # MulticastRouter fixes multicastForwarding in its NED declaration.
        node = next(n for n in plan.nodes if n.identity == owner)
        if node.ned_type != MULTICAST_ROUTER:
            settings.append(EngineSetting("module", "multicastForwarding", policy is not None, module_id=owner))
        settings.extend((
            EngineSetting("module", "ipv4.igmp.typename", IGMP, module_id=owner),
            EngineSetting("module", "ipv4.igmp.enabled", True, module_id=owner),
            EngineSetting("module", "ipv4.igmp.checksumMode", "computed", module_id=owner),
        ))
        if policy is not None:
            settings.extend((
                EngineSetting("module", "ipv4.igmp.robustnessVariable", policy["robustness"], module_id=owner),
                EngineSetting("module", "ipv4.igmp.queryInterval",
                              {"type": "duration", "value": str(policy["querySeconds"]) + "s"}, module_id=owner),
                EngineSetting("module", "ipv4.igmp.queryResponseInterval",
                              {"type": "duration", "value": str(policy["responseSeconds"]) + "s"}, module_id=owner),
            ))
    return tuple(settings)


def project_v3_igmp_to_ir(document: dict[str, Any], plan: EngineIR,
                          inventory: Mapping[str, Any]) -> EngineIR:
    policies = _policies(document, plan, inventory)
    settings = []
    for owner, policy in sorted(policies.items()):
        node = next(n for n in plan.nodes if n.identity == owner)
        values = ([] if node.ned_type == MULTICAST_ROUTER else [("multicastForwarding", policy is not None)])
        values.extend([("ipv4.igmp.typename", IGMP),
                  ("ipv4.igmp.enabled", True), ("ipv4.igmp.checksumMode", "computed")])
        if policy is not None:
            values.extend((
                ("ipv4.igmp.robustnessVariable", policy["robustness"]),
                ("ipv4.igmp.queryInterval", {"type": "duration", "value": f'{policy["querySeconds"]}s'}),
                ("ipv4.igmp.queryResponseInterval",
                 {"type": "duration", "value": f'{policy["responseSeconds"]}s'}),
            ))
        settings.extend(EngineSetting("module", path, value, module_id=owner) for path, value in values)
    return replace(plan, settings=plan.settings + tuple(settings))
