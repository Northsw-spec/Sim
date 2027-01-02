"""Typed IPv4 ARP policy for the pinned INET 4.7.0 network layer.

INET owns address resolution, retries and caching. The adapter only selects the
reviewed native module and projects the authored policy into its parameters.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .ned_source_classification import get_generic_model_contract

BINDING_ID = "inet-4.7.0-ipv4-arp-v1"
KIND = "network.ipv4.arp"
KINDS = frozenset({KIND + "@1"})
HOST = "inet.node.inet.StandardHost"
ROUTER = "inet.node.inet.Router"
ARP = "inet.networklayer.arp.ipv4.Arp"
IPV4 = "inet.networklayer.ipv4.Ipv4NetworkLayer"
BASE = "inet.node.base.NetworkLayerNodeBase"
ARP_INTERFACE = "inet.networklayer.contract.IArp"
NETWORK_INTERFACE = "inet.networklayer.contract.INetworkLayer"
PATHS = frozenset({"ipv4.arp.typename", "ipv4.arp.retryCount", "ipv4.arp.retryTimeout",
                   "ipv4.arp.cacheTimeout", "ipv4.arp.proxyArpInterfaces"})
SOURCE_HASHES = {
    HOST: "25b0ac998ee06b1e3c11bc3fcb611b94e04df7250b888df473837f42bfcf9112",
    ROUTER: "49bc65b5e68ab9abed8804b3beffada4661404b902078dd88d999e0a1bd629c6",
    BASE: "05486a5596b6fb558e10877ca4e126c65d80d3d5b9f58927b67a4019c5105fd3",
    IPV4: "d5cc366a5b5fdef57e3ca177af000bd6a4c188223b8d5cc85b8b70096c867dbb",
    ARP: "5e17bfa08482811de59195815eb9b64264c8b03602208474861f2a16c6758596",
    ARP_INTERFACE: "55d27edf8f993dd4a6f1de67eafc09e37826e4b942da019c643e8b459c715202",
    NETWORK_INTERFACE: "8943ae4a2b1603d8c6ac0241740dcd99bcdf223d2e7336ab47c307edce3061c8",
}


def _require(condition: bool, message: str, code: str = "INVALID_ARP_PROFILE") -> None:
    if not condition:
        raise DocumentError(code, message)


def _source_contract(inventory: Mapping[str, Any], owner_type: str) -> None:
    """Check the exact INET NED lineage and selected child parameter schema."""
    declarations = {row["type"]: row for row in inventory["declarations"]}
    for name in (owner_type, BASE, IPV4, ARP, ARP_INTERFACE, NETWORK_INTERFACE):
        _require(declarations.get(name, {}).get("sourceSha256") == SOURCE_HASHES[name],
                 "Pinned ARP source changed: " + name, "MODEL_SOURCE_DRIFT")
    owner = get_generic_model_contract(owner_type, inventory, source_index=declarations)
    base = get_generic_model_contract(BASE, inventory, source_index=declarations)
    ipv4 = get_generic_model_contract(IPV4, inventory, source_index=declarations)
    arp = get_generic_model_contract(ARP, inventory, source_index=declarations)
    _require(BASE in {row["type"] for row in owner["sourceLineage"]},
             "ARP owner no longer inherits NetworkLayerNodeBase", "MODEL_SOURCE_DRIFT")
    for model, slot, interface, default in (
        (base, "ipv4", "INetworkLayer", '"Ipv4NetworkLayer"'),
        (ipv4, "arp", "IArp", '"Arp"'),
    ):
        slots = [item for item in model["direct"]["submodules"] if item["name"] == slot]
        _require(len(slots) == 1 and slots[0]["likeType"] == interface
                 and slots[0]["likeExpression"] == default and slots[0]["typenameHasDefault"],
                 "Pinned ARP submodule changed: " + slot, "MODEL_SOURCE_DRIFT")
    _require("IArp" in arp["direct"]["implements"] and
             "INetworkLayer" in ipv4["direct"]["implements"],
             "Pinned ARP interfaces changed", "MODEL_SOURCE_DRIFT")
    parameters = arp["effective"]["parameters"]
    for name, kind, unit in (("retryCount", "int", None), ("retryTimeout", "double", "s"),
                             ("cacheTimeout", "double", "s"), ("proxyArpInterfaces", "string", None)):
        p = parameters.get(name, {})
        _require(p.get("type") == kind and p.get("unit") == unit,
                 "Pinned ARP parameter changed: " + name, "MODEL_SOURCE_DRIFT")


def _policies(document: Mapping[str, Any], plan: EngineIR,
              inventory: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    facts = [f for f in document["facts"] if f["kind"] == KIND and f["kindVersion"] == 1]
    if not facts:
        return {}
    _require(inventory.get("inet", {}).get("version") == "4.7.0"
             and document["schemaVersion"] == 3 and not plan.native_root,
             "ARP requires NetworkDocument v3 and INET 4.7.0")
    nodes = {node.identity: node for node in plan.nodes}
    elements = {item["id"]: item for item in document["elements"]}
    addresses = {f["ownerId"] for f in document["facts"]
                 if f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1}
    result = {}
    verified_types = set()
    for fact in sorted(facts, key=lambda row: row["id"]):
        owner, data = fact["ownerId"], fact["data"]
        node = nodes.get(owner)
        _require(node is not None and node.ned_type in {HOST, ROUTER} and owner not in result,
                 "ARP needs one policy per StandardHost or Router")
        _require(not fact["references"] and
                 set(data) == {"retryCount", "retrySeconds", "cacheSeconds", "proxyArp"},
                 "ARP policy has unexpected fields or references")
        for key, maximum in (("retryCount", 32), ("retrySeconds", 60), ("cacheSeconds", 86400)):
            _require(type(data[key]) is int and 1 <= data[key] <= maximum,
                     "ARP " + key + " is outside the supported range")
        _require(type(data["proxyArp"]) is bool and (node.ned_type == ROUTER or not data["proxyArp"]),
                 "Proxy ARP is supported only on Router")
        ports = [e for e in elements.values() if e["kind"] == "network.interface"
                 and e.get("parentId") == owner and e["id"] in addresses
                 and e["properties"].get("mediaKind") == "network.ethernet"
                 and e["properties"].get("adminState") == "up"
                 and e["properties"].get("binding", {}).get("gate") == "ethg"]
        _require(bool(ports), "ARP requires an addressed, active Ethernet interface")
        if node.ned_type not in verified_types:
            _source_contract(inventory, node.ned_type)
            verified_types.add(node.ned_type)
        # Native NED assignments and raw INI overrides could otherwise take
        # precedence over the typed policy or replace the IPv4/ARP module.
        def conflicts(path: str) -> bool:
            p = path.casefold()
            return (p in {"hasipv4", "ipv4", "ipv4.typename", "ipv4.arp",
                          "arp.typename", "typename"}
                    or p.startswith("ipv4.arp.")
                    or p.endswith((".ipv4.typename", ".arp.typename"))
                    or p.split(".")[-1] in {"hasipv4", "retrycount", "retrytimeout",
                                             "cachetimeout", "proxyarpinterfaces"})
        _require(not any(conflicts(key) for key in node.parameters) and not any(
            conflicts(s.path) and (s.scope != "module" or s.module_id == owner)
            for s in plan.settings),
            "Raw settings conflict with typed ARP policy", "DUPLICATE_SEMANTIC_AUTHORITY")
        result[owner] = dict(data)
    return result


def source_arp_settings(document: Mapping[str, Any], plan: EngineIR,
                        inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    settings = []
    for owner, policy in sorted(_policies(document, plan, inventory).items()):
        settings.extend((
            EngineSetting("module", "ipv4.arp.typename", ARP, module_id=owner),
            EngineSetting("module", "ipv4.arp.retryCount", policy["retryCount"], module_id=owner),
            EngineSetting("module", "ipv4.arp.retryTimeout",
                          {"type": "duration", "value": str(policy["retrySeconds"]) + "s"}, module_id=owner),
            EngineSetting("module", "ipv4.arp.cacheTimeout",
                          {"type": "duration", "value": str(policy["cacheSeconds"]) + "s"}, module_id=owner),
            EngineSetting("module", "ipv4.arp.proxyArpInterfaces",
                          "*" if policy["proxyArp"] else "", module_id=owner),
        ))
    return tuple(settings)


def project_v3_arp_to_ir(document: dict[str, Any], plan: EngineIR,
                         inventory: Mapping[str, Any]) -> EngineIR:
    policies = _policies(document, plan, inventory)
    settings = []
    for owner, data in sorted(policies.items()):
        values = (ARP, data["retryCount"],
                  {"type": "duration", "value": f'{data["retrySeconds"]}s'},
                  {"type": "duration", "value": f'{data["cacheSeconds"]}s'},
                  "*" if data["proxyArp"] else "")
        settings.extend(EngineSetting("module", path, value, module_id=owner)
                        for path, value in zip(
                            ("ipv4.arp.typename", "ipv4.arp.retryCount", "ipv4.arp.retryTimeout",
                             "ipv4.arp.cacheTimeout", "ipv4.arp.proxyArpInterfaces"), values))
    return replace(plan, settings=plan.settings + tuple(settings))
