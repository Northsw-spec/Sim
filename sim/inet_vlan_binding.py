"""Pinned INET 4.7.0 802.1Q VLAN policy -> explicit engine INI settings.

This adapter configures INET VlanPolicyLayer; it does not simulate switching,
frame tagging, or invent port membership from NED metadata.
"""
from __future__ import annotations

import re
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-vlan-policy-v1"
KIND = "network.layer2.vlan.policy"
VERSION = 1
SUPPORTED = frozenset({"inet.node.ethernet.EthernetSwitch", "inet.node.inet.StandardHost"})


def _check_vlan(value: Any) -> None:
    if type(value) is not int or not (1 <= value <= 4094):
        raise DocumentError("INVALID_FACT_VALUE", "802.1Q VLAN ID must be an integer from 1 through 4094")


def _port_names(node: Any) -> set[str]:
    return {"eth" + str(index) for index in range(node.gate_sizes.get("ethg", 0))}


def _filter(value: Any, node: Any, path: str) -> dict[str, list[int]]:
    if not isinstance(value, dict) or not value:
        raise DocumentError("INVALID_FACT_VALUE", path + " must be a nonempty per-port filter map")
    ports = _port_names(node)
    allowed = ports | ({"*"} if node.ned_type == "inet.node.ethernet.EthernetSwitch" else set())
    result: dict[str, list[int]] = {}
    for iface, vlans in value.items():
        if iface not in allowed:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", path + " references unbound port " + str(iface))
        if not isinstance(vlans, list) or not vlans:
            raise DocumentError("INVALID_FACT_VALUE", path + " requires explicit VLAN ID lists")
        for vlan in vlans:
            _check_vlan(vlan)
        if len(set(vlans)) != len(vlans):
            raise DocumentError("DUPLICATE_FACT", path + " repeats a VLAN ID")
        result[iface] = sorted(vlans)
    if "*" in result and len(result) > 1:
        raise DocumentError("INVALID_FACT_VALUE", "wildcard port cannot coexist with explicit per-port filters")
    return result


def _mapper(value: Any, node: Any) -> dict[str, dict[str, int]]:
    if not isinstance(value, dict) or not value:
        raise DocumentError("INVALID_FACT_VALUE", "outbound VLAN mapping must be a nonempty map")
    ports = _port_names(node)
    mapped: dict[str, dict[str, int]] = {}
    for port, tags in value.items():
        if port not in ports:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "VLAN mapping targets an unknown physical interface")
        if not isinstance(tags, dict) or not tags:
            raise DocumentError("INVALID_FACT_VALUE", "outbound VLAN tagging map is malformed")
        normalized: dict[str, int] = {}
        for tag, vlan in tags.items():
            if not isinstance(tag, str) or not re.fullmatch(r"-1|[1-9][0-9]{0,3}", tag):
                raise DocumentError("INVALID_FACT_VALUE", "source VLAN mapping key must be -1 or an explicit tag")
            if tag != "-1" and int(tag) > 4094:
                raise DocumentError("INVALID_FACT_VALUE", "source VLAN tag is outside 802.1Q range")
            _check_vlan(vlan)
            normalized[tag] = vlan
        mapped[port] = normalized
    return mapped


def source_vlan_ini_contract(
    document: Mapping[str, Any], plan: EngineIR,
    inventory: Mapping[str, Any],
) -> tuple[EngineSetting, ...]:
    """Independently specify the full pinned VLAN policy INI side effects.

    Each original source fact owns the exact typename, inbound/outbound
    filters and optional outbound mapper on one physical engine node.
    This runs before any adapter renderer and does not trust rendered IR.
    """
    nodes = {node.identity: node for node in plan.nodes}
    expected: list[EngineSetting] = []
    owners: set[str] = set()
    for fact in sorted(document["facts"], key=lambda item: item["id"]):
        if fact["kind"] != KIND or fact["kindVersion"] != VERSION:
            continue
        owner = fact["ownerId"]
        if owner in owners:
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "duplicate source VLAN policy for one device",
            )
        owners.add(owner)
        node = nodes.get(owner)
        if node is None or node.ned_type not in SUPPORTED:
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "VLAN source policy owner is not a supported physical host/switch",
            )
        data = fact["data"]
        inbound = _filter(data["inboundFilter"], node, "inboundFilter")
        outbound = _filter(data["outboundFilter"], node, "outboundFilter")
        if set(inbound) != set(outbound):
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "VLAN source filter scopes are inconsistent",
            )
        fields: list[tuple[str, Any]] = [
            ("bridging.vlanPolicy.typename", "VlanPolicyLayer"),
            ("bridging.vlanPolicy.inboundFilter.acceptedVlanIds",
             {"type": "map", "value": inbound}),
            ("bridging.vlanPolicy.outboundFilter.acceptedVlanIds",
             {"type": "map", "value": outbound}),
        ]
        if "outboundMapper" in data:
            mapped = _mapper(data["outboundMapper"], node)
            if set(mapped) - set(inbound):
                raise DocumentError(
                    "NOT_SEMANTICALLY_BOUND",
                    "outbound mapper contains unfiltered source port",
                )
            fields.append(("bridging.vlanPolicy.outboundMapper.mappedVlanIds",
                           {"type": "map", "value": mapped}))
        expected.extend(EngineSetting("module", name, value, module_id=owner)
                        for name, value in fields)
    return tuple(expected)


def project_v3_vlan_to_ir(document: dict[str, Any], plan: EngineIR,
                       inventory: Mapping[str, Any]) -> EngineIR:
    facts=[f for f in document["facts"] if f["kind"]==KIND and f["kindVersion"]==VERSION]
    if not facts:
        return plan
    if inventory.get("inet",{}).get("version")!=INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "typed VLAN requires INET 4.7.0")
    nodes={n.identity:n for n in plan.nodes}
    owners={f.get("ownerId") for f in facts}
    if len(owners)!=len(facts):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "multiple VLAN policies own the same device")
    for node in plan.nodes:
        if node.ned_type in SUPPORTED and node.identity not in owners:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "VLAN policy requires each participating Ethernet host/switch to be explicitly configured")
    for setting in plan.settings:
        if setting.path.casefold().startswith("bridging.vlanpolicy."):
            if setting.scope!="module" or setting.module_id in owners:
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "raw VLAN settings conflict with typed policy authority")
    settings: list[EngineSetting]=[]
    for fact in sorted(facts,key=lambda f:f["id"]):
        owner=fact.get("ownerId")
        node=nodes.get(owner)
        if node is None or node.ned_type not in SUPPORTED:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "VLAN policy is bound only on pinned EthernetSwitch or StandardHost nodes")
        data=fact["data"]
        inbound=_filter(data["inboundFilter"],node,"inboundFilter")
        outbound=_filter(data["outboundFilter"],node,"outboundFilter")
        if set(inbound)!=set(outbound):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "inbound/outbound filter scope mismatch needs a separate tested contract")
        policy=[
            ("bridging.vlanPolicy.typename","VlanPolicyLayer"),
            ("bridging.vlanPolicy.inboundFilter.acceptedVlanIds",{"type":"map","value":inbound}),
            ("bridging.vlanPolicy.outboundFilter.acceptedVlanIds",{"type":"map","value":outbound}),
        ]
        if "outboundMapper" in data:
            mapped=_mapper(data["outboundMapper"],node)
            if set(mapped)-set(inbound):
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "outbound mapper port has no explicit VLAN filter")
            policy.append(("bridging.vlanPolicy.outboundMapper.mappedVlanIds",
                           {"type":"map","value":mapped}))
        for path,value in policy:
            settings.append(EngineSetting("module",path,value,module_id=owner))
    return replace(plan,settings=plan.settings+tuple(settings))
