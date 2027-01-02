"""Typed IPv4 PIM-DM/PIM-SM interfaces on INET MulticastRouters."""
from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Address, IPv4Network
from typing import Any, Mapping
import xml.etree.ElementTree as ET

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .ned_source_classification import get_generic_model_contract

BINDING_ID = "inet-4.7.0-pim-ipv4-interfaces-v1"
DENSE = "network.routing.pim-dm"
SPARSE = "network.routing.pim-sm"
KINDS = frozenset({DENSE + "@1", SPARSE + "@1"})
ROUTER = "inet.node.inet.Router"
MULTICAST_ROUTER = "inet.node.inet.MulticastRouter"
PIM = "inet.routing.pim.Pim"
PIM_DM = "inet.routing.pim.modes.PimDm"
PIM_SM = "inet.routing.pim.modes.PimSm"
PIM_IF_TABLE = "inet.routing.pim.tables.PimInterfaceTable"
CLAIMS = frozenset({
    "pim.addressFamily", "pim.pimSM.RP",
    "pim.pimInterfaceTable.pimConfig", "pim.checksumMode",
})
SOURCE_HASHES = {
    ROUTER: "49bc65b5e68ab9abed8804b3beffada4661404b902078dd88d999e0a1bd629c6",
    MULTICAST_ROUTER: "81ca748bc62e2c265c291b80d110b5015fded85201f7ebd4369f3a89f3d6146a",
    PIM: "96e18c856b0bc2c81efd3ec0476a8053a7b5f0093e01e69a4f1d41f1ae7798ba",
    PIM_DM: "7ca25477c5fc43f27a6b5cc327df1313085c1108edc697220bdee1cb570c58ac",
    PIM_SM: "5ccf07a23d5673c92e425787904634a2f0ec93a31d376b424bdcfc79ed1da64b",
    PIM_IF_TABLE: "00c46a5243d8ebe41cb36c19e1ce03ed7467fbc18393c1b94f8cc85e1e673e8b",
}


def _require(ok: bool, message: str, code: str = "UNSUPPORTED_PIM_PROFILE") -> None:
    if not ok:
        raise DocumentError(code, message)


def _source_contract(inventory: Mapping[str, Any]) -> None:
    declarations = {row["type"]: row for row in inventory["declarations"]}
    for name, digest in SOURCE_HASHES.items():
        _require(declarations.get(name, {}).get("sourceSha256") == digest,
                 "Pinned PIM source changed: " + name, "MODEL_SOURCE_DRIFT")
    models = {name: get_generic_model_contract(name, inventory, source_index=declarations)
              for name in SOURCE_HASHES}
    router = models[ROUTER]
    multicast_router = models[MULTICAST_ROUTER]
    _require(any(parent.rsplit(".", 1)[-1] == "Router"
                 for parent in multicast_router["direct"].get("extends", [])),
             "Pinned MulticastRouter must extend Router", "MODEL_SOURCE_DRIFT")
    child, = [s for s in router["direct"]["submodules"] if s["name"] == "pim"]
    _require(child["likeType"] == "IPim" and child["likeExpression"] == '"Pim"'
             and child["condition"] == "hasPim", "Pinned Router PIM child changed", "MODEL_SOURCE_DRIFT")
    for model, name, kind, value in (
        (multicast_router, "hasPim", "bool", "true"),
        (multicast_router, "multicastForwarding", "bool", "true"),
        (models[PIM], "addressFamily", "string", '"ipv4"'),
        (models[PIM_IF_TABLE], "pimConfig", "xml", 'xml("<config/>")'),
    ):
        param = model["effective"]["parameters"].get(name, {})
        _require(param.get("type") == kind and param.get("declaredValue") == value,
                 "Pinned PIM parameter changed: " + name, "MODEL_SOURCE_DRIFT")
    checksum = models[PIM]["effective"]["parameters"].get("checksumMode", {})
    _require(checksum.get("type") == "string" and checksum.get("declaredValue") == '"declared"'
             and any("computed" in key.get("literals", [])
                     for prop in checksum.get("properties", []) if prop.get("name") == "enum"
                     for key in prop.get("keys", [])),
             "Pinned PIM checksum parameter changed", "MODEL_SOURCE_DRIFT")
    for mode, name in ((models[PIM_DM], "PIM-DM"), (models[PIM_SM], "PIM-SM")):
        _require(mode["effective"]["parameters"].get("addressFamily", {}).get("declaredValue") == '"ipv4"',
                 "Pinned " + name + " address family changed", "MODEL_SOURCE_DRIFT")


def _profile(document: Mapping[str, Any], plan: EngineIR,
             inventory: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    facts = [f for f in document["facts"] if f["kind"] in {DENSE, SPARSE} and f["kindVersion"] == 1]
    if not facts:
        return {}
    _require(inventory.get("inet", {}).get("version") == "4.7.0" and not plan.native_root,
             "PIM requires the pinned INET graph model")
    _source_contract(inventory)
    nodes = {n.identity: n for n in plan.nodes}
    elements = {e["id"]: e for e in document["elements"]}
    addresses_by_port: dict[str, list[dict[str, Any]]] = {}
    all_addresses = set()
    for fact in document["facts"]:
        if fact["kind"] == "network.ipv4.address" and fact["kindVersion"] == 1:
            addresses_by_port.setdefault(fact["ownerId"], []).append(fact["data"])
            all_addresses.add(fact["data"]["address"])
    profiles: dict[str, dict[str, Any]] = {}
    seen_ports, sparse_rps = set(), set()
    for fact in facts:
        owner = fact["ownerId"]
        node = nodes.get(owner)
        _require(node is not None and node.ned_type == MULTICAST_ROUTER,
                 "PIM facts require INET MulticastRouter owners")
        dense = fact["kind"] == DENSE
        expected_fields = {"stateRefresh"} if dense else {"rpAddress"}
        _require(set(fact["data"]) == expected_fields, "Invalid PIM fields")
        if dense:
            _require(type(fact["data"]["stateRefresh"]) is bool, "Invalid PIM state refresh flag")
            # INET 4.7.0 dereferences a null sourceActiveTimer in
            # PimDm::UpstreamInterface::startStateRefreshTimer on first data.
            _require(not fact["data"]["stateRefresh"],
                     "PIM-DM State Refresh crashes the pinned INET 4.7.0 engine",
                     "UNSUPPORTED_PIM_STATE_REFRESH")
        else:
            rp = fact["data"]["rpAddress"]
            try:
                rp_ip = IPv4Address(rp)
            except ValueError as error:
                raise DocumentError("INVALID_FACT_VALUE", "PIM-SM RP must be an IPv4 address") from error
            _require(str(rp_ip) == rp and not (rp_ip.is_multicast or rp_ip.is_unspecified
                     or rp_ip.is_loopback or rp_ip.is_link_local or rp_ip.is_reserved)
                     and rp in all_addresses, "PIM-SM RP must be a typed unicast IPv4 address")
            sparse_rps.add(rp)
        refs = [r["targetId"] for r in fact["references"] if r["role"] == "interface"]
        _require(len(fact["references"]) == 1 and len(refs) == 1 and refs[0] not in seen_ports,
                 "Each PIM fact must own one unique interface")
        port_id = refs[0]
        port = elements.get(port_id)
        _require(port is not None and port.get("kind") == "network.interface"
                 and port.get("parentId") == owner
                 and port.get("properties", {}).get("mediaKind") == "network.ethernet"
                 and port["properties"].get("adminState") == "up",
                 "PIM requires an active Ethernet interface on its MulticastRouter")
        binding = port["properties"].get("binding", {})
        index = binding.get("index")
        _require(binding.get("gate") == "ethg" and type(index) is int and index >= 0,
                 "PIM requires an explicit Ethernet interface index")
        ip_rows = addresses_by_port.get(port_id, [])
        _require(len(ip_rows) == 1, "PIM interface requires one typed IPv4 address")
        address, prefix = ip_rows[0]["address"], ip_rows[0]["prefixLength"]
        _require(type(prefix) is int and 1 <= prefix <= 32, "PIM interface requires a valid IPv4 prefix")
        try:
            ip = IPv4Address(address)
            network = IPv4Network((ip, prefix), strict=False)
        except ValueError as error:
            raise DocumentError("INVALID_FACT_VALUE", "Invalid PIM interface IPv4 address") from error
        _require(type(prefix) is int and 1 <= prefix <= 32 and str(ip) == address
                 and not (ip.is_multicast or ip.is_unspecified
                 or ip.is_loopback or ip.is_link_local or ip.is_reserved)
                 and (prefix >= 31 or ip not in {network.network_address, network.broadcast_address}),
                 "PIM interface requires a canonical unicast IPv4 address")
        if owner not in profiles:
            profiles[owner] = {"interfaces": [], "sparseRps": set()}
        mode = "dense" if dense else "sparse"
        profiles[owner]["interfaces"].append({
            "name": "eth[" + str(index) + "]", "mode": mode,
            "stateRefresh": fact["data"].get("stateRefresh", False),
        })
        if not dense:
            profiles[owner]["sparseRps"].add(fact["data"]["rpAddress"])
        seen_ports.add(port_id)
        for setting in plan.settings:
            name = setting.path.casefold()
            relevant_path = (name.rsplit(".", 1)[-1] in {"haspim", "multicastforwarding"}
                             or name.startswith("pim.") or ".pim." in name)
            if relevant_path and (setting.scope != "module" or setting.module_id == owner):
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "Raw settings conflict with typed PIM")
        if any(name.casefold() in {"haspim", "multicastforwarding"}
               or name.casefold().startswith("pim.") for name in node.parameters):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "Raw NED parameters conflict with typed PIM")
    _require(len(sparse_rps) <= 1, "This PIM-SM profile requires one RP for the whole graph")
    for profile in profiles.values():
        _require(len(profile["sparseRps"]) <= 1, "One MulticastRouter cannot use multiple PIM-SM RPs")
        profile["interfaces"].sort(key=lambda row: row["name"])
    return profiles


def _source_xml(profile: Mapping[str, Any]) -> str:
    root = ET.Element("config")
    for row in profile["interfaces"]:
        attrs = {"names": row["name"], "mode": row["mode"]}
        if row["mode"] == "dense":
            attrs["state-refresh"] = "true" if row["stateRefresh"] else "false"
        ET.SubElement(root, "interface", attrs)
    return ET.tostring(root, encoding="unicode", short_empty_elements=True)


def source_pim_settings(document: Mapping[str, Any], plan: EngineIR,
                        inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    profiles = _profile(document, plan, inventory)
    settings = []
    for owner, profile in sorted(profiles.items()):
        settings.extend((
            EngineSetting("module", "pim.addressFamily", "ipv4", module_id=owner),
            EngineSetting("module", "pim.checksumMode", "computed", module_id=owner),
            EngineSetting("module", "pim.pimInterfaceTable.pimConfig",
                          {"type": "xml", "value": _source_xml(profile)}, module_id=owner),
        ))
        if profile["sparseRps"]:
            settings.append(EngineSetting("module", "pim.pimSM.RP",
                                          next(iter(profile["sparseRps"])), module_id=owner))
    return tuple(settings)


def project_v3_pim_to_ir(document: dict[str, Any], plan: EngineIR,
                         inventory: Mapping[str, Any]) -> EngineIR:
    profiles = _profile(document, plan, inventory)
    settings = []
    for owner, profile in sorted(profiles.items()):
        root = ET.Element("config")
        for row in profile["interfaces"]:
            entry = ET.SubElement(root, "interface", names=row["name"], mode=row["mode"])
            if row["mode"] == "dense":
                entry.set("state-refresh", "true" if row["stateRefresh"] else "false")
        settings.extend((
            EngineSetting("module", "pim.addressFamily", "ipv4", module_id=owner),
            EngineSetting("module", "pim.checksumMode", "computed", module_id=owner),
            EngineSetting("module", "pim.pimInterfaceTable.pimConfig",
                          {"type": "xml", "value": ET.tostring(root, encoding="unicode")}, module_id=owner),
        ))
        if profile["sparseRps"]:
            settings.append(EngineSetting("module", "pim.pimSM.RP",
                                          next(iter(profile["sparseRps"])), module_id=owner))
    return replace(plan, settings=plan.settings + tuple(settings))
