"""INET 4.7 EIGRP for explicitly addressed IPv4 Ethernet routers."""
from dataclasses import replace
from ipaddress import IPv4Network
from xml.etree import ElementTree as ET

from .domain import DocumentError
from .engine_ir import EngineSetting

BINDING_ID = "inet-4.7.0-eigrp-ipv4-v1"
KIND = "network.routing.eigrp"
ROUTER = "inet.node.inet.Router"
CONFIG = "eigrp.configData"
TABLE6 = "eigrp.routingTableModule6"


def _instances(document):
    instances = {}
    for fact in document["facts"]:
        if fact["kind"] != KIND or fact["kindVersion"] != 1:
            continue
        owner = fact["ownerId"]
        if owner in instances:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "one EIGRP process per router")
        instances[owner] = fact
    return instances


def source_nodes(document):
    return {owner: {"hasEigrp": True} for owner in _instances(document)}


def _profiles(document, plan, inventory):
    instances = _instances(document)
    if not instances:
        return
    declarations = {d["type"]: d.get("source") for d in inventory["declarations"]}
    if (inventory["inet"]["version"] != "4.7.0"
            or declarations.get("inet.routing.eigrp.EigrpProcessDS") != "src/inet/routing/eigrp/EigrpProcessDS.ned"
            or declarations.get("inet.routing.eigrp.pdms.EigrpIpv4Pdm") != "src/inet/routing/eigrp/pdms/EigrpIpv4Pdm.ned"):
        raise DocumentError("MISSING_BINDING", "EIGRP requires INET 4.7.0 IPv4 EIGRP modules")
    nodes = {n.identity: n for n in plan.nodes}
    addresses = {f["ownerId"]: f["data"] for f in document["facts"]
                 if f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1}
    interfaces = {}
    for port in document["elements"]:
        if port["kind"] == "network.interface" and port["parentId"] in instances:
            interfaces.setdefault(port["parentId"], []).append(port)
    for owner, fact in sorted(instances.items()):
        node = nodes.get(owner)
        if node is None or node.ned_type != ROUTER or node.parameters.get("hasIpv4") is False:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "EIGRP requires an IPv4 Router")
        if "hasEigrp" in node.parameters or any(
            (s.scope != "module" or s.module_id == owner)
            and (s.path == "hasEigrp" or s.path.startswith("eigrp.")) for s in plan.settings
        ):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "raw settings conflict with EIGRP")
        passive = {r["targetId"] for r in fact["references"] if r["role"] == "passive"}
        networks, names = set(), []
        for port in interfaces.get(owner, []):
            props = port["properties"]
            binding = props["binding"]
            data = addresses.get(port["id"])
            if (props["adminState"] != "up" or props["mediaKind"] != "network.ethernet"
                    or binding.get("gate") != "ethg" or type(binding.get("index")) is not int or not data):
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "EIGRP requires active IPv4 Ethernet ports")
            network = IPv4Network((data["address"], data["prefixLength"]), strict=False)
            if network.network_address.is_unspecified:
                raise DocumentError("INVALID_FACT_VALUE", "EIGRP cannot use an all-networks selector")
            networks.add(network)
            if port["id"] in passive:
                names.append("eth" + str(binding["index"]))
        if not networks or len(names) != len(fact["references"]):
            raise DocumentError("INVALID_FACT_REFERENCE", "invalid or repeated passive EIGRP interface")
        yield owner, fact["data"], sorted(networks), sorted(names)


def source_settings(document, plan, inventory):
    result = []
    for owner, data, networks, passive in _profiles(document, plan, inventory):
        root = ET.Element("Device")
        routing = ET.SubElement(root, "Routing")
        process = ET.SubElement(ET.SubElement(routing, "EIGRP"), "ProcessIPv4",
                                asNumber=str(data["asNumber"]))
        entries = ET.SubElement(process, "Networks")
        for network in networks:
            entry = ET.SubElement(entries, "Network")
            ET.SubElement(entry, "IPAddress").text = str(network.network_address)
            ET.SubElement(entry, "Wildcard").text = str(network.hostmask)
        ET.SubElement(process, "MaximumPath").text = str(data["maximumPaths"])
        ET.SubElement(process, "Variance").text = str(data["variance"])
        for name in passive:
            ET.SubElement(process, "PassiveInterface").text = name
        result.append(EngineSetting("module", CONFIG, {"type": "xml", "value": ET.tostring(root, encoding="unicode")},
                                    module_id=owner))
        result.append(EngineSetting("module", TABLE6, "^.ipv6.routingTable", module_id=owner))
    return tuple(result)


def project(document, plan, inventory):
    nodes = {node.identity: node for node in plan.nodes}
    settings = list(plan.settings)
    for owner, data, networks, passive in _profiles(document, plan, inventory):
        node = nodes[owner]
        nodes[owner] = replace(node, parameters={**node.parameters, "hasEigrp": True})
        entries = "".join(
            f"<Network><IPAddress>{net.network_address}</IPAddress><Wildcard>{net.hostmask}</Wildcard></Network>"
            for net in networks)
        silent = "".join(f"<PassiveInterface>{name}</PassiveInterface>" for name in passive)
        xml = (f'<Device><Routing><EIGRP><ProcessIPv4 asNumber="{data["asNumber"]}">'
               f'<Networks>{entries}</Networks><MaximumPath>{data["maximumPaths"]}</MaximumPath>'
               f'<Variance>{data["variance"]}</Variance>{silent}</ProcessIPv4></EIGRP></Routing></Device>')
        settings.append(EngineSetting("module", CONFIG, {"type": "xml", "value": xml}, module_id=owner))
        # The dual-stack compound requires this parameter even with IPv6 disabled.
        settings.append(EngineSetting("module", TABLE6, "^.ipv6.routingTable", module_id=owner))
    return replace(plan, nodes=tuple(nodes.values()), settings=tuple(settings))
