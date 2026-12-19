"""Translate per-port PIM Dense and Sparse Mode policies to INET's PimInterfaceTable."""
from ipaddress import IPv4Address
from xml.etree import ElementTree as ET

from .domain import DocumentError
from .engine_ir import EngineSetting

KIND = "network.routing.pim-dm"
SPARSE = "network.routing.pim-sm"
RP = "pim.pimSM.RP"
CONFIG = "pim.pimInterfaceTable.pimConfig"
MODULES = {
    "inet.routing.pim.Pim": "src/inet/routing/pim/Pim.ned",
    "inet.routing.pim.modes.PimDm": "src/inet/routing/pim/modes/PimDm.ned",
    "inet.routing.pim.tables.PimInterfaceTable": "src/inet/routing/pim/tables/PimInterfaceTable.ned",
}


def policies(document):
    routers = {}
    for fact in document["facts"]:
        if fact["kind"] not in {KIND, SPARSE} or fact["kindVersion"] != 1:
            continue
        targets = [ref["targetId"] for ref in fact["references"] if ref["role"] == "interface"]
        if len(targets) != 1:
            raise DocumentError("INVALID_FACT_REFERENCE", "PIM requires one interface")
        ports = routers.setdefault(fact["ownerId"], {})
        if targets[0] in ports:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "duplicate PIM policy on interface")
        if fact["kind"] == SPARSE:
            ports[targets[0]] = ("sparse", False)
        else:
            ports[targets[0]] = ("dense", fact["data"]["stateRefresh"])
    return routers


def rendezvous(document, routers):
    addresses = {fact["data"]["rpAddress"] for fact in document["facts"]
                 if fact["kind"] == SPARSE and fact["kindVersion"] == 1}
    if not addresses:
        return None
    if len(addresses) != 1:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "PIM-SM requires one common rendezvous point")
    address = IPv4Address(next(iter(addresses)))
    interfaces = [f["ownerId"] for f in document["facts"]
                  if f["kind"] == "network.ipv4.address" and f["data"]["address"] == str(address)]
    if (address.is_multicast or address.is_loopback or address.is_unspecified or address.is_reserved
            or len(interfaces) != 1 or not any(
                selected.get(interfaces[0]) == ("sparse", False) for selected in routers.values())):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "RP must identify a unique PIM-SM router interface")
    return str(address)


def interface_rows(document, inventory, ports):
    routers = policies(document)
    if not routers:
        return
    declarations = {item["type"]: item.get("source") for item in inventory["declarations"]}
    rp = rendezvous(document, routers)
    if rp and declarations.get("inet.routing.pim.modes.PimSm") != "src/inet/routing/pim/modes/PimSm.ned":
        raise DocumentError("MISSING_BINDING", "PIM-SM requires INET 4.7.0 PimSm")
    if any(declarations.get(name) != path for name, path in MODULES.items()):
        raise DocumentError("MISSING_BINDING", "PIM requires the INET 4.7.0 PIM modules")
    for owner, selected in sorted(routers.items()):
        rows = []
        for port_id, (mode, refresh) in selected.items():
            port = ports.get(port_id)
            if not port or port["parentId"] != owner:
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "PIM requires an active IPv4 Ethernet port on its router")
            binding = port["properties"]["binding"]
            index = binding.get("index")
            if binding.get("gate") != "ethg" or type(index) is not int or index < 0:
                raise DocumentError("MISSING_BINDING", "PIM requires an indexed Ethernet gate")
            rows.append((index, mode, refresh))
        yield owner, sorted(rows), rp if any(mode == "sparse" for _, mode, _ in rows) else None


def source_settings(document, inventory, ports):
    for owner, rows, rp in interface_rows(document, inventory, ports):
        if rp:
            yield EngineSetting("module", "pim.pimSM.RP", rp, module_id=owner)
        root = ET.Element("config")
        for index, mode, refresh in rows:
            ET.SubElement(root, "interface", {
                "names": f"eth{index}", "mode": mode,
                "state-refresh": "true" if refresh else "false",
            })
        yield EngineSetting("module", CONFIG, {"type": "xml", "value": ET.tostring(root, encoding="unicode")},
                            module_id=owner)


def render(document, inventory, ports):
    for owner, rows, rp in interface_rows(document, inventory, ports):
        if rp:
            yield EngineSetting("module", RP, rp, module_id=owner)
        # Only validated numeric indices and fixed enum literals enter this XML.
        entries = [f'<interface names="eth{index}" mode="{mode}" state-refresh="{str(refresh).lower()}" />'
                   for index, mode, refresh in rows]
        yield EngineSetting("module", CONFIG, {"type": "xml", "value": "<config>" + "".join(entries) + "</config>"},
                            module_id=owner)
