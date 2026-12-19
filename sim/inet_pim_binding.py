"""Translate per-port PIM Dense Mode policies to INET's PimInterfaceTable."""
from xml.etree import ElementTree as ET

from .domain import DocumentError
from .engine_ir import EngineSetting

KIND = "network.routing.pim-dm"
CONFIG = "pim.pimInterfaceTable.pimConfig"
MODULES = {
    "inet.routing.pim.Pim": "src/inet/routing/pim/Pim.ned",
    "inet.routing.pim.modes.PimDm": "src/inet/routing/pim/modes/PimDm.ned",
    "inet.routing.pim.tables.PimInterfaceTable": "src/inet/routing/pim/tables/PimInterfaceTable.ned",
}


def policies(document):
    routers = {}
    for fact in document["facts"]:
        if fact["kind"] != KIND or fact["kindVersion"] != 1:
            continue
        targets = [ref["targetId"] for ref in fact["references"] if ref["role"] == "interface"]
        if len(targets) != 1:
            raise DocumentError("INVALID_FACT_REFERENCE", "PIM-DM requires one interface")
        ports = routers.setdefault(fact["ownerId"], {})
        if targets[0] in ports:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "duplicate PIM policy on interface")
        ports[targets[0]] = fact["data"]["stateRefresh"]
    return routers


def interface_rows(document, inventory, ports):
    routers = policies(document)
    if not routers:
        return
    declarations = {item["type"]: item.get("source") for item in inventory["declarations"]}
    if any(declarations.get(name) != path for name, path in MODULES.items()):
        raise DocumentError("MISSING_BINDING", "PIM-DM requires the INET 4.7.0 PIM modules")
    for owner, selected in sorted(routers.items()):
        rows = []
        for port_id, refresh in selected.items():
            port = ports.get(port_id)
            if not port or port["parentId"] != owner:
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "PIM requires an active IPv4 Ethernet port on its router")
            binding = port["properties"]["binding"]
            index = binding.get("index")
            if binding.get("gate") != "ethg" or type(index) is not int or index < 0:
                raise DocumentError("MISSING_BINDING", "PIM requires an indexed Ethernet gate")
            rows.append((index, refresh))
        yield owner, sorted(rows)


def source_settings(document, inventory, ports):
    for owner, rows in interface_rows(document, inventory, ports):
        root = ET.Element("config")
        for index, refresh in rows:
            ET.SubElement(root, "interface", {
                "names": f"eth{index}", "mode": "dense",
                "state-refresh": "true" if refresh else "false",
            })
        yield EngineSetting("module", CONFIG, {"type": "xml", "value": ET.tostring(root, encoding="unicode")},
                            module_id=owner)


def render(document, inventory, ports):
    for owner, rows in interface_rows(document, inventory, ports):
        # Only validated numeric indices and fixed enum literals enter this XML.
        entries = [f'<interface names="eth{index}" mode="dense" state-refresh="{str(refresh).lower()}" />'
                   for index, refresh in rows]
        yield EngineSetting("module", CONFIG, {"type": "xml", "value": "<config>" + "".join(entries) + "</config>"},
                            module_id=owner)
