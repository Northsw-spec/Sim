"""IPv6 RIPng port policy on the INET Router's single Rip application."""
from dataclasses import replace
from xml.etree import ElementTree as ET

from .domain import DocumentError
from .engine_ir import EngineSetting

KIND = "network.routing.ripng"
MODES = {"PASSIVE", "NoSplitHorizon", "SplitHorizon", "SplitHorizonPoisonedReverse"}


def _policies(document):
    routers = {}
    for fact in document["facts"]:
        if fact["kind"] != KIND or fact["kindVersion"] != 1:
            continue
        targets = [ref["targetId"] for ref in fact["references"] if ref["role"] == "interface"]
        if len(targets) != 1:
            raise DocumentError("INVALID_FACT_REFERENCE", "RIPng requires one interface")
        ports = routers.setdefault(fact["ownerId"], {})
        if targets[0] in ports:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "duplicate RIPng port")
        ports[targets[0]] = fact["data"]
    return routers


def source_nodes(document):
    return {owner: {"hasRip": True} for owner in _policies(document)}


def _profile(document, plan, inventory):
    policies = _policies(document)
    if not policies:
        return
    if inventory["inet"]["version"] != "4.7.0" or not any(
        item["type"] == "inet.routing.rip.Rip" and item.get("source") == "src/inet/routing/rip/Rip.ned"
        for item in inventory["declarations"]
    ):
        raise DocumentError("MISSING_BINDING", "RIPng requires INET 4.7.0 Rip")
    addresses = {f["ownerId"] for f in document["facts"] if f["kind"] == "network.ipv6.address"}
    ports = {e["id"]: e for e in document["elements"] if e["kind"] == "network.interface"}
    nodes = {n.identity: n for n in plan.nodes}
    for owner, selected in sorted(policies.items()):
        node = nodes.get(owner)
        if node is None or node.ned_type != "inet.node.inet.Router":
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "RIPng requires an INET Router")
        if "hasRip" in node.parameters or node.parameters.get("hasUdp") is False or any(
            (s.scope != "module" or s.module_id == owner) and
            (s.path.startswith("rip.") or s.path in {"hasRip", "hasUdp"}) for s in plan.settings
        ):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "conflicting RIPng or UDP settings")
        if any(pid not in ports or ports[pid]["parentId"] != owner or pid not in addresses
               for pid in selected):
            raise DocumentError("MISSING_BINDING", "RIPng needs an explicit IPv6 address on its own port")
        rows = []
        for pid, port in ports.items():
            if port["parentId"] != owner:
                continue
            props = port["properties"]
            gate = props["binding"]
            if props["mediaKind"] != "network.ethernet" or gate["gate"] != "ethg":
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "RIPng requires Ethernet interfaces")
            metric, mode = 1, "NoRIP"
            if pid in selected:
                metric, mode = selected[pid]["metric"], selected[pid]["mode"]
                if props["adminState"] != "up" or mode not in MODES or not 1 <= metric <= 15:
                    raise DocumentError("INVALID_FACT_VALUE", "invalid RIPng port, metric or mode")
            rows.append((gate["index"], metric, mode))
        yield owner, sorted(rows)


def source_settings(document, plan, inventory):
    settings = []
    for owner, rows in _profile(document, plan, inventory):
        root = ET.Element("config")
        for index, metric, mode in rows:
            ET.SubElement(root, "interface", {"names": f"eth{index}", "metric": str(metric), "mode": mode})
        fields = {"rip.mode": "RIPng", "rip.routingTableModule": "^.ipv6.routingTable",
                  "rip.startupTime": {"type": "duration", "value": "3s"},
                  "rip.ripConfig": {"type": "xml", "value": ET.tostring(root, encoding="unicode")}}
        settings.extend(EngineSetting("module", path, value, module_id=owner)
                        for path, value in fields.items())
    return tuple(settings)


def project(document, plan, inventory):
    routers = dict(_profile(document, plan, inventory))
    nodes = tuple(replace(n, parameters={**n.parameters, "hasRip": True})
                  if n.identity in routers else n for n in plan.nodes)
    settings = list(plan.settings)
    for owner, rows in routers.items():
        interfaces = "".join(
            f'<interface names="eth{i}" metric="{metric}" mode="{mode}" />'
            for i, metric, mode in rows
        )
        # INET derives UDP port 521 directly from mode.
        settings.extend((
            EngineSetting("module", "rip.mode", "RIPng", module_id=owner),
            EngineSetting("module", "rip.routingTableModule", "^.ipv6.routingTable", module_id=owner),
            EngineSetting("module", "rip.startupTime", {"type": "duration", "value": "3s"}, module_id=owner),
            EngineSetting("module", "rip.ripConfig", {"type": "xml", "value": "<config>" + interfaces + "</config>"},
                          module_id=owner),
        ))
    return replace(plan, nodes=nodes, settings=tuple(settings))
