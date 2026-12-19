"""One static IEC 62439-2 manager/client ring on INET Ethernet switches."""
from dataclasses import replace

from .domain import DocumentError
from .engine_ir import EngineSetting

BINDING_ID = "inet-4.7.0-mrp-ring-v1"
KIND = "network.layer2.mrp"
SWITCH = "inet.node.ethernet.EthernetSwitch"
L2 = "inet.linklayer.configurator.common.L2NetworkConfigurator"


def _members(document):
    members = {}
    for fact in document["facts"]:
        if fact["kind"] != KIND or fact["kindVersion"] != 1:
            continue
        owner = fact["ownerId"]
        if owner in members:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "duplicate MRP switch")
        members[owner] = fact["data"]
    return members


def source_nodes(document):
    return {owner: {"hasMrp": True} for owner in _members(document)}


def _ring(document, plan, inventory):
    members = _members(document)
    if not members:
        return {}
    if inventory["inet"]["version"] != "4.7.0" or not any(
        item["type"] == "inet.linklayer.mrp.Mrp" and item.get("source") == "src/inet/linklayer/mrp/Mrp.ned"
        for item in inventory["declarations"]
    ):
        raise DocumentError("MISSING_BINDING", "MRP requires INET 4.7.0 Mrp")
    if not 3 <= len(members) <= 50 or sum(m["manager"] for m in members.values()) != 1:
        raise DocumentError("INVALID_FACT_VALUE", "MRP requires 3–50 switches and one manager")
    profiles = {(m["domain"], m["recoveryMs"]) for m in members.values()}
    if len(profiles) != 1 or next(iter(profiles))[1] not in {10, 30, 200, 500}:
        raise DocumentError("INVALID_FACT_VALUE", "use one shared MRP domain and timing profile")
    if [n.ned_name for n in plan.nodes if n.ned_type == L2] != ["l2NetworkConfigurator"]:
        raise DocumentError("MISSING_BINDING", "MRP requires a named l2NetworkConfigurator")
    nodes = {n.identity: n for n in plan.nodes}
    if any(f["kind"] == "network.layer2.stp.instance" and f["ownerId"] in members
           for f in document["facts"]):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "MRP and STP cannot control the same switch")
    for owner in members:
        node = nodes.get(owner)
        if not node or node.ned_type != SWITCH:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "MRP requires EthernetSwitch")
        if "hasMrp" in node.parameters or node.parameters.get("hasStp"):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "conflicting switch loop control")
    for setting in plan.settings:
        if setting.scope == "module" and setting.module_id not in members:
            continue
        if (setting.path.startswith("mrp.") or setting.path in {"hasMrp", "hasStp"}
                or setting.path in {"bridging.typename", "macTable.typename"}
                or setting.path == "llc.typename" and setting.value != "Ieee8022Llc"):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "raw settings conflict with MRP")
    ports = {}
    for e in document["elements"]:
        if e["kind"] != "network.interface" or e["parentId"] not in members:
            continue
        props = e["properties"]
        gate = props["binding"]
        if props["mediaKind"] != "network.ethernet" or gate["gate"] != "ethg":
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "MRP requires indexed Ethernet interfaces")
        if props["adminState"] == "up":
            ports[e["id"]] = (e["parentId"], gate["index"])
    neighbors = {owner: {} for owner in members}
    for link in document["relations"]:
        if link["kind"] != "network.physical-link":
            continue
        a, b = ports.get(link["sourceId"]), ports.get(link["targetId"])
        if not a or not b:
            continue
        for (owner, index), (peer, _) in ((a, b), (b, a)):
            if owner == peer or peer in neighbors[owner]:
                raise DocumentError("INVALID_FACT_REFERENCE", "MRP needs distinct neighboring switches")
            neighbors[owner][peer] = index
    seen, pending = set(), [next(iter(members))]
    while pending:
        owner = pending.pop()
        if owner not in seen:
            seen.add(owner)
            pending.extend(neighbors[owner])
    if len(seen) != len(members) or any(len(set(n.values())) != 2 or len(n) != 2 for n in neighbors.values()):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "MRP members must form a single closed ring")
    return {owner: (members[owner], sorted(neighbors[owner].values())) for owner in sorted(members)}


def source_settings(document, plan, inventory):
    expected = []
    for owner, (data, ports) in _ring(document, plan, inventory).items():
        fields = {"mrp.mrpRole": "MRM" if data["manager"] else "MRC",
                  "mrp.uuid0": 0, "mrp.uuid1": data["domain"],
                  "mrp.ringPort1": ports[0], "mrp.ringPort2": ports[1],
                  "mrp.timingProfile": {"type": "duration", "value": str(data["recoveryMs"]) + "ms"}}
        expected.extend(EngineSetting("module", key, value, module_id=owner) for key, value in fields.items())
    return tuple(expected)


def project(document, plan, inventory):
    ring = _ring(document, plan, inventory)
    nodes = tuple(replace(n, parameters={**n.parameters, "hasMrp": True}) if n.identity in ring else n
                  for n in plan.nodes)
    settings = list(plan.settings)
    for owner, (data, (primary, secondary)) in ring.items():
        timing = {"type": "duration", "value": f"{data['recoveryMs']}ms"}
        for name, value in (("mrpRole", "MRM" if data["manager"] else "MRC"),
                            ("uuid0", 0), ("uuid1", data["domain"]), ("ringPort1", primary),
                            ("ringPort2", secondary), ("timingProfile", timing)):
            settings.append(EngineSetting("module", "mrp." + name, value, module_id=owner))
    return replace(plan, nodes=nodes, settings=tuple(settings))
