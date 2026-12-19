"""Static IEEE 802.1AS timing trees on INET Ethernet switches."""
from collections import deque
from dataclasses import replace

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineSetting

BINDING_ID = "inet-4.7.0-gptp-tree-v1"
KIND = "network.layer2.gptp"
SWITCH = "inet.node.ethernet.EthernetSwitch"
RESOLUTION = "simtime-resolution"
LAYER = {"ethernet.typename": "EthernetLayer", "eth[*].typename": "LayeredEthernetInterface"}


def _members(document):
    members = {}
    for fact in document["facts"]:
        if fact["kind"] != KIND or fact["kindVersion"] != 1:
            continue
        owner = fact["ownerId"]
        if owner in members:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "duplicate gPTP switch")
        members[owner] = fact["data"]
    return members


def source_nodes(document):
    return {owner: {"hasGptp": True} for owner in _members(document)}


def _tree(document, plan, inventory):
    members = _members(document)
    if not members:
        return {}
    if inventory["inet"]["version"] != "4.7.0" or not any(
        item["type"] == "inet.linklayer.ieee8021as.Gptp"
        and item.get("source") == "src/inet/linklayer/ieee8021as/Gptp.ned"
        for item in inventory["declarations"]
    ):
        raise DocumentError("MISSING_BINDING", "INET 4.7.0 Gptp is required")
    # Signed 64-bit femtosecond ticks leave just over 9223 seconds.
    if duration_seconds(plan.time_limit) > 9200:
        raise DocumentError("INVALID_DURATION", "gPTP requires a time limit of at most 9200s")
    roots = [owner for owner, data in members.items() if data["grandmaster"]]
    if len(roots) != 1 or len(members) < 2:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "gPTP needs one grandmaster and at least one peer")
    nodes = {node.identity: node for node in plan.nodes}
    for owner in members:
        if owner not in nodes or nodes[owner].ned_type != SWITCH:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "gPTP requires EthernetSwitch")
        if "hasGptp" in nodes[owner].parameters:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "raw hasGptp conflicts with timing tree")
    ports = {}
    for element in document["elements"]:
        if element["kind"] != "network.interface" or element.get("parentId") not in members:
            continue
        props = element["properties"]
        gate = props.get("binding", {})
        if (props.get("adminState") == "up" and props.get("mediaKind") == "network.ethernet"
                and gate.get("gate") == "ethg" and type(gate.get("index")) is int):
            ports[element["id"]] = (element["parentId"], "eth" + str(gate["index"]))
    graph = {owner: [] for owner in members}
    links = 0
    for link in document["relations"]:
        if link["kind"] != "network.physical-link":
            continue
        a, b = ports.get(link["sourceId"]), ports.get(link["targetId"])
        if a and b:
            graph[a[0]].append((b[0], a[1], b[1]))
            graph[b[0]].append((a[0], b[1], a[1]))
            links += 1
    root = roots[0]
    upstream = {root: ""}
    downstream = {owner: [] for owner in members}
    queue = deque([root])
    while queue:
        owner = queue.popleft()
        for peer, local, remote in sorted(graph[owner]):
            if peer not in upstream:
                downstream[owner].append(local)
                upstream[peer] = remote
                queue.append(peer)
    if len(upstream) != len(members) or links != len(members) - 1:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "gPTP switches must form one connected Ethernet tree")
    return {owner: (upstream[owner], downstream[owner]) for owner in sorted(members)}


def source_settings(document, plan, inventory):
    tree = _tree(document, plan, inventory)
    if not tree:
        return ()
    expected = [EngineSetting("global", RESOLUTION, -15)]
    for owner, (parent, children) in tree.items():
        fields = dict(LAYER)
        fields["gptp.gptpNodeType"] = ("MASTER_NODE" if not parent else
                                      "BRIDGE_NODE" if children else "SLAVE_NODE")
        fields["gptp.slavePort"] = parent
        fields["gptp.masterPorts"] = {"type": "list", "value": children}
        expected.extend(EngineSetting("module", key, value, module_id=owner)
                        for key, value in fields.items())
    return tuple(expected)


def project(document, plan, inventory):
    tree = _tree(document, plan, inventory)
    if not tree:
        return plan
    for setting in plan.settings:
        if setting.scope == "module" and setting.module_id not in tree:
            continue
        if (setting.path in (RESOLUTION, "hasGptp", "clock.typename")
                or setting.path.startswith("gptp.")
                or (setting.path in LAYER and (setting.scope == "module"
                    or setting.value != LAYER[setting.path]))):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "conflicting gPTP or Ethernet settings")
    settings = list(plan.settings)
    settings.append(EngineSetting("global", RESOLUTION, -15))
    for owner, (up, down) in tree.items():
        role = "BRIDGE_NODE" if down else "SLAVE_NODE"
        for key, value in LAYER.items():
            settings.append(EngineSetting("module", key, value, module_id=owner))
        settings.extend((
            EngineSetting("module", "gptp.gptpNodeType", role if up else "MASTER_NODE", module_id=owner),
            EngineSetting("module", "gptp.slavePort", up, module_id=owner),
            EngineSetting("module", "gptp.masterPorts", {"type": "list", "value": down}, module_id=owner),
        ))
    nodes = tuple(replace(n, parameters={**n.parameters, "hasGptp": True})
                  if n.identity in tree else n for n in plan.nodes)
    return replace(plan, nodes=nodes, settings=tuple(settings))
