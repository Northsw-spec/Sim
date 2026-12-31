"""Typed single-ring MRP for the pinned INET EthernetSwitch model."""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting

BINDING_ID = "inet-4.7.0-mrp-single-ring-v1"
KIND = "network.layer2.mrp"
SWITCH = "inet.node.ethernet.EthernetSwitch"
MRP = "inet.linklayer.mrp.Mrp"
RELAY = "inet.linklayer.mrp.MrpRelay"
L2_CONFIG = "inet.linklayer.configurator.common.L2NetworkConfigurator"
SOURCE_HASHES = {
    SWITCH: "66b3183d7998d691e48761ae0245cc9ac32688710158fccca843eb5e035d3482",
    MRP: "5e9307f39289f1ca0e7d1196facf70d070b369a517af59fbc935713e39c93dad",
    RELAY: "abca9dbb924a719088e53e0c0f38431207ee8234970a5f67b855c5e20ab8107e",
    L2_CONFIG: "3844672de6ceb641bac8296fb3d2b4c79d430caeff28e05855c268099fcc8f17",
}
PATHS = frozenset({"bridging.typename", "mrp.mrpRole", "mrp.ringPort1", "mrp.ringPort2",
                   "mrp.uuid0", "mrp.uuid1", "mrp.timingProfile"})


def _require(condition: bool, message: str, code: str = "UNSUPPORTED_MRP_PROFILE") -> None:
    if not condition:
        raise DocumentError(code, message)


def _facts(document: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return sorted((f for f in document["facts"] if f["kind"] == KIND
                   and f["kindVersion"] == 1), key=lambda f: f["ownerId"])


def source_mrp_node_contract(document: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    facts = _facts(document)
    _require(len({f["ownerId"] for f in facts}) == len(facts),
             "Duplicate MRP switch authority", "DUPLICATE_SEMANTIC_AUTHORITY")
    return {f["ownerId"]: {"hasMrp": True} for f in facts}


def _profiles(document: Mapping[str, Any], plan: EngineIR,
              inventory: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    facts = _facts(document)
    if not facts:
        return {}
    _require(inventory.get("inet", {}).get("version") == "4.7.0" and not plan.native_root,
             "MRP requires the pinned INET graph model")
    declarations = {row["type"]: row for row in inventory["declarations"]}
    _require(all(declarations.get(name, {}).get("sourceSha256") == digest
                 for name, digest in SOURCE_HASHES.items()),
             "Pinned MRP source changed", "MODEL_SOURCE_DRIFT")
    configs = [n for n in plan.nodes if n.ned_type == L2_CONFIG]
    _require(len(configs) == 1 and configs[0].ned_name == "l2NetworkConfigurator",
             "MRP requires the named L2NetworkConfigurator", "MISSING_BINDING")
    _require(3 <= len(facts) <= 50, "An MRP ring requires 3 to 50 switches")
    nodes = {n.identity: n for n in plan.nodes}
    elements = {e["id"]: e for e in document["elements"]}
    owners = {f["ownerId"] for f in facts}
    _require(len(owners) == len(facts), "Duplicate MRP owner", "DUPLICATE_SEMANTIC_AUTHORITY")
    _require(sum(f["data"]["manager"] is True for f in facts) == 1,
             "An MRP ring requires exactly one manager")
    _require(all(type(f["data"]["manager"]) is bool for f in facts),
             "Only fixed manager and client roles are supported")
    ring_profiles = {(f["data"]["domain"], f["data"]["recoveryMs"]) for f in facts}
    _require(len(ring_profiles) == 1, "All ring members must share the same domain and timing profile")
    # Older authored MRP facts have no port references. A ring port can
    # still be identified without guessing when it is one of exactly two
    # explicit cables to other members. Optional references set their order.
    member_ports = {owner: set() for owner in owners}
    for link in document["relations"]:
        if link["kind"] != "network.physical-link":
            continue
        a, b = link["sourceId"], link["targetId"]
        left, right = elements.get(a, {}).get("parentId"), elements.get(b, {}).get("parentId")
        if left in owners and right in owners and left != right:
            member_ports[left].add(a)
            member_ports[right].add(b)
    selected: dict[str, str] = {}
    profiles = {}
    for fact in facts:
        owner, data = fact["ownerId"], fact["data"]
        node = nodes.get(owner)
        _require(node is not None and node.ned_type == SWITCH,
                 "MRP requires EthernetSwitch owners", "NOT_SEMANTICALLY_BOUND")
        _require(not any(k.casefold() in {"hasmrp", "hasstp", "spanningtreeprotocol"}
                         or k.casefold().startswith("mrp.") for k in node.parameters),
                 "Typed MRP conflicts with raw switch parameters", "DUPLICATE_SEMANTIC_AUTHORITY")
        _require(not any(f["kind"] == "network.layer2.stp.instance" and f["ownerId"] == owner
                         for f in document["facts"]),
                 "MRP and STP cannot control the same switch", "DUPLICATE_SEMANTIC_AUTHORITY")
        refs = {r["role"]: r["targetId"] for r in fact["references"]}
        _require(len(member_ports[owner]) == 2, "MRP requires exactly two links to ring members")
        if not fact["references"]:
            for port_id in member_ports[owner]:
                port = elements.get(port_id, {})
                binding = port.get("properties", {}).get("binding", {})
                _require(port.get("kind") == "network.interface"
                         and binding.get("gate") == "ethg"
                         and type(binding.get("index")) is int,
                         "MRP ring links require indexed Ethernet interfaces")
            candidates = sorted(member_ports[owner], key=lambda port_id:
                                elements[port_id]["properties"]["binding"]["index"])
            refs = dict(zip(("primary", "secondary"), candidates))
        _require((not fact["references"] or len(fact["references"]) == 2)
                 and set(refs) == {"primary", "secondary"}
                 and set(refs.values()) == member_ports[owner],
                 "MRP port references must identify the two distinct links to ring members")
        indices = []
        for role in ("primary", "secondary"):
            port_id = refs[role]
            port = elements.get(port_id, {})
            props = port.get("properties", {})
            binding = props.get("binding", {})
            index = binding.get("index")
            _require(port.get("kind") == "network.interface" and port.get("parentId") == owner
                     and props.get("mediaKind") == "network.ethernet" and props.get("adminState") == "up"
                     and binding.get("gate") == "ethg" and type(index) is int and index >= 0
                     and index < node.gate_sizes.get("ethg", 0) and port_id not in selected,
                     "MRP ring ports require unique active Ethernet gate indices")
            selected[port_id] = owner
            indices.append(index)
        _require(indices[0] != indices[1], "MRP ring port indices must differ")
        _require(type(data["domain"]) is int and 1 <= data["domain"] <= 65535
                 and type(data["recoveryMs"]) is int and data["recoveryMs"] in {10, 30, 200, 500},
                 "Invalid MRP domain or timing profile")
        # The existing 16-bit Sim domain is mapped to the low bits of the
        # INET 128-bit ring UUID. All members use the same explicit domain.
        profiles[owner] = {"role": "MRM" if data["manager"] else "MRC",
                           "port1": indices[0], "port2": indices[1],
                           "uuid0": 0, "uuid1": data["domain"],
                           "timingMs": data["recoveryMs"]}
    adjacency = {owner: set() for owner in owners}
    used = set()
    for link in document["relations"]:
        if link["kind"] != "network.physical-link":
            continue
        a, b = link["sourceId"], link["targetId"]
        if a not in selected and b not in selected:
            continue
        _require(a in selected and b in selected and selected[a] != selected[b]
                 and a not in used and b not in used,
                 "Every MRP ring port must connect once to another ring member")
        x, y = selected[a], selected[b]
        _require(y not in adjacency[x], "Parallel MRP ring links are unsupported")
        adjacency[x].add(y)
        adjacency[y].add(x)
        used.update((a, b))
    _require(used == set(selected) and all(len(v) == 2 for v in adjacency.values()),
             "MRP ports must form a closed ring")
    reached, pending = set(), [next(iter(owners))]
    while pending:
        owner = pending.pop()
        if owner not in reached:
            reached.add(owner)
            pending.extend(adjacency[owner] - reached)
    _require(reached == owners, "MRP members must form one connected ring")
    for setting in plan.settings:
        path = setting.path.casefold()
        if path.endswith("llc.typename"):
            if setting.scope != "module" or setting.module_id in owners:
                _require(setting.value == "Ieee8022Llc",
                         "MRP requires Ieee8022Llc", "DUPLICATE_SEMANTIC_AUTHORITY")
        if any(path.endswith(suffix) for suffix in
               ("bridging.typename", "mactable.typename", "l2nodeconfigurator.typename")):
            _require(setting.scope == "module" and setting.module_id not in owners,
                     "Typed MRP owns the switch forwarding components", "DUPLICATE_SEMANTIC_AUTHORITY")
        if (path.rsplit(".", 1)[-1] in {"hasmrp", "hasstp", "spanningtreeprotocol"}
                or path.startswith("mrp.") or ".mrp." in path):
            _require(setting.scope == "module" and setting.module_id not in owners,
                     "Raw settings conflict with typed MRP", "DUPLICATE_SEMANTIC_AUTHORITY")
    return profiles


def source_mrp_settings(document: Mapping[str, Any], plan: EngineIR,
                        inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    profiles = _profiles(document, plan, inventory)
    settings = []
    for owner, p in sorted(profiles.items()):
        settings.append(EngineSetting("module", "bridging.typename", "sim.observers.SimMrpRelay", module_id=owner))
        for path, value in (("mrp.mrpRole", p["role"]), ("mrp.ringPort1", p["port1"]),
                            ("mrp.ringPort2", p["port2"]), ("mrp.uuid0", p["uuid0"]),
                            ("mrp.uuid1", p["uuid1"]),
                            ("mrp.timingProfile", {"type": "duration", "value": str(p["timingMs"]) + "ms"})):
            settings.append(EngineSetting("module", path, value, module_id=owner))
    return tuple(settings)


def project_v3_mrp_to_ir(document: dict[str, Any], plan: EngineIR,
                         inventory: Mapping[str, Any]) -> EngineIR:
    profiles = _profiles(document, plan, inventory)
    if not profiles:
        return plan
    nodes = tuple(replace(n, parameters={**n.parameters, "hasMrp": True})
                  if n.identity in profiles else n for n in plan.nodes)
    settings = []
    for owner, p in sorted(profiles.items()):
        values = {"bridging.typename": "sim.observers.SimMrpRelay",
                  "mrp.mrpRole": p["role"], "mrp.ringPort1": p["port1"],
                  "mrp.ringPort2": p["port2"], "mrp.uuid0": p["uuid0"],
                  "mrp.uuid1": p["uuid1"],
                  "mrp.timingProfile": {"type": "duration", "value": str(p["timingMs"]) + "ms"}}
        settings.extend(EngineSetting("module", path, value, module_id=owner)
                        for path, value in values.items())
    return replace(plan, nodes=nodes, settings=plan.settings + tuple(settings))
