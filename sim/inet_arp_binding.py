"""Explicit ARP resolution and proxy policy for INET IPv4 nodes."""
from dataclasses import replace

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting

BINDING_ID = "inet-4.7.0-ipv4-arp-v1"
KIND = "network.ipv4.arp"
HOST = "inet.node.inet.StandardHost"
ROUTER = "inet.node.inet.Router"
SUPPORTED = frozenset({HOST, ROUTER})
PREFIX = "ipv4.arp."


def _policies(document, plan, inventory):
    facts = [f for f in document["facts"] if f["kind"] == KIND and f["kindVersion"] == 1]
    if not facts:
        return
    if inventory["inet"]["version"] != "4.7.0" or not any(
        item["type"] == "inet.networklayer.arp.ipv4.Arp"
        and item.get("source") == "src/inet/networklayer/arp/ipv4/Arp.ned"
        for item in inventory["declarations"]
    ):
        raise DocumentError("MISSING_BINDING", "INET 4.7.0 Arp module required")
    nodes = {n.identity: n for n in plan.nodes}
    active = {e["id"]: e["parentId"] for e in document["elements"]
              if e["kind"] == "network.interface" and e["properties"].get("adminState") == "up"
              and e["properties"].get("mediaKind") == "network.ethernet"}
    addressed = {active[f["ownerId"]] for f in document["facts"]
                 if f["kind"] == "network.ipv4.address" and f["ownerId"] in active}
    seen = set()
    for fact in sorted(facts, key=lambda f: f["id"]):
        owner, data = fact["ownerId"], fact["data"]
        node = nodes.get(owner)
        if owner in seen:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "one ARP policy per device")
        seen.add(owner)
        if (owner not in addressed or node is None or node.ned_type not in SUPPORTED
                or node.parameters.get("hasIpv4") is False):
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "ARP needs an active addressed Ethernet interface")
        if data["proxyArp"] and node.ned_type != ROUTER:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "Proxy ARP requires a router")
        yield owner, data


def source_arp_settings(document, plan, inventory):
    expected = []
    for owner, data in _policies(document, plan, inventory):
        fields = {
            "ipv4.arp.typename": "Arp",
            "ipv4.arp.retryCount": data["retryCount"],
            "ipv4.arp.retryTimeout": {"type": "duration", "value": str(data["retrySeconds"]) + "s"},
            "ipv4.arp.cacheTimeout": {"type": "duration", "value": str(data["cacheSeconds"]) + "s"},
            "ipv4.arp.proxyArpInterfaces": "*" if data["proxyArp"] else "",
        }
        expected.extend(EngineSetting("module", path, value, module_id=owner)
                        for path, value in fields.items())
    return tuple(expected)


def project_v3_arp(document, plan: EngineIR, inventory) -> EngineIR:
    settings = list(plan.settings)
    for owner, data in _policies(document, plan, inventory):
        if any(s.path.lower().startswith(PREFIX) and
               (s.scope != "module" or s.module_id == owner) for s in plan.settings):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "raw ARP settings conflict with ARP policy")

        def emit(key, value):
            settings.append(EngineSetting("module", PREFIX + key, value, module_id=owner))

        emit("typename", "Arp")
        emit("retryCount", data["retryCount"])
        for key, field in (("retryTimeout", "retrySeconds"), ("cacheTimeout", "cacheSeconds")):
            emit(key, {"type": "duration", "value": f"{data[field]}s"})
        emit("proxyArpInterfaces", "*" if data["proxyArp"] else "")
    return replace(plan, settings=tuple(settings))
