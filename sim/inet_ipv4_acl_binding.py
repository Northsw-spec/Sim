"""One router-wide IPv4 UDP egress discard rule using INET 4.7.0 IPsec SPD."""
from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from dataclasses import replace

from .domain import DocumentError
from .engine_ir import EngineSetting
from .inet_ipv4_binding import INET_VERSION

BINDING_ID = "inet-4.7.0-ipv4-udp-egress-acl-v1"
KIND = "network.security.ipv4.egress-acl@1"
ROUTER = "inet.node.inet.Router"
ENABLE = "ipv4.hasIpsec"
CONFIG = "ipv4.ipsec.spdConfig"


def _fail(code, message):
    raise DocumentError(code, message)


def _source_profile(document, plan, inventory):
    """Resolve the single explicit rule and its directly connected endpoints."""
    facts = [f for f in document["facts"] if f["kind"] + "@" + str(f["kindVersion"]) == KIND]
    if len(facts) != 1 or inventory.get("inet", {}).get("version") != INET_VERSION:
        _fail("UNSUPPORTED_ACL_PROFILE", "IPv4 egress ACL requires one rule and INET 4.7.0")
    declarations = {d["type"]: d for d in inventory["declarations"]}
    for name, path in (
        ("inet.networklayer.ipsec.IPsec", "src/inet/networklayer/ipsec/IPsec.ned"),
        ("inet.networklayer.ipv4.Ipv4NetworkLayer", "src/inet/networklayer/ipv4/Ipv4NetworkLayer.ned"),
    ):
        if declarations.get(name, {}).get("source") != path:
            _fail("MISSING_BINDING", "pinned INET ACL dependency is absent")
    fact = facts[0]
    router = fact["ownerId"]
    nodes = {n.identity: n for n in plan.nodes}
    if router not in nodes or nodes[router].ned_type != ROUTER:
        _fail("NOT_SEMANTICALLY_BOUND", "egress ACL must be owned by an INET Router")
    data = fact["data"]
    if (set(data) != {"protocol", "destinationPort", "action", "defaultAction"}
            or data["protocol"] != "udp" or data["action"] != "discard"
            or data["defaultAction"] != "bypass"
            or type(data["destinationPort"]) is not int
            or not 1 <= data["destinationPort"] <= 65535):
        _fail("UNSUPPORTED_ACL_PROFILE", "ACL supports one UDP destination-port discard with bypass default")
    refs = fact["references"]
    roles = {r["role"]: r["targetId"] for r in refs}
    if len(refs) != 2 or set(roles) != {"source-host", "destination-host"}:
        _fail("INVALID_FACT_REFERENCE", "ACL needs distinct source and destination hosts")
    source, destination = roles["source-host"], roles["destination-host"]
    if source == destination or any(h not in nodes or nodes[h].ned_type != "inet.node.inet.StandardHost"
                                    for h in (source, destination)):
        _fail("UNSUPPORTED_ACL_TOPOLOGY", "ACL endpoints must be distinct StandardHosts")
    ports = [e for e in document["elements"] if e["kind"] == "network.interface"]
    router_ports = [p for p in ports if p.get("parentId") == router]
    if len(router_ports) != 2:
        _fail("UNSUPPORTED_ACL_TOPOLOGY", "ACL profile requires exactly two router interfaces")
    used = set()
    used_gates = set()

    def endpoint(host):
        hp = [p for p in ports if p.get("parentId") == host]
        if len(hp) != 1:
            _fail("UNSUPPORTED_ACL_TOPOLOGY", "each ACL endpoint needs one interface")
        host_port = hp[0]
        links = [r for r in document["relations"] if r["kind"] == "network.physical-link"
                 and host_port["id"] in (r["sourceId"], r["targetId"])]
        if len(links) != 1:
            _fail("UNSUPPORTED_ACL_TOPOLOGY", "ACL host must be directly linked to the router")
        link = links[0]
        other = link["targetId"] if link["sourceId"] == host_port["id"] else link["sourceId"]
        rp = next((p for p in router_ports if p["id"] == other), None)
        if rp is None or other in used:
            _fail("UNSUPPORTED_ACL_TOPOLOGY", "ACL links must use distinct router interfaces")
        used.add(other)
        for port in (host_port, rp):
            props = port.get("properties", {})
            binding = props.get("binding", {})
            if (props.get("adminState") != "up" or props.get("mediaKind") != "network.ethernet"
                    or binding.get("gate") != "ethg" or type(binding.get("index")) is not int
                    or binding["index"] < 0):
                _fail("UNSUPPORTED_ACL_TOPOLOGY", "ACL requires enabled bound Ethernet ports")
        compiled = [c for c in plan.connections if c.identity == link["id"]]
        def gate(p):
            b = p["properties"]["binding"]
            return p["parentId"], b["gate"], b["index"]
        if gate(rp) in used_gates:
            _fail("UNSUPPORTED_ACL_TOPOLOGY", "ACL router interfaces share a compiled Ethernet gate")
        used_gates.add(gate(rp))
        if (len(compiled) != 1 or compiled[0].direction != "bidirectional"
                or {(e.node_id, e.gate, e.index) for e in (compiled[0].source, compiled[0].target)}
                != {gate(host_port), gate(rp)}):
            _fail("UNSUPPORTED_ACL_TOPOLOGY", "ACL source link differs from compiled endpoints")

        def address(port):
            rows = [f for f in document["facts"] if f["kind"] == "network.ipv4.address"
                    and f["kindVersion"] == 1 and f["ownerId"] == port["id"]]
            if len(rows) != 1:
                _fail("NOT_SEMANTICALLY_BOUND", "ACL requires one explicit IPv4 address per interface")
            d = rows[0]["data"]
            try:
                addr = ipaddress.IPv4Address(d["address"])
                net = ipaddress.IPv4Network((str(addr), d["prefixLength"]), strict=False)
            except (KeyError, ValueError, TypeError) as error:
                raise DocumentError("INVALID_FACT_VALUE", "invalid ACL interface address") from error
            if (addr.is_multicast or addr.is_loopback or addr.is_reserved or addr.packed[0] == 0
                    or str(addr) != d["address"] or type(d["prefixLength"]) is not int
                    or not 1 <= d["prefixLength"] <= 30 or addr in (net.network_address, net.broadcast_address)):
                _fail("INVALID_FACT_VALUE", "ACL requires canonical usable IPv4 addresses")
            return addr, net
        ha, hn = address(host_port)
        ra, rn = address(rp)
        if ha == ra or hn != rn:
            _fail("UNSUPPORTED_ACL_TOPOLOGY", "ACL link addresses must share a usable subnet")
        return ha, hn

    src, sn = endpoint(source)
    dst, dn = endpoint(destination)
    if sn.overlaps(dn):
        _fail("UNSUPPORTED_ACL_TOPOLOGY", "ACL subnets must not overlap")
    if any(f["kind"] == "network.nat.ipv4.static-map" and f["ownerId"] == router
           for f in document["facts"]):
        _fail("UNSUPPORTED_ACL_PROFILE", "ACL and NAT on the same router are outside this profile")
    # Raw overrides could change the stack, policy or hook ordering. Fail closed
    # for global/pattern settings as well as settings on this router.
    protected = ("hasipsec", "spdconfig", "ipv4.typename", "nattable.config", "ipsec.typename")
    def conflicts(path):
        folded = path.casefold()
        return any(folded == p or folded.endswith("." + p) for p in protected)
    if any(conflicts(k) for k in nodes[router].parameters):
        _fail("DUPLICATE_SEMANTIC_AUTHORITY", "raw router parameters conflict with typed ACL")
    if any(conflicts(s.path) and (s.scope != "module" or s.module_id == router) for s in plan.settings):
        _fail("DUPLICATE_SEMANTIC_AUTHORITY", "raw INI settings conflict with typed ACL")
    return router, str(src), str(dst), data["destinationPort"]


def _render_policy(src, dst, port):
    root = ET.Element("config")
    rule = ET.SubElement(root, "SecurityPolicy")
    selector = ET.SubElement(rule, "Selector")
    for tag, value in (("LocalAddress", src), ("RemoteAddress", dst),
                       ("Protocol", "UDP"), ("RemotePort", str(port))):
        ET.SubElement(selector, tag).text = value
    ET.SubElement(rule, "Direction").text = "OUT"
    ET.SubElement(rule, "Action").text = "DISCARD"
    fallback = ET.SubElement(root, "SecurityPolicy")
    ET.SubElement(fallback, "Selector")
    ET.SubElement(fallback, "Direction").text = "OUT"
    ET.SubElement(fallback, "Action").text = "BYPASS"
    inbound = ET.SubElement(root, "SecurityPolicy")
    ET.SubElement(inbound, "Selector")
    ET.SubElement(inbound, "Direction").text = "IN"
    ET.SubElement(inbound, "Action").text = "BYPASS"
    return ET.tostring(root, encoding="unicode")


def source_ipv4_acl_settings(document, plan, inventory):
    router, src, dst, port = _source_profile(document, plan, inventory)
    # Construct the oracle independently from the renderer. The XML structure
    # and rule order are part of the pinned INET SPD contract.
    policy = (
        "<config><SecurityPolicy><Selector><LocalAddress>" + src
        + "</LocalAddress><RemoteAddress>" + dst
        + "</RemoteAddress><Protocol>UDP</Protocol><RemotePort>" + str(port)
        + "</RemotePort></Selector><Direction>OUT</Direction><Action>DISCARD</Action>"
        + "</SecurityPolicy><SecurityPolicy><Selector /><Direction>OUT</Direction>"
        + "<Action>BYPASS</Action></SecurityPolicy><SecurityPolicy><Selector />"
        + "<Direction>IN</Direction><Action>BYPASS</Action></SecurityPolicy></config>"
    )
    return (EngineSetting("module", ENABLE, True, module_id=router),
            EngineSetting("module", CONFIG, {"type": "xml", "value": policy}, module_id=router))


def project_v3_ipv4_acl(document, plan, inventory):
    router, src, dst, port = _source_profile(document, plan, inventory)
    settings = (EngineSetting("module", ENABLE, True, module_id=router),
                EngineSetting("module", CONFIG, {"type": "xml", "value": _render_policy(src, dst, port)},
                              module_id=router))
    return replace(plan, settings=plan.settings + settings)
