"""Version 1 of the paused INET 4.7.0 observation contract."""
import hashlib
import json
import re
from ipaddress import IPv4Address, IPv4Network


def profile(document, generated, run_id):
    nodes = {}
    root = generated.network_type.split(".")[-1]
    digest = hashlib.sha256(json.dumps(document, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    result = dict(documentId=document["id"], revision=document["revision"],
                  binding=f"v1:{run_id}:{digest}", nodes=nodes)
    for element in document["elements"]:
        binding = element.get("properties", {}).get("binding", {})
        kind = binding.get("nedType")
        if binding.get("parameters", {}).get("numWlanInterfaces", 0):
            return dict(result, nodes={})
        if kind not in ("inet.node.inet.Router", "inet.node.inet.StandardHost"):
            continue
        name = generated.module_names.get(element["id"], "")
        path = root + "." + name
        if (not re.fullmatch(r"m_[a-f0-9]{12}", name) or path in nodes or len(nodes) >= 16
                or set(binding.get("gateSizes", {})) - {"ethg", "pppg"}):
            return dict(result, nodes={})
        nodes[path] = dict(elementId=element["id"], nedType=kind, ports={})
    owners = {node["elementId"]: node for node in nodes.values()}
    for element in document["elements"]:
        owner = owners.get(element.get("parentId"))
        if owner and element["kind"] == "network.interface":
            binding = element["properties"]["binding"]
            if binding.get("gate") not in ("ethg", "pppg"):
                return dict(result, nodes={})
            key = f'{binding["gate"]}:{binding["index"]}'
            if key in owner["ports"] or len(owner["ports"]) >= 128:
                return dict(result, nodes={})
            owner["ports"][key] = element["id"]
    result["nodes"] = dict(sorted(nodes.items()))
    return result


def require(condition):
    if not condition:
        raise ValueError("invalid native network observation")


def number(value):
    require(re.fullmatch(r"0|[1-9][0-9]{0,9}", value))
    return int(value)


def decode_network(payload, expected):
    if payload == "UNSUPPORTED":
        return []
    require(payload.startswith("|") and len(payload) <= 30000 and expected)
    records = iter(payload[1:].split("|"))

    def read(tag):
        record = next(records, "").split(",")
        require(record[0] == tag)
        return record[1:]

    nodes = []
    remaining = 128
    for path, spec in expected.items():
        module, kind, count, routes = read("N")
        remaining -= number(count) + number(routes)
        require(module == path and kind == spec["nedType"] and remaining >= 0)
        interfaces = {}
        mapped = set()
        paths = set()
        for _ in range(number(count)):
            ident, name, full, gate, index, state, carrier, ip, mask, mac = read("I")
            key = gate + ":" + index
            port = spec["ports"].get(key)
            require((port and port not in mapped) or (key == "-:-1" and name == "lo0"))
            family = {"ethg": "eth", "pppg": "ppp", "-": "lo"}.get(gate)
            slot = "0" if gate == "-" else index
            require(family and name == family + slot and full == f"{path}.{family}[{slot}]")
            require(number(ident) not in interfaces and full not in paths
                    and state in ("0", "1", "2", "3") and carrier in ("0", "1")
                    and re.fullmatch(r"(?:[A-F0-9]{2}-){5}[A-F0-9]{2}", mac))
            if (ip, mask) != ("-", "-"):
                IPv4Network((str(IPv4Address(ip)), str(IPv4Address(mask))), strict=False)
            paths.add(full)
            if port:
                mapped.add(port)
            interfaces[number(ident)] = dict(interfaceId=int(ident), elementId=port, module=full,
                name=name, gate=key if port else None, carrier=carrier == "1",
                state=("UP", "DOWN", "GOING_UP", "GOING_DOWN")[int(state)],
                ipv4=None if ip == "-" else ip, netmask=None if mask == "-" else mask,
                mac=None if mac == "00-00-00-00-00-00" else mac)
        require(mapped == set(spec["ports"].values()))
        installed = []
        for _ in range(number(routes)):
            destination, prefix, gateway, egress, source, metric = read("R")
            network = IPv4Network((destination, number(prefix)))
            require(number(egress) in interfaces and source in ("C", "S", "S*", "ra", "R",
                    "O", "B", "D", "D EX", "l", "ba", "o", "a", "???"))
            installed.append(dict(destination=str(network), nextHop=str(IPv4Address(gateway)),
                                  interfaceId=int(egress), source=source, metric=number(metric)))
        nodes.append(dict(elementId=spec["elementId"], module=path,
                          interfaces=list(interfaces.values()), routes=installed))
    require(next(records, None) is None)
    return nodes
