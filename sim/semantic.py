"""NetworkDocument v2: typed, coordinate-free facts and a strict INET projection.

This is a migration boundary, not a second network simulator. The bridge
round-trips legacy NED/INI data exactly and rejects new semantic facts that
lack verified engine bindings. No undocumented feature is silently discarded.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from .domain import DocumentError, MAX_DOCUMENT_DEVICES, MAX_DOCUMENT_INTERFACES, MAX_DOCUMENT_LINKS, validate_document

# Prevent oversized semantic-only documents from exhausting server memory or
# making browser mutations quadratically expensive before schema validation.
MAX_DOCUMENT_TYPED_FACTS = 50_000
MAX_DOCUMENT_MEMBERSHIPS = 50_000


def _object(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DocumentError("INVALID_V2", "expected an object", path)
    return value


def _keys(item: dict[str, Any], allowed: set[str], required: set[str], path: str) -> None:
    if set(item) - allowed or required - set(item):
        raise DocumentError("INVALID_V2_FIELDS", f"missing {sorted(required - set(item))}; unexpected {sorted(set(item) - allowed)}", path)


def _ident(value: Any, path: str) -> str:
    from .domain import ID_RE
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise DocumentError("INVALID_IDENTIFIER", "expected stable ASCII identifier", path)
    return value


def _unique(items: list[Any], path: str) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    if not isinstance(items, list):
        raise DocumentError("INVALID_V2", "expected an array", path)
    for index, value in enumerate(items):
        item = _object(value, f"{path}[{index}]")
        key = _ident(item.get("id"), f"{path}[{index}].id")
        if key in result:
            raise DocumentError("DUPLICATE_ID", f"duplicate id {key}", path)
        result[key] = item
    return result


def _port_id(device_id: str, gate: str, index: int) -> str:
    key = f"{device_id}\0{gate}\0{index}".encode("utf-8")
    return "if-" + hashlib.sha256(key).hexdigest()[:20]


def migrate_v1_to_v2(document: Any, inventory: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Lossless translation of v1, retaining raw settings as explicit overrides."""
    legacy = validate_document(document, inventory)
    if legacy["schemaVersion"] != 1:
        raise DocumentError("INVALID_MIGRATION", "expected a v1 source document")
    interfaces: list[dict[str, Any]] = []
    port_by_key: dict[tuple[str, str, int], str] = {}
    devices: list[dict[str, Any]] = []
    port_count = 0
    for module in legacy["modules"]:
        devices.append({"id": module["id"], "binding": {"engine": "inet", **{k: copy.deepcopy(v) for k, v in module.items() if k != "id"}}})
        for gate, count in sorted(module.get("gateSizes", {}).items()):
            port_count += count
            if port_count > 8192:
                raise DocumentError("V2_RESOURCE_LIMIT", "too many interfaces for lossless migration")
            for number in range(count):
                interface_id = _port_id(module["id"], gate, number)
                interfaces.append({"id": interface_id, "deviceId": module["id"], "kind": "ethernet" if gate == "ethg" else "other", "adminState": "up", "binding": {"gate": gate, "index": number}})
                port_by_key[(module["id"], gate, number)] = interface_id
    links = []
    for link in legacy["links"]:
        src, dst = link["source"], link["destination"]
        links.append({
            "id": link["id"],
            "sourceInterfaceId": port_by_key[(src["moduleId"], src["gate"], src["index"])],
            "destinationInterfaceId": port_by_key[(dst["moduleId"], dst["gate"], dst["index"])],
            "binding": {key: copy.deepcopy(value) for key, value in link.items() if key not in {"id", "source", "destination"}},
        })
    v2: dict[str, Any] = {
        "schemaVersion": 2, "id": legacy["id"], "revision": legacy["revision"],
        "devices": devices, "interfaces": interfaces, "links": links,
        "ipv4Addresses": [], "vlans": [], "staticRoutes": [], "ospfInstances": [],
        "services": [], "traffic": [], "faults": [],
        "simulation": {"simTimeLimit": legacy["simTimeLimit"], "seed": legacy["seed"]},
        "inetOverrides": {"settings": copy.deepcopy(legacy["settings"]), "status": "NOT_SEMANTICALLY_BOUND"},
    }
    if "provenance" in legacy:
        v2["provenance"] = copy.deepcopy(legacy["provenance"])
    return validate_v2(v2, inventory)


def _legacy_projection(document: dict[str, Any]) -> dict[str, Any]:
    """Translate only already supported INET module/link/settings fields."""
    modules = []
    for device in document["devices"]:
        binding = device["binding"]
        modules.append({"id": device["id"], **{key: copy.deepcopy(value) for key, value in binding.items() if key != "engine"}})
    interfaces = {item["id"]: item for item in document["interfaces"]}
    links = []
    for link in document["links"]:
        def endpoint(port_id: str) -> dict[str, Any]:
            port = interfaces[port_id]
            return {"moduleId": port["deviceId"], "gate": port["binding"]["gate"], "index": port["binding"]["index"]}
        links.append({
            "id": link["id"], "source": endpoint(link["sourceInterfaceId"]),
            "destination": endpoint(link["destinationInterfaceId"]),
            **copy.deepcopy(link["binding"]),
        })
    result = {
        "schemaVersion": 1, "id": document["id"], "revision": document["revision"],
        "modules": modules, "links": links,
        "settings": copy.deepcopy(document["inetOverrides"]["settings"]),
        "simTimeLimit": document["simulation"]["simTimeLimit"],
        "seed": document["simulation"]["seed"],
    }
    if "provenance" in document:
        result["provenance"] = copy.deepcopy(document["provenance"])
    return result


def validate_v2(value: Any, inventory: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Validate identities, typed relationships and the legacy binding bridge."""
    data = _object(value, "$")
    allowed = {"schemaVersion", "id", "revision", "devices", "interfaces", "links",
               "ipv4Addresses", "vlans", "staticRoutes", "ospfInstances",
               "services", "traffic", "faults", "simulation", "inetOverrides", "provenance"}
    required = allowed - {"provenance"}
    _keys(data, allowed, required, "$")
    if data["schemaVersion"] != 2:
        raise DocumentError("UNSUPPORTED_SCHEMA", "expected schemaVersion 2")
    _ident(data["id"], "$.id")
    if type(data["revision"]) is not int or data["revision"] < 0:
        raise DocumentError("INVALID_REVISION", "revision must be nonnegative")
    fact_names = ("ipv4Addresses", "vlans", "staticRoutes", "ospfInstances",
                  "services", "traffic", "faults")
    fact_total = 0
    for name in fact_names:
        facts = data[name]
        if not isinstance(facts, list):
            raise DocumentError("INVALID_V2", "typed facts must be arrays", "$." + name)
        fact_total += len(facts)
        if fact_total > MAX_DOCUMENT_TYPED_FACTS:
            raise DocumentError("V2_RESOURCE_LIMIT", "too many typed network facts", "$." + name)
    devices = _unique(data["devices"], "$.devices")
    interfaces = _unique(data["interfaces"], "$.interfaces")
    links = _unique(data["links"], "$.links")
    if len(interfaces) > MAX_DOCUMENT_INTERFACES or len(devices) > MAX_DOCUMENT_DEVICES or len(links) > MAX_DOCUMENT_LINKS:
        raise DocumentError("V2_RESOURCE_LIMIT", "document exceeds supported limits")
    for device in devices.values():
        _keys(device, {"id", "binding"}, {"id", "binding"}, "$.devices")
        binding = _object(device["binding"], "$.devices.binding")
        _keys(binding, {"engine", "nedType", "nedName", "gateSizes", "parameters"}, {"engine", "nedType"}, "$.devices.binding")
        if binding["engine"] != "inet":
            raise DocumentError("UNSUPPORTED_BINDING", "only version-pinned INET bindings are supported")
    declared_total = 0
    for device in devices.values():
        sizes = device["binding"].get("gateSizes", {})
        if not isinstance(sizes, dict):
            raise DocumentError("INVALID_GATE", "gateSizes must be an object")
        for gate, count in sizes.items():
            if not isinstance(gate, str) or type(count) is not int or count < 1 or count > MAX_DOCUMENT_INTERFACES:
                raise DocumentError("INVALID_GATE", "invalid gate count or name", "$.devices.binding.gateSizes")
            declared_total += count
            if declared_total > MAX_DOCUMENT_INTERFACES:
                raise DocumentError("V2_RESOURCE_LIMIT", "declared gates exceed the global interface budget")
    bindings: set[tuple[str, str, int]] = set()
    for port in interfaces.values():
        _keys(port, {"id", "deviceId", "kind", "adminState", "binding"}, {"id", "deviceId", "kind", "adminState", "binding"}, "$.interfaces")
        _ident(port["deviceId"], "$.interfaces.deviceId")
        if port["deviceId"] not in devices:
            raise DocumentError("MISSING_REFERENCE", "interface refers to an unknown device")
        if port["kind"] not in {"ethernet", "other"} or port["adminState"] not in {"up", "down"}:
            raise DocumentError("INVALID_INTERFACE", "unsupported kind or administrative state")
        binding = _object(port["binding"], "$.interfaces.binding")
        _keys(binding, {"gate", "index"}, {"gate", "index"}, "$.interfaces.binding")
        if not isinstance(binding["gate"], str) or type(binding["index"]) is not int or binding["index"] < 0:
            raise DocumentError("INVALID_GATE", "invalid gate binding")
        key = (port["deviceId"], binding["gate"], binding["index"])
        gate_sizes = devices[port["deviceId"]]["binding"].get("gateSizes", {})
        gate_size = gate_sizes.get(binding["gate"])
        if type(gate_size) is not int or binding["index"] >= gate_size:
            raise DocumentError("UNBOUND_INTERFACE", "interface gate does not exist in the device's NED gateSizes", "$.interfaces")
        if port["kind"] != ("ethernet" if binding["gate"] == "ethg" else "other"):
            raise DocumentError("INTERFACE_KIND_MISMATCH",
                                "interface kind must reflect its explicit NED gate binding", "$.interfaces")
        if key in bindings:
            raise DocumentError("DUPLICATE_BINDING", "two interfaces reference the same engine gate")
        bindings.add(key)
    expected_bindings = {
        (device_id, gate, index)
        for device_id, device in devices.items()
        for gate, count in device["binding"].get("gateSizes", {}).items()
        for index in range(count)
    }
    if bindings != expected_bindings:
        raise DocumentError("UNBOUND_INTERFACE", "interface collection must match all declared engine gates exactly", "$.interfaces")
    occupied_interfaces: set[str] = set()
    for link in links.values():
        _keys(link, {"id", "sourceInterfaceId", "destinationInterfaceId", "binding"},
              {"id", "sourceInterfaceId", "destinationInterfaceId", "binding"}, "$.links")
        if link["sourceInterfaceId"] not in interfaces or link["destinationInterfaceId"] not in interfaces:
            raise DocumentError("MISSING_REFERENCE", "link endpoint references an unknown interface")
        if link["sourceInterfaceId"] == link["destinationInterfaceId"]:
            raise DocumentError("INVALID_LINK", "link may not connect an interface to itself")
        if link["sourceInterfaceId"] in occupied_interfaces or link["destinationInterfaceId"] in occupied_interfaces:
            raise DocumentError("DUPLICATE_INTERFACE_LINK", "physical interface is already connected to a link")
        occupied_interfaces.update((link["sourceInterfaceId"], link["destinationInterfaceId"]))
        _object(link["binding"], "$.links.binding")
    simulation = _object(data["simulation"], "$.simulation")
    _keys(simulation, {"simTimeLimit", "seed"}, {"simTimeLimit", "seed"}, "$.simulation")
    overrides = _object(data["inetOverrides"], "$.inetOverrides")
    _keys(overrides, {"settings", "status"}, {"settings", "status"}, "$.inetOverrides")
    if not isinstance(overrides["settings"], list) or overrides["status"] not in {"NOT_SEMANTICALLY_BOUND", "NO_OVERRIDES"}:
        raise DocumentError("INVALID_OVERRIDE", "invalid legacy override contract")
    if overrides["status"] == "NO_OVERRIDES" and overrides["settings"]:
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "NO_OVERRIDES cannot contain raw INET settings")
    ipv4 = _unique(data["ipv4Addresses"], "$.ipv4Addresses")
    seen_addrs = set()
    for address in ipv4.values():
        _keys(address, {"id", "interfaceId", "address", "prefixLength"},
              {"id", "interfaceId", "address", "prefixLength"}, "$.ipv4Addresses")
        if address["interfaceId"] not in interfaces:
            raise DocumentError("MISSING_REFERENCE", "IPv4 address references unknown interface")
        if type(address["prefixLength"]) is not int or not 0 <= address["prefixLength"] <= 32:
            raise DocumentError("INVALID_IPV4", "IPv4 prefix length must be 0..32")
        try:
            ip = ipaddress.IPv4Address(address["address"])
        except (ValueError, ipaddress.AddressValueError, TypeError) as error:
            raise DocumentError("INVALID_IPV4", "invalid IPv4 host address") from error
        identity = (address["interfaceId"], str(ip))
        if identity in seen_addrs:
            raise DocumentError("DUPLICATE_ADDRESS", "duplicate IPv4 address on interface")
        seen_addrs.add(identity)
    vlans = _unique(data["vlans"], "$.vlans")
    seen_vlan_numbers: set[int] = set()
    port_modes: dict[str, set[str]] = defaultdict(set)
    membership_count = 0
    for vlan in vlans.values():
        _keys(vlan, {"id", "vlanId", "memberships"}, {"id", "vlanId", "memberships"}, "$.vlans")
        if type(vlan["vlanId"]) is not int or not 1 <= vlan["vlanId"] <= 4094 or not isinstance(vlan["memberships"], list):
            raise DocumentError("INVALID_VLAN", "invalid VLAN ID or memberships")
        if vlan["vlanId"] in seen_vlan_numbers:
            raise DocumentError("DUPLICATE_VLAN_NUMBER", "VLAN numeric ID occurs in more than one entry")
        seen_vlan_numbers.add(vlan["vlanId"])
        membership_count += len(vlan["memberships"])
        if membership_count > MAX_DOCUMENT_MEMBERSHIPS:
            raise DocumentError("V2_RESOURCE_LIMIT", "too many VLAN interface memberships")
        seen_members: set[str] = set()
        for member in vlan["memberships"]:
            _keys(_object(member, "$.vlans.memberships"), {"interfaceId", "mode"}, {"interfaceId", "mode"}, "$.vlans.memberships")
            if member["interfaceId"] not in interfaces or member["mode"] not in {"access", "trunk"}:
                raise DocumentError("INVALID_VLAN", "VLAN membership references invalid interface or mode")
            if member["interfaceId"] in seen_members:
                raise DocumentError("DUPLICATE_VLAN_MEMBER", "interface occurs twice in one VLAN")
            seen_members.add(member["interfaceId"])
            if member["mode"] == "access" and port_modes[member["interfaceId"]] or "access" in port_modes[member["interfaceId"]]:
                raise DocumentError("CONFLICTING_VLAN_MODE", "access port cannot be assigned to more than one VLAN or combined with trunk mode")
            port_modes[member["interfaceId"]].add(member["mode"])
    routes = _unique(data["staticRoutes"], "$.staticRoutes")
    for route in routes.values():
        _keys(route, {"id", "deviceId", "destination", "nextHop", "outgoingInterfaceId", "metric"},
              {"id", "deviceId", "destination", "nextHop"}, "$.staticRoutes")
        if route["deviceId"] not in devices:
            raise DocumentError("MISSING_REFERENCE", "static route device missing")
        try:
            ipaddress.IPv4Network(route["destination"], strict=True)
            ipaddress.IPv4Address(route["nextHop"])
        except (ValueError, TypeError) as error:
            raise DocumentError("INVALID_ROUTE", "invalid IPv4 destination or next hop") from error
        outgoing = route.get("outgoingInterfaceId")
        if outgoing is not None and (outgoing not in interfaces or interfaces[outgoing]["deviceId"] != route["deviceId"]):
            raise DocumentError("MISSING_REFERENCE", "outgoing interface is not owned by route device")
        if "metric" in route and (type(route["metric"]) is not int or not 0 <= route["metric"] <= 65535):
            raise DocumentError("INVALID_ROUTE", "invalid static-route metric")
    ospf = _unique(data["ospfInstances"], "$.ospfInstances")
    ospf_port_count = 0
    for instance in ospf.values():
        _keys(instance, {"id", "deviceId", "routerId", "areaId", "interfaceIds"},
              {"id", "deviceId", "routerId", "areaId", "interfaceIds"}, "$.ospfInstances")
        if instance["deviceId"] not in devices or not isinstance(instance["interfaceIds"], list):
            raise DocumentError("INVALID_OSPF", "invalid OSPF instance owner or interfaces")
        try:
            ipaddress.IPv4Address(instance["routerId"])
            ipaddress.IPv4Address(instance["areaId"])
        except (TypeError, ValueError) as error:
            raise DocumentError("INVALID_OSPF", "invalid router or area ID") from error
        ospf_port_count += len(instance["interfaceIds"])
        if ospf_port_count > MAX_DOCUMENT_MEMBERSHIPS:
            raise DocumentError("V2_RESOURCE_LIMIT", "too many OSPF interface memberships")
        if len(set(instance["interfaceIds"])) != len(instance["interfaceIds"]):
            raise DocumentError("DUPLICATE_OSPF_INTERFACE", "an interface may be listed only once per OSPF instance")
        for port_id in instance["interfaceIds"]:
            if port_id not in interfaces or interfaces[port_id]["deviceId"] != instance["deviceId"]:
                raise DocumentError("INVALID_OSPF", "OSPF interface is not owned by router")
    services = _unique(data["services"], "$.services")
    for service in services.values():
        _keys(service, {"id", "kind", "deviceId", "configuration"},
              {"id", "kind", "deviceId", "configuration"}, "$.services")
        if service["deviceId"] not in devices or service["kind"] not in {
            "dhcp-server", "dhcp-client", "dns-server", "ntp-server"
        } or not isinstance(service["configuration"], dict):
            raise DocumentError("INVALID_SERVICE", "unsupported service kind, owner, or configuration")
    traffic = _unique(data["traffic"], "$.traffic")
    for application in traffic.values():
        _keys(application, {"id", "kind", "sourceDeviceId", "destinationDeviceId", "parameters"},
              {"id", "kind", "sourceDeviceId", "destinationDeviceId", "parameters"}, "$.traffic")
        if application["kind"] not in {"icmp", "tcp", "udp"} or not isinstance(application["parameters"], dict):
            raise DocumentError("INVALID_TRAFFIC", "unsupported traffic kind or parameters")
        if application["sourceDeviceId"] not in devices or application["destinationDeviceId"] not in devices:
            raise DocumentError("MISSING_REFERENCE", "traffic references missing source or destination")
    faults = _unique(data["faults"], "$.faults")
    target_collections = {"device": devices, "interface": interfaces, "link": links}
    for fault in faults.values():
        _keys(fault, {"id", "kind", "target", "parameters"},
              {"id", "kind", "target", "parameters"}, "$.faults")
        if fault["kind"] not in {"interface-down", "link-down", "wrong-ipv4", "wrong-vlan",
                                  "ospf-area-mismatch", "route-missing"} or not isinstance(fault["parameters"], dict):
            raise DocumentError("INVALID_FAULT", "unsupported fault kind or parameters")
        target = _object(fault["target"], "$.faults.target")
        _keys(target, {"entity", "id"}, {"entity", "id"}, "$.faults.target")
        if target["entity"] not in target_collections or target["id"] not in target_collections[target["entity"]]:
            raise DocumentError("MISSING_REFERENCE", "fault target does not exist")
        intended_entity = "link" if fault["kind"] == "link-down" else "device" if fault["kind"] in {"ospf-area-mismatch", "route-missing"} else "interface"
        if target["entity"] != intended_entity:
            raise DocumentError("INVALID_FAULT_TARGET", "fault kind must match its target entity kind")
    # The v1 bridge is used strictly to check engine-specific NED/INI fields, never to
    # claim protocol correctness. Semantic fields remain separate and explicit.
    validate_document(_legacy_projection(data), inventory)
    return copy.deepcopy(data)


def project_v2_to_v1(document: Any, inventory: Mapping[str, Any]) -> dict[str, Any]:
    """Project only supported v2 facts; reject unsupported facts rather than ignore."""
    doc = validate_v2(document, inventory)
    if any(doc[key] for key in ("vlans", "staticRoutes", "ospfInstances", "services", "traffic", "faults")):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "one or more typed facts are document-only until a real INET binding is verified")
    if any(port["adminState"] != "up" for port in doc["interfaces"]):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "administratively down interfaces need an explicit engine binding")
    legacy = _legacy_projection(doc)
    if not doc["ipv4Addresses"]:
        return validate_document(legacy, inventory)
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "typed IPv4 configurator requires verified INET 4.7.0")
    configurators = [m for m in legacy["modules"] if m["nedType"] == "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"]
    if len(configurators) != 1:
        raise DocumentError("MISSING_BINDING", "typed IPv4 requires exactly one Ipv4NetworkConfigurator")
    if any(setting["path"] == "config" for setting in legacy["settings"]):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "typed IPv4 cannot coexist with an expert configurator config override")
    by_port = {p["id"]: p for p in doc["interfaces"]}
    host_count: dict[str, int] = defaultdict(int)
    xml = ["<config>"]
    for entry in sorted(doc["ipv4Addresses"], key=lambda item: item["id"]):
        port = by_port[entry["interfaceId"]]
        owner = port["deviceId"]
        binding = port["binding"]
        host_count[owner] += 1
        if host_count[owner] > 1 or binding != {"gate": "ethg", "index": 0}:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "typed IPv4 currently supports one ethg[0] address per device only")
        address = str(ipaddress.IPv4Address(entry["address"]))
        mask = str(ipaddress.IPv4Network(f"0.0.0.0/{entry['prefixLength']}").netmask)
        xml.append(f"<interface hosts='{{{{module:{owner}}}}}' address='{address}' netmask='{mask}'/>")
    xml.append("</config>")
    legacy["settings"].append({"scope": "module", "moduleId": configurators[0]["id"],
                               "path": "config", "value": {"type": "xml", "value": "".join(xml)}})
    return validate_document(legacy, inventory)
