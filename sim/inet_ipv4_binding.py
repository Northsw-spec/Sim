"""Version-pinned typed IPv4 and static-route projection for INET 4.7.0.

This is a compiler adapter, not an IPv4 simulator. INET's Ipv4NetworkConfigurator
owns address assignment and routes. The mapping is explicit per physical, version-registered gate/media family
(ethg[index] -> eth{index}, pppg[index] -> ppp{index}); no gate is guessed.
A compiled NED/INI is NOT evidence that an engine run has passed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from typing import Any

from .domain import DocumentError
from .physical_bindings import resolve_port
from .inet_wlan_interface_binding import ADHOC_HOST, INFRASTRUCTURE_STATION, MANET_ROUTERS, resolve_wlan_interface
# A data-only kind key avoids a protocol-adapter import cycle here.
# Only executable @3 DHCP clients may reserve an unaddressed IPv4 port.
RUNTIME_DHCP_CLIENT = "network.service.dhcp-client@3"

INET_VERSION = "4.7.0"
CONFIGURATOR = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
# Deliberately narrow: a discovered NED type is not proof of an interface
# mapping. Each additional node/gate family needs its own motor test.
ETHERNET_NODE_TYPES = frozenset({
    "inet.node.inet.StandardHost",
    "inet.node.inet.Router",
    "inet.node.inet.MulticastRouter",
    "inet.node.ospfv2.OspfRouter",
})
# WLAN is a distinct, version-verified *logical* interface family.
# AdhocHost static-route support is NOT granted by an IP address proof.
IPV4_NODE_TYPES = ETHERNET_NODE_TYPES | frozenset({
    ADHOC_HOST, INFRASTRUCTURE_STATION,
}) | MANET_ROUTERS
BINDING_ID = "inet-4.7.0-ipv4-network-configurator-v1"


def _interface_name(
    port: dict[str, Any], devices: dict[str, dict[str, Any]],
    inventory: Mapping[str, Any],
) -> str:
    node = devices[port["deviceId"]]
    # Keep the existing IPv4-capable node family. Expanding physical ports is
    # not proof that every discovered NED type supports this IPv4 adapter.
    if node["binding"]["nedType"] not in IPV4_NODE_TYPES:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "this NED node family has no verified typed IPv4 binding")
    binding = port.get("binding")
    if port.get("kind") == "wlan":
        return resolve_wlan_interface(node["binding"]["nedType"], binding,
                                      node["binding"], inventory)
    media = {"ethernet": "network.ethernet", "ppp": "network.ppp"}.get(port.get("kind"))
    if media is None or not isinstance(binding, Mapping):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "IPv4 interface needs an explicit supported physical binding")
    contract = resolve_port(
        node["binding"]["nedType"], binding.get("gate"), media, inventory,
    )
    index = binding.get("index")
    if type(index) is not int or index < 0:
        raise DocumentError("INVALID_INTERFACE", "invalid physical INET interface index")
    return contract.inet_interface_prefix + str(index)


def has_configurator_config(
    modules: list[dict[str, Any]], settings: list[dict[str, Any]], config_id: str,
) -> bool:
    """Reject potentially competing IPv4 configurator authority."""
    return (
        any(module["id"] == config_id and "config" in module.get("parameters", {})
            for module in modules)
        or any(setting["path"] == "config" and (
            setting["scope"] != "module" or setting.get("moduleId") == config_id
        ) for setting in settings)
    )


def _route_dump_observation_setting(plan: "EngineIR") -> tuple["EngineSetting", ...]:
    """Preserve INET 4.7.0's requested native route table in Cmdenv logs.

    INET's Ipv4NetworkConfigurator emits the actual routing table through
    EV_INFO. Cmdenv express mode suppresses that diagnostic, so the pinned
    IPv4 adapter owns the one global runtime option required to observe it.
    The generic INI renderer only serializes the EngineIR setting.
    """
    from .engine_ir import EngineSetting

    configurators = [node for node in plan.nodes if node.ned_type == CONFIGURATOR]
    explicit = [
        setting for setting in plan.settings
        if setting.path.casefold().split(".")[-1] == "dumproutes"
    ]
    if len(configurators) != 1:
        if explicit or any("dumpRoutes" in node.parameters
                           for node in configurators):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "IPv4 route-dump observation requires one exact configurator",
            )
        return ()
    configurator = configurators[0]
    if len(explicit) > 1:
        raise DocumentError(
            "DUPLICATE_SEMANTIC_AUTHORITY",
            "IPv4 route-dump behavior has multiple INI overrides",
        )
    explicit_value = None
    if explicit:
        setting = explicit[0]
        if (setting.scope != "module"
                or setting.module_id != configurator.identity
                or setting.path != "dumpRoutes"
                or type(setting.value) is not bool):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "IPv4 route-dump override must target the exact configurator module",
            )
        explicit_value = setting.value
    parameter_present = "dumpRoutes" in configurator.parameters
    parameter_value = configurator.parameters.get("dumpRoutes", False)
    if (type(parameter_value) is not bool
            or (explicit_value is not None and parameter_present
                and explicit_value is not parameter_value)):
        raise DocumentError(
            "DUPLICATE_SEMANTIC_AUTHORITY",
            "IPv4 route-dump parameter and INI override disagree",
        )
    requested = explicit_value if explicit_value is not None else parameter_value
    if not requested:
        return ()
    express_mode = [
        setting for setting in plan.settings
        if setting.path == "cmdenv-express-mode"
    ]
    if express_mode and (
        len(express_mode) != 1
        or express_mode[0].scope != "global"
        or type(express_mode[0].value) is not bool
        or express_mode[0].value is not False
    ):
        raise DocumentError(
            "ROUTE_DUMP_REQUIRES_VERBOSE_LOGGING",
            "Ipv4NetworkConfigurator.dumpRoutes requires global cmdenv-express-mode=false",
            "$.inetOverrides.settings",
        )
    if express_mode:
        return ()
    return (EngineSetting("global", "cmdenv-express-mode", False),)


def _render_ipv4_settings(
    addresses: list[dict[str, Any]], routes: list[dict[str, Any]],
    devices: dict[str, dict[str, Any]], ports: dict[str, dict[str, Any]],
    modules: list[dict[str, Any]], settings: list[dict[str, Any]],
    inventory: Mapping[str, Any],
    *, config_module_path: str | None = None,
    dynamic_ports: list[dict[str, Any]] | None = None,
    multicast_groups: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Render typed v3 IPv4 facts into the pinned INET configuration."""
    dynamic_ports = dynamic_ports or []
    if not addresses and not routes and not dynamic_ports:
        return []
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "typed IPv4 requires exactly INET 4.7.0")
    emitted: list[dict[str, Any]] = []
    configurators = [m for m in modules if m["nedType"] == CONFIGURATOR]
    if len(configurators) != 1:
        raise DocumentError("MISSING_BINDING", "typed IPv4 requires exactly one Ipv4NetworkConfigurator")
    config_id = configurators[0]["id"]
    config_name = config_module_path if config_module_path is not None else (
        configurators[0].get("nedName") or
        "m_" + hashlib.sha256(config_id.encode("utf-8")).hexdigest()[:12]
    )
    node_devices = {
        ports[address["interfaceId"]]["deviceId"] for address in addresses
    } | {route["deviceId"] for route in routes} | {
        port["deviceId"] for port in dynamic_ports
    }
    # A typed/manual IPv4 address still needs INET's connected-interface
    # prefix route. Disabling netmaskRoutes makes even a directly reachable
    # WLAN peer appear unroutable: real pinned ad-hoc ICMP dropped all nine
    # probes with packetDropNoRoute before any Wi-Fi MAC transmission.
    # This is not permission to synthesize shortest-path/static routes.
    for setting in settings:
        if (setting["path"].casefold().endswith("netmaskroutes")
                and (setting["scope"] != "module"
                     or setting.get("moduleId") in node_devices)):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "typed IPv4 forbids overriding kernel-connected interface routes",
            )
    if has_configurator_config(modules, settings, config_id):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                            "typed IPv4/route facts cannot coexist with a configurator config override")
    # Typed facts own these INET policy switches, too. NED module
    # parameters and INI overrides must not silently restore defaults.
    # Manual routes in config XML are independent of automatic shortest
    # paths. Explicitly enable addManualRoutes, otherwise an authored route
    # can silently disappear when a raw override disables manual routes.
    policy = {"addStaticRoutes": False, "assignAddresses": True,
              "addManualRoutes": True}
    config_parameters = configurators[0].get("parameters", {})
    if any(field in config_parameters and (
            type(config_parameters[field]) is not bool
            or config_parameters[field] is not value)
            for field, value in policy.items()):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                            "configurator NED parameter contradicts manual IPv4 policy")
    # Previously proven source fixtures deliberately set
    # addStaticRoutes=false in the NED module declaration. Agreeing
    # source parameters are legal, and the same exact value may also be
    # emitted in INI. Only contradicting authorities are blocked.
    for field, value in policy.items():
        matches = [s for s in settings
                   if s["path"].casefold().split(".")[-1] == field.casefold()
                   and (s["scope"] != "module" or s.get("moduleId") == config_id)]
        if (len(matches) > 1 or any(
                s["scope"] != "module" or s["path"] != field
                or type(s["value"]) is not bool or s["value"] is not value
                for s in matches)):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "typed IPv4 forbids competing " + field + " defaults or overrides")
        if not matches:
            emitted.append({"scope": "module", "moduleId": config_id,
                            "path": field, "value": value})
    for setting in settings:
        if setting["path"].casefold().endswith("networkconfiguratormodule") and (
            setting["scope"] != "module" or setting.get("moduleId") in node_devices
        ):
            # Wildcard/pattern scope is conservatively considered conflicting;
            # a module-scoped override on an unrelated device is not.
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "typed IPv4 owns the affected node-to-network configurator binding")
    for device_id in sorted(node_devices):
        emitted.append({
            "scope": "module", "moduleId": device_id,
            "path": "ipv4.configurator.networkConfiguratorModule", "value": config_name,
        })

    root = ET.Element("config")
    assigned_ports: set[str] = set()
    for entry in sorted(addresses, key=lambda a: a["id"]):
        port_id = entry["interfaceId"]
        if port_id in assigned_ports:
            raise DocumentError("DUPLICATE_ADDRESS", "multiple primary IPv4 addresses per INET interface are not bound")
        assigned_ports.add(port_id)
        port = ports[port_id]
        address = str(ipaddress.IPv4Address(entry["address"]))
        mask = str(ipaddress.IPv4Network("0.0.0.0/" + str(entry["prefixLength"])).netmask)
        ET.SubElement(root, "interface", {
            "hosts": "{{module:" + port["deviceId"] + "}}",
            "names": _interface_name(port, devices, inventory),
            "address": address,
            "netmask": mask,
        })

    for port in sorted(dynamic_ports, key=lambda p: p["id"]):
        ET.SubElement(root, "interface", {
            "hosts": "{{module:" + port["deviceId"] + "}}",
            "names": _interface_name(port, devices, inventory),
        })

    for route in sorted(routes, key=lambda r: r["id"]):
        owner = devices[route["deviceId"]]
        if owner["binding"]["nedType"] not in ETHERNET_NODE_TYPES:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "this node family cannot own a typed IPv4 route")
        target = ipaddress.IPv4Network(route["destination"], strict=True)
        args = {
            "hosts": "{{module:" + route["deviceId"] + "}}",
            "destination": str(target.network_address),
            "netmask": str(target.netmask),
            "gateway": str(ipaddress.IPv4Address(route["nextHop"])),
        }
        outgoing = route.get("outgoingInterfaceId")
        if outgoing is not None:
            port = ports[outgoing]
            if port["deviceId"] != route["deviceId"]:
                raise DocumentError("MISSING_REFERENCE", "route output interface is not owned by route device")
            args["interface"] = _interface_name(port, devices, inventory)
        if "metric" in route:
            args["metric"] = str(route["metric"])
        ET.SubElement(root, "route", args)

    for group in sorted(multicast_groups or [], key=lambda item: item["id"]):
        port = ports[group["interfaceId"]]
        ET.SubElement(root, "multicast-group", {
            "hosts": "{{module:" + port["deviceId"] + "}}",
            "interfaces": _interface_name(port, devices, inventory),
            "address": str(ipaddress.IPv4Address(group["group"])),
        })

    # IMPORTANT: even a document with ZERO static-route facts must not
    # inherit INET's addStaticRoutes=true shortest-path default. The
    # fail-closed MANUAL_ONLY policy is emitted above for every typed IPv4
    # execution. assignAddresses must remain true so INET applies the exact
    # authored <interface address=... netmask=...> facts; native v3 rejects
    # omitted IPv4-capable interfaces below, rather than filling gaps.

    xml = ET.tostring(root, encoding="unicode", short_empty_elements=True)
    emitted.append({
        "scope": "module", "moduleId": config_id, "path": "config",
        "value": {"type": "xml", "value": xml},
    })
    return emitted


def _source_route_dump_settings(plan: "EngineIR") -> tuple["EngineSetting", ...]:
    """Independent source oracle; no dependency on authored IPv4 facts."""
    from .engine_ir import EngineSetting

    configurators = [node for node in plan.nodes if node.ned_type == CONFIGURATOR]
    dump_route_settings = [
        setting for setting in plan.settings
        if setting.path.casefold().split(".")[-1] == "dumproutes"
    ]
    if len(configurators) != 1:
        if dump_route_settings or any("dumpRoutes" in node.parameters
                                      for node in configurators):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "IPv4 route-dump observation requires one exact configurator",
            )
        return ()
    configurator_node = configurators[0]
    configurator_id = configurator_node.identity
    if len(dump_route_settings) > 1:
        raise DocumentError(
            "DUPLICATE_SEMANTIC_AUTHORITY",
            "IPv4 route-dump behavior has multiple INI overrides",
        )
    explicit_dump_routes = None
    if dump_route_settings:
        setting = dump_route_settings[0]
        if (setting.scope != "module" or setting.module_id != configurator_id
                or setting.path != "dumpRoutes" or type(setting.value) is not bool):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "IPv4 route-dump override must target the exact configurator module",
            )
        explicit_dump_routes = setting.value
    parameter_present = "dumpRoutes" in configurator_node.parameters
    parameter_dump_routes = configurator_node.parameters.get("dumpRoutes", False)
    if (type(parameter_dump_routes) is not bool
            or (explicit_dump_routes is not None and parameter_present
                and explicit_dump_routes is not parameter_dump_routes)):
        raise DocumentError(
            "DUPLICATE_SEMANTIC_AUTHORITY",
            "IPv4 route-dump parameter and INI override disagree",
        )
    dump_routes_requested = (
        explicit_dump_routes if explicit_dump_routes is not None
        else parameter_dump_routes
    )
    settings: list[EngineSetting] = []
    # This is an independently derived source expectation. Keep the
    # protocol-specific Cmdenv requirement with the version-pinned IPv4
    # adapter rather than teaching the general INI serializer about INET.
    if dump_routes_requested:
        express_mode = [
            setting for setting in plan.settings
            if setting.path == "cmdenv-express-mode"
        ]
        if express_mode and (
            len(express_mode) != 1
            or express_mode[0].scope != "global"
            or type(express_mode[0].value) is not bool
            or express_mode[0].value is not False
        ):
            raise DocumentError(
                "ROUTE_DUMP_REQUIRES_VERBOSE_LOGGING",
                "Ipv4NetworkConfigurator.dumpRoutes requires global cmdenv-express-mode=false",
                "$.inetOverrides.settings",
            )
        if not express_mode:
            settings.append(EngineSetting("global", "cmdenv-express-mode", False))
    return tuple(settings)


def source_ipv4_ini_contract(
    document: Mapping[str, Any], plan: "EngineIR",
    inventory: Mapping[str, Any],
) -> tuple["EngineSetting", ...]:
    """Independently audit manual IPv4 addresses/routes and policy switches.

    Read only source-authored typed facts and the original physical bindings.
    This does NOT call the normal _ipv4_settings renderer; all actual INET
    effects must match this frozen source oracle, including default-route
    policy, network-configurator references, XML masks and every route.
    The shared _interface_name resolves only explicitly version-bound
    physical interface families from the pinned INET inventory.
    """
    from .engine_ir import EngineSetting

    addresses = sorted(
        (fact for fact in document["facts"]
         if fact["kind"] == "network.ipv4.address" and fact["kindVersion"] == 1),
        key=lambda fact: fact["id"],
    )
    routes = sorted(
        (fact for fact in document["facts"]
         if fact["kind"] == "network.ipv4.static-route" and fact["kindVersion"] == 1),
        key=lambda fact: fact["id"],
    )
    dynamic_facts = sorted(
        (fact for fact in document["facts"]
         if fact["kind"] + "@" + str(fact["kindVersion"]) == RUNTIME_DHCP_CLIENT),
        key=lambda item: item["id"],
    )
    groups = sorted(
        (fact for fact in document["facts"]
         if fact["kind"] == "network.ipv4.igmp-membership" and fact["kindVersion"] == 1),
        key=lambda item: item["id"],
    )
    if not addresses and not routes and not dynamic_facts:
        return _source_route_dump_settings(plan)
    elements = {item["id"]: item for item in document["elements"]}
    devices = {
        item["id"]: {"id": item["id"], "binding": item["properties"]["binding"]}
        for item in document["elements"] if item["kind"] == "network.device"
    }
    configurators = [
        node for node in plan.nodes if node.ned_type == CONFIGURATOR
    ]
    if len(configurators) != 1:
        raise DocumentError(
            "MISSING_BINDING", "manual IPv4 requires exactly one configurator",
        )
    configurator_id = configurators[0].identity
    configurator_path = plan.resolved_ned_names()[2][configurator_id]
    affected_nodes = {
        elements[fact["ownerId"]]["parentId"] for fact in addresses
    } | {fact["ownerId"] for fact in routes} | {
        fact["ownerId"] for fact in dynamic_facts
    }
    settings: list[EngineSetting] = []
    for path, required in (("addStaticRoutes", False),
                           ("assignAddresses", True),
                           ("addManualRoutes", True)):
        matches = [
            setting for setting in plan.settings
            if setting.path.casefold().split(".")[-1] == path.casefold()
            and (setting.scope != "module"
                 or setting.module_id == configurator_id)
        ]
        if (len(matches) > 1 or any(
                setting.scope != "module"
                or setting.path != path
                or type(setting.value) is not bool
                or setting.value is not required for setting in matches)):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "source IPv4 policy conflicts with an explicit INI override",
            )
        if not matches:
            settings.append(EngineSetting(
                "module", path, required, module_id=configurator_id,
            ))
    for device_id in sorted(affected_nodes):
        settings.append(EngineSetting(
            "module", "ipv4.configurator.networkConfiguratorModule",
            configurator_path, module_id=device_id,
        ))
    root = ET.Element("config")
    for fact in addresses:
        port = elements[fact["ownerId"]]
        owner = port["parentId"]
        binding = {
            "deviceId": owner,
            "kind": {
                "network.ethernet": "ethernet",
                "network.ppp": "ppp",
                "network.wlan": "wlan",
            }.get(port["properties"]["mediaKind"], "other"),
            "binding": port["properties"]["binding"],
        }
        address = str(ipaddress.IPv4Address(fact["data"]["address"]))
        prefix = fact["data"]["prefixLength"]
        mask = str(ipaddress.IPv4Network("0.0.0.0/" + str(prefix)).netmask)
        ET.SubElement(root, "interface", {
            "hosts": "{{module:" + owner + "}}",
            "names": _interface_name(binding, devices, inventory),
            "address": address,
            "netmask": mask,
        })
    for fact in dynamic_facts:
        port_id = next(ref["targetId"] for ref in fact["references"]
                       if ref["role"] == "interface")
        port = elements[port_id]
        owner = fact["ownerId"]
        binding = {
            "deviceId": owner, "kind": "ethernet",
            "binding": port["properties"]["binding"],
        }
        ET.SubElement(root, "interface", {
            "hosts": "{{module:" + owner + "}}",
            "names": _interface_name(binding, devices, inventory),
        })
    for fact in routes:
        owner = fact["ownerId"]
        if devices[owner]["binding"]["nedType"] not in ETHERNET_NODE_TYPES:
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND", "source IPv4 route owner is unsupported",
            )
        route = ipaddress.IPv4Network(fact["data"]["destination"], strict=True)
        args = {
            "hosts": "{{module:" + owner + "}}",
            "destination": str(route.network_address),
            "netmask": str(route.netmask),
            "gateway": str(ipaddress.IPv4Address(fact["data"]["nextHop"])),
        }
        outgoing = [
            reference["targetId"] for reference in fact["references"]
            if reference["role"] == "outgoing-interface"
        ]
        if outgoing:
            port = elements[outgoing[0]]
            if port["parentId"] != owner:
                raise DocumentError(
                    "MISSING_REFERENCE", "source IPv4 route port has wrong owner",
                )
            binding = {
                "deviceId": owner,
                "kind": {
                    "network.ethernet": "ethernet",
                    "network.ppp": "ppp",
                    "network.wlan": "wlan",
                }.get(port["properties"]["mediaKind"], "other"),
                "binding": port["properties"]["binding"],
            }
            args["interface"] = _interface_name(binding, devices, inventory)
        if "metric" in fact["data"]:
            args["metric"] = str(fact["data"]["metric"])
        ET.SubElement(root, "route", args)
    for fact in groups:
        port = elements[fact["ownerId"]]
        owner = port["parentId"]
        binding = {
            "deviceId": owner,
            "kind": {"network.ethernet": "ethernet"}.get(
                port["properties"]["mediaKind"], "other"),
            "binding": port["properties"]["binding"],
        }
        ET.SubElement(root, "multicast-group", {
            "hosts": "{{module:" + owner + "}}",
            "interfaces": _interface_name(binding, devices, inventory),
            "address": str(ipaddress.IPv4Address(fact["data"]["group"])),
        })
    settings.append(EngineSetting(
        "module", "config", {"type": "xml", "value": ET.tostring(
            root, encoding="unicode", short_empty_elements=True)},
        module_id=configurator_id,
    ))
    settings.extend(_source_route_dump_settings(plan))
    return tuple(settings)


def project_v3_ipv4_to_ir(
    document: dict[str, Any], plan: "EngineIR", inventory: Mapping[str, Any],
) -> "EngineIR":
    """Graph fact adapter: convert owned IPv4 facts to the pinned INET writer.

    The canonical v3 model is independent of INET's legacy address/route
    configuration. No central graph code depends on these two fact types.
    """
    devices = [
        {"id": entity["id"], "binding": entity["properties"]["binding"]}
        for entity in document["elements"] if entity["kind"] == "network.device"
    ]
    interfaces = [
        {"id": entity["id"], "deviceId": entity["parentId"],
         "kind": {"network.ethernet": "ethernet", "network.ppp": "ppp",
                  "network.wlan": "wlan"}.get(
             entity["properties"]["mediaKind"], "other"),
         "adminState": entity["properties"]["adminState"],
         "binding": entity["properties"]["binding"]}
        for entity in document["elements"] if entity["kind"] == "network.interface"
    ]
    ipv4_addresses = []
    static_routes = []
    multicast_groups = []
    for fact in document["facts"]:
        if fact["kind"] == "network.ipv4.address":
            ipv4_addresses.append({"id": fact["id"], "interfaceId": fact["ownerId"], **fact["data"]})
        elif fact["kind"] == "network.ipv4.static-route":
            route = {"id": fact["id"], "deviceId": fact["ownerId"], **fact["data"]}
            for reference in fact["references"]:
                if reference["role"] == "outgoing-interface":
                    route["outgoingInterfaceId"] = reference["targetId"]
            static_routes.append(route)
        elif fact["kind"] == "network.ipv4.igmp-membership" and fact["kindVersion"] == 1:
            multicast_groups.append({"id": fact["id"], "interfaceId": fact["ownerId"],
                                     "group": fact["data"]["group"]})
    dynamic_facts = [
        fact for fact in document["facts"]
        if fact["kind"] + "@" + str(fact["kindVersion"]) == RUNTIME_DHCP_CLIENT
    ]
    dynamic_ids = {
        ref["targetId"] for fact in dynamic_facts
        for ref in fact["references"] if ref["role"] == "interface"
    }
    # INET assignAddresses=false would also suppress the typed XML addresses.
    # Since its true default can fill partially specified networks, v3
    # execution instead requires an explicit IPv4 fact for EVERY active
    # Ethernet/PPP port on a supported IPv4 host/router. An omitted fact is a
    # source-documentable misconfiguration, never permission to invent an IP.
    if ipv4_addresses or static_routes or dynamic_ids:
        by_device = {node["id"]: node for node in devices}
        covered = {item["interfaceId"] for item in ipv4_addresses}
        missing = sorted(
            interface["id"] for interface in interfaces
            if interface["adminState"] == "up"
            and interface["kind"] in {"ethernet", "ppp", "wlan"}
            and by_device[interface["deviceId"]]["binding"]["nedType"] in IPV4_NODE_TYPES
            and interface["id"] not in covered
            and interface["id"] not in dynamic_ids
        )
        if missing:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "manual IPv4 execution requires explicit address facts for every "
                                "active supported IP interface; missing " + ", ".join(missing[:8]))
    if any(group["interfaceId"] not in {a["interfaceId"] for a in ipv4_addresses}
           for group in multicast_groups):
        raise DocumentError("MISSING_BINDING", "IGMP membership requires an explicit IPv4 address")
    # No round-trip through v2 or the v2 adapter: v3 owns its facts and only
    # emits a normalized IPv4 projection for the common, pinned INET writer.
    from dataclasses import replace
    from .engine_ir import EngineSetting

    if not ipv4_addresses and not static_routes and not dynamic_ids:
        return replace(plan, settings=plan.settings + _route_dump_observation_setting(plan))

    config_nodes = [node for node in plan.nodes if node.ned_type == CONFIGURATOR]
    # cModule::findModuleByPath treats unprefixed strings as absolute paths
    # from the simulation root, not as names local to the containing pod.
    # A nested configurator must be addressed with its complete generated
    # path. Flat v3 and legacy sources retain their historical short names.
    module_paths = plan.resolved_ned_names()[2]
    config_module_path = (module_paths[config_nodes[0].identity]
                          if len(config_nodes) == 1 else None)
    extras = _render_ipv4_settings(
        ipv4_addresses, static_routes,
        {item["id"]: item for item in devices},
        {item["id"]: item for item in interfaces},
        [node.stable_fingerprint() for node in plan.nodes],
        [setting.stable_fingerprint() for setting in plan.settings],
        inventory, config_module_path=config_module_path,
        dynamic_ports=[
            interface for interface in interfaces
            if interface["id"] in dynamic_ids
        ],
        multicast_groups=multicast_groups,
    )
    return replace(
        plan,
        settings=(
            plan.settings
            + tuple(EngineSetting.from_mapping(item) for item in extras)
            + _route_dump_observation_setting(plan)
        ),
    )

