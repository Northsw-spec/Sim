"""Versioned v3 ICMP application stimulus mapped to pinned INET PingApp.

No ICMP protocol is simulated here. A compiled PingApp is not engine evidence.
"""
from __future__ import annotations

import ipaddress
import re
from copy import deepcopy
from dataclasses import replace
from decimal import Decimal
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-icmp-ping-app-v2"
KIND = "network.traffic.icmp"
VERSION = 2
ROOT_KIND = KIND + "@" + str(VERSION)
ROOT_NETWORK = "inet.networks.ethernet.LinearNetwork"
ROOT_HOST = "inet.node.inet.StandardHost"
PING_APP = "inet.applications.pingapp.PingApp"
APPLICATION_LAYER = "inet.node.base.ApplicationLayerNodeBase"
NODE_TYPES = frozenset({"inet.node.inet.StandardHost", "inet.node.inet.AdhocHost"})
_UNITS = {"ns": Decimal("0.000000001"), "us": Decimal("0.000001"),
          "ms": Decimal("0.001"), "s": Decimal(1), "min": Decimal(60), "h": Decimal(3600)}


def _seconds(value: str) -> Decimal:
    match = re.fullmatch(r"(\d+(?:\.\d+)?)(ns|us|ms|s|min|h)", value)
    if not match:
        raise DocumentError("INVALID_DURATION", "invalid typed ICMP duration")
    return Decimal(match.group(1)) * _UNITS[match.group(2)]


def source_icmp_app_contract(
    document: Mapping[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Independently map every original ICMP @2 fact to one full PingApp.

    Host and provisional slot order is stable by fact ID, matching the
    published adapter contract, not the renderer's mutable IR output.
    """
    apps: dict[str, list[dict[str, Any]]] = {}
    probes = sorted(
        (fact for fact in document["facts"]
         if fact["kind"] == KIND and fact["kindVersion"] == VERSION),
        key=lambda fact: fact["id"],
    )
    for fact in probes:
        data = fact["data"]
        apps.setdefault(fact["ownerId"], []).append({
            "typename": "PingApp",
            "destAddr": str(ipaddress.IPv4Address(data["destinationAddress"])),
            "startTime": {"type": "duration", "value": data["startTime"]},
            "stopTime": {"type": "duration", "value": data["stopTime"]},
        })
    return apps


def source_icmp_native_root_app_contract(
    document: Mapping[str, Any], inventory: Mapping[str, Any],
) -> tuple[EngineSetting, ...]:
    """Independently verify and project explicitly typed native-root ICMP apps."""
    root = document.get("simulation", {}).get("nativeRoot")
    if not isinstance(root, Mapping):
        return ()
    applications = [item for item in root.get("applications", ())
                    if item.get("kind") == KIND and item.get("kindVersion") == VERSION]
    if not applications:
        return ()
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", BINDING_ID + " requires pinned INET 4.7.0")
    if root.get("nedType") != ROOT_NETWORK:
        raise DocumentError("UNSUPPORTED_ROOT_APPLICATION",
                            "native-root ICMP @2 requires the pinned Ethernet LinearNetwork profile")
    from .native_root_contract import resolve_native_module_path
    children = root.get("moduleParameters", {})
    root_parameters = root.get("parameters", {})
    seen_sources: set[str] = set()
    if not 1 <= len(applications) <= 2:
        raise DocumentError("INVALID_NATIVE_ROOT_APPLICATION",
                            "native-root ICMP @2 supports one or two source applications")

    ping = _validate_pingapp_source(inventory)
    result: list[EngineSetting] = []
    for application in sorted(applications, key=lambda item: item["id"]):
        if set(application) != {"id", "kind", "kindVersion", "modulePath", "data"}:
            raise DocumentError("INVALID_NATIVE_ROOT_APPLICATION",
                                "native-root ICMP application has unknown fields")
        data = application["data"]
        if not isinstance(data, Mapping) or set(data) != {"destinationModule", "count"}:
            raise DocumentError("INVALID_NATIVE_ROOT_APPLICATION",
                                "native-root ICMP parameters must be destinationModule and count")
        source = application["modulePath"]
        destination = data["destinationModule"]
        count = data["count"]
        if (type(source) is not str or type(destination) is not str
                or source == destination or type(count) is not int or not 1 <= count <= 16):
            raise DocumentError("INVALID_NATIVE_ROOT_APPLICATION",
                                "native-root ICMP endpoints must differ and count must be 1-16")
        if source in seen_sources:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "native-root ICMP allows one PingApp owner per module path")
        seen_sources.add(source)
        source_types = resolve_native_module_path(
            ROOT_NETWORK, source, root_parameters=root_parameters,
            module_parameters=children,
        )
        destination_types = resolve_native_module_path(
            ROOT_NETWORK, destination, root_parameters=root_parameters,
            module_parameters=children,
        )
        if source_types[-1] != ROOT_HOST or destination_types[-1] != ROOT_HOST:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "native-root ICMP endpoints must resolve to StandardHost")
        for module_path in (source,):
            authored = children.get(module_path, {})
            if "numApps" in authored or any(
                    name == "app" or name.startswith("app[") for name in authored):
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "native-root PingApp conflicts with authored app vector parameters")
        for setting in result:
            if setting.module_id == source and (
                    setting.path == "numApps" or setting.path.startswith("app[")):
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "native-root application setting has a second owner")
        result.extend((
            EngineSetting("native-root-module", "numApps", 1, module_id=source),
            EngineSetting("native-root-module", "app[0].typename", "PingApp", module_id=source),
            EngineSetting("native-root-module", "app[0].destAddr", destination, module_id=source),
            EngineSetting("native-root-module", "app[0].count", count, module_id=source),
            EngineSetting("native-root-module", "app[0].startTime",
                          {"type": "duration", "value": "1s"}, module_id=source),
            EngineSetting("native-root-module", "app[0].sendInterval",
                          {"type": "duration", "value": "0.25s"}, module_id=source),
        ))
    # Keep a reference to the independently checked source contract above;
    # every emitted parameter is also checked against its exact NED type.
    if ping["effective"]["parameters"].get("count", {}).get("type") != "int":
        raise DocumentError("MODEL_SOURCE_DRIFT", "PingApp count parameter changed")
    return tuple(result)


def source_icmp_native_root_manifest(
    document: Mapping[str, Any], inventory: Mapping[str, Any],
) -> Mapping[str, EngineSetting]:
    """Identify the exact configured app slot for each validated ICMP claim."""
    settings = source_icmp_native_root_app_contract(document, inventory)
    types = {setting.module_id: setting for setting in settings
             if setting.path == "app[0].typename"}
    root = document.get("simulation", {}).get("nativeRoot") or {}
    return {
        app["id"]: types[app["modulePath"]]
        for app in root.get("applications", ())
        if app.get("kind") == KIND and app.get("kindVersion") == VERSION
    }


def normalize_legacy_native_root_icmp(
    document: Mapping[str, Any], inventory: Mapping[str, Any],
) -> Mapping[str, Any]:
    """Translate the former unversioned root-probe fields to canonical ICMP@2.

    This compatibility path is owned by the exact INET ICMP adapter. It
    preserves supplied values and creates only typed claims; the registry
    independently validates the claims through the ordinary source oracle.
    """
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError(
            "UNSUPPORTED_BINDING",
            "legacy native-root ICMP migration requires INET " + INET_VERSION,
        )
    simulation = document.get("simulation")
    root = simulation.get("nativeRoot") if isinstance(simulation, Mapping) else None
    if not isinstance(root, Mapping):
        raise DocumentError("INVALID_NATIVE_ICMP_PROBE", "legacy root probe has no native root")
    has_single = "icmpProbe" in root
    has_multiple = "icmpProbes" in root
    if has_single and has_multiple or "applications" in root:
        raise DocumentError(
            "DUPLICATE_SEMANTIC_AUTHORITY",
            "legacy and versioned native-root applications cannot be mixed",
        )
    if has_single:
        probes = [root["icmpProbe"]]
    else:
        probes = root["icmpProbes"]
        if not isinstance(probes, list):
            raise DocumentError(
                "INVALID_NATIVE_ICMP_PROBE", "legacy ICMP probes must be a list",
            )
    if not 1 <= len(probes) <= 2:
        raise DocumentError(
            "INVALID_NATIVE_ICMP_PROBE", "legacy ICMP probes require one or two sources",
        )
    normalized = []
    for probe in probes:
        if not isinstance(probe, Mapping) or set(probe) != {"source", "destination", "count"}:
            raise DocumentError(
                "INVALID_NATIVE_ICMP_PROBE", "legacy ICMP probe has unknown or missing fields",
            )
        if not isinstance(probe["source"], str):
            raise DocumentError(
                "INVALID_NATIVE_ICMP_PROBE", "legacy ICMP source must be a module path",
            )
        normalized.append({
            "source": probe["source"], "destination": probe["destination"],
            "count": probe["count"],
        })
    normalized.sort(key=lambda probe: (
        probe["source"], str(probe["destination"]), str(probe["count"]),
    ))
    migrated = deepcopy(document)
    migrated_root = migrated["simulation"]["nativeRoot"]
    migrated_root.pop("icmpProbe", None)
    migrated_root.pop("icmpProbes", None)
    migrated_root["applications"] = [
        {
            "id": f"legacy-native-icmp-{index + 1}",
            "kind": KIND,
            "kindVersion": VERSION,
            "modulePath": probe["source"],
            "data": {
                "destinationModule": probe["destination"],
                "count": probe["count"],
            },
        }
        for index, probe in enumerate(normalized)
    ]
    return migrated


def _validate_pingapp_source(inventory: Mapping[str, Any]) -> Mapping[str, Any]:
    """Source oracle for the selected INET host/app inheritance contract."""
    from .ned_source_classification import get_generic_model_contract
    host = get_generic_model_contract(ROOT_HOST, inventory)
    app_layer = get_generic_model_contract(APPLICATION_LAYER, inventory)
    ping = get_generic_model_contract(PING_APP, inventory)
    if not any(row["type"] == APPLICATION_LAYER for row in host["sourceLineage"]):
        raise DocumentError("MODEL_SOURCE_DRIFT", "StandardHost no longer inherits the app layer")
    app_slots = [row for row in app_layer["direct"]["submodules"] if row["name"] == "app"]
    if (len(app_slots) != 1 or app_slots[0]["vectorSizeExpression"] != "numApps"
            or app_slots[0]["likeType"] != "IApp" or app_slots[0]["type"] is not None
            or "IApp" not in ping["direct"]["implements"]):
        raise DocumentError("MODEL_SOURCE_DRIFT", "PingApp source no longer satisfies IApp vector contract")
    for name, kind, unit in (("destAddr", "string", None),
                             ("count", "int", None),
                             ("startTime", "double", "s"),
                             ("sendInterval", "double", "s")):
        parameter = ping["effective"]["parameters"].get(name)
        if parameter is None or parameter["type"] != kind or parameter["unit"] != unit:
            raise DocumentError("MODEL_SOURCE_DRIFT", "PingApp parameter schema changed")
    return ping


def project_v3_icmp_to_ir(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
) -> EngineIR:
    """Bind any number of explicit @2 PingApp facts with stable source slots.

    Single-app documents emit precisely their historical INET settings.
    Multiple probes on a host receive deterministic provisional app[i] slots,
    which can be composed with other trusted traffic adapters at the v3/IR
    boundary. Older @1 traffic remains intentionally document-only.
    """
    root = document.get("simulation", {}).get("nativeRoot")
    root_apps = ([] if not isinstance(root, Mapping) else [
        item for item in root.get("applications", ())
        if item.get("kind") == KIND and item.get("kindVersion") == VERSION
    ])
    if root_apps:
        if inventory.get("inet", {}).get("version") != INET_VERSION:
            raise DocumentError("UNSUPPORTED_BINDING", BINDING_ID + " requires pinned INET 4.7.0")
        if root.get("nedType") != ROOT_NETWORK:
            raise DocumentError("UNSUPPORTED_ROOT_APPLICATION",
                                "native-root ICMP @2 requires Ethernet LinearNetwork")
        from .native_root_contract import resolve_native_module_path
        children = root.get("moduleParameters", {})
        emitted: list[EngineSetting] = []
        sources: set[str] = set()
        for app in sorted(root_apps, key=lambda item: item["id"]):
            data = app.get("data")
            if (set(app) != {"id", "kind", "kindVersion", "modulePath", "data"}
                    or not isinstance(data, Mapping)
                    or set(data) != {"destinationModule", "count"}):
                raise DocumentError("INVALID_NATIVE_ROOT_APPLICATION",
                                    "unsupported native-root ICMP application parameters")
            source, destination, count = (
                app["modulePath"], data["destinationModule"], data["count"])
            if (type(source) is not str or type(destination) is not str
                    or source == destination or type(count) is not int
                    or not 1 <= count <= 16 or source in sources):
                raise DocumentError("INVALID_NATIVE_ROOT_APPLICATION",
                                    "invalid native-root ICMP endpoints, count or duplicate source")
            sources.add(source)
            if (resolve_native_module_path(
                    root["nedType"], source,
                    root_parameters=root.get("parameters", {}), module_parameters=children,
                )[-1] != ROOT_HOST
                    or resolve_native_module_path(
                        root["nedType"], destination,
                        root_parameters=root.get("parameters", {}), module_parameters=children,
                    )[-1] != ROOT_HOST):
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "native-root ICMP endpoint must be StandardHost")
            if "numApps" in children.get(source, {}) or any(
                    name == "app" or name.startswith("app[")
                    for name in children.get(source, {})):
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "native-root PingApp conflicts with authored app vector parameters")
            emitted.extend((
                EngineSetting("native-root-module", "numApps", 1, module_id=source),
                EngineSetting("native-root-module", "app[0].typename", "PingApp", module_id=source),
                EngineSetting("native-root-module", "app[0].destAddr", destination, module_id=source),
                EngineSetting("native-root-module", "app[0].count", count, module_id=source),
                EngineSetting("native-root-module", "app[0].startTime",
                              {"type": "duration", "value": "1s"}, module_id=source),
                EngineSetting("native-root-module", "app[0].sendInterval",
                              {"type": "duration", "value": "0.25s"}, module_id=source),
            ))
        return replace(plan, settings=plan.settings + tuple(emitted))

    probes = sorted(
        (fact for fact in document["facts"]
         if fact["kind"] == KIND and fact["kindVersion"] == VERSION),
        key=lambda fact: fact["id"],
    )
    if not probes:
        return plan
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", BINDING_ID + " requires pinned INET 4.7.0")
    from .host_app_composition import MAX_TYPED_APPS_PER_HOST

    elements = {item["id"]: item for item in document["elements"]}
    nodes = {node.identity: node for node in plan.nodes}
    addresses: dict[str, set[str]] = {}
    for fact in document["facts"]:
        if fact["kind"] == "network.ipv4.address" and fact["kindVersion"] == 1:
            port = elements[fact["ownerId"]]
            parent = port.get("parentId")
            if parent:
                addresses.setdefault(parent, set()).add(
                    str(ipaddress.IPv4Address(fact["data"]["address"]))
                )
    by_host: dict[str, list[tuple[str, str, str]]] = {}
    for probe in probes:
        source = probe.get("ownerId")
        node = nodes.get(source)
        if node is None or node.ned_type not in NODE_TYPES:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "typed ICMP @2 source lacks a version-bound INET PingApp host type")
        # A non-default NED numApps assignment is authoritative in
        # OMNeT++ and cannot safely be superseded by an INI setting.
        # UDP and TCP typed adapters already reject the same conflict;
        # ICMP must not silently claim its app[0..N] vector is in
        # charge when the original host NED also owns numApps.
        if ("numApps" in node.parameters
                or any(name.startswith("app[") for name in node.parameters)):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "typed ICMP PingApp conflicts with source NED application parameters",
            )
        if node.ned_type == "inet.node.inet.AdhocHost" and not addresses.get(source):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "typed ad-hoc ICMP requires an explicit source IPv4 address")
        destinations = [ref["targetId"] for ref in probe["references"]
                        if ref["role"] == "destination"]
        if len(destinations) != 1:
            raise DocumentError("INVALID_FACT_REFERENCE", "typed ICMP requires one destination device")
        target = destinations[0]
        address = str(ipaddress.IPv4Address(probe["data"]["destinationAddress"]))
        if address not in addresses.get(target, set()):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "ICMP destination must have this explicit typed IPv4 address")
        start = probe["data"]["startTime"]
        stop = probe["data"]["stopTime"]
        if not (Decimal(0) <= _seconds(start) < _seconds(stop) <= _seconds(plan.time_limit)):
            raise DocumentError("INVALID_DURATION",
                                "probe must start before stop and finish within simTimeLimit")
        for setting in plan.settings:
            name = setting.path.casefold()
            is_app = name == "numapps" or name.startswith("app[")
            if is_app and (setting.scope != "module" or setting.module_id == source):
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "typed ICMP owns its source-host application configuration")
        groups = by_host.setdefault(source, [])
        groups.append((address, start, stop))
        if len(groups) > MAX_TYPED_APPS_PER_HOST:
            raise DocumentError("RESOURCE_LIMIT", "too many ICMP probes on one INET host")

    extras: list[EngineSetting] = []
    for source in sorted(by_host):
        instances = by_host[source]
        extras.append(EngineSetting("module", "numApps", len(instances), module_id=source))
        for index, (address, start, stop) in enumerate(instances):
            base = f"app[{index}]."
            extras.extend((
                EngineSetting("module", base + "typename", "PingApp", module_id=source),
                EngineSetting("module", base + "destAddr", address, module_id=source),
                EngineSetting("module", base + "startTime",
                              {"type": "duration", "value": start}, module_id=source),
                EngineSetting("module", base + "stopTime",
                              {"type": "duration", "value": stop}, module_id=source),
            ))
    return replace(plan, settings=plan.settings + tuple(extras))
