"""Deterministic compile-manifest generation for validated EngineIR plans.

This describes configuration established by the compiler. It does not claim
that OMNeT++ ran or that packets, routes, or application behavior were observed.
"""
from __future__ import annotations

from collections import defaultdict
import hashlib
import json
from typing import Any, Mapping, Sequence

from .engine_ir import EngineIR, EngineSetting
from .domain import DocumentError
from .protocol_contracts import GraphBindingContract, plan_graph_bindings
from .semantic_v3 import load_current_fact_catalogue
from .ned_source_classification import load_classification


CANONICALIZATION = "sim-json-v1"


def canonical_json_bytes(value: Any) -> bytes:
    """UTF-8 JSON, sorted object keys, compact separators, one trailing LF."""
    return (json.dumps(
        value, sort_keys=True, ensure_ascii=False,
        separators=(",", ":"), allow_nan=False,
    ) + "\n").encode("utf-8")


def canonical_json_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _record_by_type(rows: Sequence[Mapping[str, Any]], ned_type: str) -> Mapping[str, Any] | None:
    return next((row for row in rows if row.get("type") == ned_type), None)


def _model_source(
    ned_type: str, inventory: Mapping[str, Any], classification: Mapping[str, Any],
) -> dict[str, Any]:
    classified = _record_by_type(classification.get("models", ()), ned_type)
    declaration = _record_by_type(inventory.get("declarations", ()), ned_type)
    result: dict[str, Any] = {"nedType": ned_type}
    if declaration is not None:
        result["declarationKind"] = declaration.get("kind")
        result["sourceSha256"] = declaration.get("sourceSha256")
    if classified is not None:
        result.update({
            "modelContract": "inet-ast-" + str(inventory.get("inet", {}).get("version")),
            "modelSourceContractSha256": classified.get("genericSourceContractSha256"),
        })
    return result


def _resolve_declared_module_type(
    value: str, inventory: Mapping[str, Any],
) -> str:
    """Resolve a configured NED typename against the pinned inventory."""
    declarations = [*inventory.get("declarations", ()),
                    *inventory.get("productModules", ())]
    exact = [row["type"] for row in declarations if row.get("type") == value]
    matches = exact or [row["type"] for row in declarations
                        if row.get("type", "").rsplit(".", 1)[-1] == value]
    if len(matches) != 1:
        raise DocumentError(
            "INVALID_COMPILE_MANIFEST",
            "configured application type does not resolve uniquely in the pinned inventory: " + value,
        )
    return matches[0]


def _adapter_owner(binding: GraphBindingContract) -> dict[str, str]:
    return {"adapterId": binding.id, "inetVersion": binding.inet_version}


def build_compile_manifest(
    document: Mapping[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
    *, network_type: str, ned_path: str, ned_source: str, ini_source: str,
    module_names: Mapping[str, str],
    bindings: Sequence[GraphBindingContract],
) -> dict[str, Any]:
    """Describe the exact validated source, adapter, module, gate and NED plan."""
    active = plan_graph_bindings(document, bindings)
    active_by_id = {item.id: item for item in active}
    classification = load_classification()
    facts = sorted(document.get("facts", ()), key=lambda item: item["id"])
    root = document.get("simulation", {}).get("nativeRoot")
    root_apps = sorted((root or {}).get("applications", ()), key=lambda item: item["id"])
    model_types_used = {
        element.get("properties", {}).get("binding", {}).get("nedType")
        for element in document.get("elements", ())
        if element.get("kind") in {"network.device", "network.module"}
    }
    fact_owner = {
        kind: item for item in bindings for kind in item.kinds
    }
    root_owner = {
        kind: item for item in bindings for kind in item.native_root_app_kinds
    }

    supported_facts = []
    fact_kinds_used: set[str] = set()
    for fact in facts:
        kind = fact["kind"] + "@" + str(fact["kindVersion"])
        owner = fact_owner[kind]
        fact_kinds_used.add(kind)
        supported_facts.append({
            "factId": fact["id"], "kind": kind,
            "ownerId": fact.get("ownerId"),
            **_adapter_owner(owner),
            "status": "CONFIGURATION_COMPILED_NATIVE_BEHAVIOR_NOT_ASSERTED",
        })

    supported_root_apps = []
    for app in root_apps:
        kind = app["kind"] + "@" + str(app["kindVersion"])
        owner = root_owner[kind]
        supported_root_apps.append({
            "applicationId": app["id"], "kind": kind,
            "modulePath": app["modulePath"],
            "sourceData": app["data"],
            **_adapter_owner(owner),
            "status": "CONFIGURATION_COMPILED_NATIVE_BEHAVIOR_NOT_ASSERTED",
        })

    adapter_bindings = []
    adapter_edges = []
    for binding in active:
        owned_facts = sorted(
            kind for kind in fact_kinds_used if fact_owner[kind].id == binding.id
        )
        owned_root_apps = sorted(
            app["kind"] + "@" + str(app["kindVersion"])
            for app in root_apps
            if root_owner[app["kind"] + "@" + str(app["kindVersion"])].id == binding.id
        )
        activated_models = sorted(model_types_used.intersection(binding.activation_node_types))
        adapter_bindings.append({
            **_adapter_owner(binding),
            "factKinds": owned_facts,
            "nativeRootApplicationKinds": owned_root_apps,
            "activatedByModelTypes": activated_models,
            "declaredFactDependencies": sorted(binding.requires),
            "declaredNativeRootDependencies": sorted(binding.native_root_requires),
            "effectOwnership": {
                "iniExact": sorted(binding.setting_claims),
                "iniPrefixes": sorted(binding.setting_prefixes),
                "nedNodeParameters": sorted(binding.node_parameter_claims),
                "nativeRootApplicationSourceOracle":
                    binding.native_root_app_source_contract is not None,
            },
        })
        active_dependencies: set[tuple[str, str]] = set()
        if owned_facts or activated_models:
            active_dependencies.update((binding.id, required)
                                       for required in binding.requires
                                       if required in active_by_id)
        if owned_root_apps:
            active_dependencies.update((binding.id, required)
                                       for required in binding.native_root_requires
                                       if required in active_by_id)
        for source, target in sorted(active_dependencies):
            adapter_edges.append({"from": source, "to": target})

    node_paths = plan.resolved_ned_names()[2]
    source_elements = {item["id"]: item for item in document.get("elements", ())}
    declaration_rows = inventory.get("declarations", ())
    module_bindings = []
    bound_types: set[str] = {network_type}
    for node in sorted(plan.nodes, key=lambda item: item.identity):
        element = source_elements.get(node.identity, {})
        binding = element.get("properties", {}).get("binding", {})
        bound_types.add(node.ned_type)
        module_bindings.append({
            "moduleId": node.identity,
            "modulePath": node_paths.get(node.identity, module_names.get(node.identity)),
            "nedType": node.ned_type,
            "owner": {"kind": "network-document-module", "sourceId": node.identity},
            **({"modelContract": node.model_contract,
                "modelSourceContractSha256": node.model_source_contract_sha256}
               if node.model_contract else {}),
            "sourceBinding": {
                "gateSizes": dict(sorted(node.gate_sizes.items())),
                "scalarGates": dict(sorted((node.scalar_gates or {}).items())),
                "parameters": sorted(binding.get("parameters", {}).keys()),
            },
            "modelSource": _model_source(node.ned_type, inventory, classification),
        })

    native_root_binding = None
    native_root_module_gates: list[dict[str, Any]] = []
    if plan.native_root is not None:
        root_ir = plan.native_root
        bound_types.add(root_ir.ned_type)
        native_root_binding = {
            "nedType": root_ir.ned_type,
            "owner": {"kind": "network-document-native-root",
                      "documentId": document["id"], "revision": document["revision"]},
            "modelContract": root_ir.model_contract,
            "modelSourceContractSha256": root_ir.source_contract_sha256,
            "parameters": sorted(root_ir.parameters.keys()),
            "moduleBindings": [
                {
                    "modulePath": binding.slot, "nedType": binding.ned_type,
                    "owner": {"kind": "native-root-source-binding",
                              "documentId": document["id"]},
                    "modelContract": "inet-ast-" + str(inventory.get("inet", {}).get("version")),
                    "modelSourceContractSha256": binding.source_contract_sha256,
                    "parameters": sorted(binding.parameters.keys()),
                    "pathSourceLineage": [
                        {"slot": slot, "nedType": ned_type,
                         "modelSourceContractSha256": digest}
                        for slot, ned_type, digest in binding.path_source_lineage
                    ],
                }
                for binding in sorted(root_ir.module_bindings, key=lambda item: item.slot)
            ],
            "applications": [
                {
                    "applicationId": app.identity,
                    "kind": app.kind + "@" + str(app.kind_version),
                    "modulePath": app.module_path,
                    "adapterOwner": _adapter_owner(
                        root_owner[app.kind + "@" + str(app.kind_version)]),
                }
                for app in sorted(root_ir.applications, key=lambda item: item.identity)
            ],
        }
        root_model = _record_by_type(classification.get("models", ()), root_ir.ned_type)
        root_modules = {"": root_ir.ned_type}
        root_modules.update((binding.slot, binding.ned_type)
                            for binding in root_ir.module_bindings)
        from .native_root_contract import resolve_native_module_path
        if root_model is not None:
            for submodule in root_model.get("direct", {}).get("submodules", ()):
                slot = submodule.get("name")
                if not isinstance(slot, str):
                    continue
                try:
                    resolved = resolve_native_module_path(
                        root_ir.ned_type, slot,
                        root_parameters=root_ir.parameters,
                        module_parameters={binding.slot: binding.parameters
                                           for binding in root_ir.module_bindings},
                    )
                except DocumentError:
                    # Dynamic/conditional children without a source-bound
                    # concrete type remain documented as dependencies below;
                    # they are not fabricated into an interface claim here.
                    continue
                root_modules.setdefault(slot, resolved[-1])
        for application in root_ir.applications:
            path_parts = application.module_path.split(".")
            resolved = resolve_native_module_path(
                root_ir.ned_type, application.module_path,
                root_parameters=root_ir.parameters,
                module_parameters={binding.slot: binding.parameters
                                   for binding in root_ir.module_bindings},
            )
            for index, ned_type in enumerate(resolved, start=1):
                root_modules.setdefault(".".join(path_parts[:index]), ned_type)
        for module_path, ned_type in sorted(root_modules.items()):
            source_model = _record_by_type(classification.get("models", ()), ned_type)
            if source_model is None:
                continue
            bound_types.add(ned_type)
            native_root_module_gates.append({
                "modulePath": module_path,
                "nedType": ned_type,
                "owner": {"kind": "native-root-source-binding",
                          "documentId": document["id"]},
                "modelSourceContractSha256": source_model.get("genericSourceContractSha256"),
                "effectiveGates": {
                    name: {
                        "direction": gate.get("direction"),
                        "isVector": gate.get("isVector"),
                        "sizeExpression": gate.get("sizeExpression"),
                    }
                    for name, gate in sorted(source_model.get("effective", {}).get("gates", {}).items())
                },
            })
        if root_model is not None:
            native_root_binding["sourceDeclaredConnections"] = root_model.get(
                "direct", {}).get("connections", {})

    root_type_settings: dict[str, EngineSetting] = {}
    for owner in active:
        owned = {app["id"]: app for app in root_apps
                 if root_owner[app["kind"] + "@" + str(app["kindVersion"])].id == owner.id}
        if not owned:
            continue
        try:
            projected = owner.native_root_app_manifest_contract(document, inventory)
        except DocumentError:
            raise
        except Exception as error:
            raise DocumentError("INVALID_COMPILE_MANIFEST",
                                owner.id + " failed to project native application slots") from error
        if not isinstance(projected, Mapping) or set(projected) != set(owned):
            raise DocumentError("INVALID_COMPILE_MANIFEST",
                                owner.id + " did not identify every owned native application")
        for app_id, setting in projected.items():
            if (not isinstance(setting, EngineSetting)
                    or setting.scope != "native-root-module"
                    or setting.module_id != owned[app_id]["modulePath"]
                    or not isinstance(setting.path, str)
                    or not setting.path.endswith(".typename")
                    or not isinstance(setting.value, str)
                    or sum(candidate == setting for candidate in plan.settings) != 1
                    or any(previous.module_id == setting.module_id
                           and previous.path == setting.path
                           for previous in root_type_settings.values())):
                raise DocumentError("INVALID_COMPILE_MANIFEST",
                                    owner.id + " identified an invalid native application slot")
            root_type_settings[app_id] = setting

    application_bindings = []
    for app in root_apps:
        owner = root_owner[app["kind"] + "@" + str(app["kindVersion"])]
        setting = root_type_settings[app["id"]]
        resolved_type = _resolve_declared_module_type(setting.value, inventory)
        application_bindings.append({
            "applicationId": app["id"],
            "modulePath": app["modulePath"] + "." + setting.path.removesuffix(".typename"),
            "nedType": resolved_type,
            "sourceKind": app["kind"] + "@" + str(app["kindVersion"]),
            "sourceData": app["data"],
            "owner": _adapter_owner(owner),
            "modelSource": _model_source(resolved_type, inventory, classification),
        })
        bound_types.add(resolved_type)

    from .host_app_composition import host_app_expectations
    app_expectations = host_app_expectations(document, active)
    adapters_by_id = {item.id: item for item in active}
    for host, owners in sorted(app_expectations.items()):
        offset = 0
        for adapter_id, count in sorted(owners.items()):
            binding = adapters_by_id[adapter_id]
            expected_apps = binding.app_source_contract(document).get(host, ())
            source_facts = sorted(
                fact["id"] for fact in facts
                if fact.get("ownerId") == host
                and fact["kind"] + "@" + str(fact["kindVersion"]) in binding.kinds
            )
            for local_index, app_fields in enumerate(expected_apps):
                index = offset + local_index
                app_type = app_fields.get("typename")
                if not isinstance(app_type, str):
                    raise DocumentError("INVALID_COMPILE_MANIFEST",
                                        binding.id + " did not identify a host application type")
                resolved_type = _resolve_declared_module_type(app_type, inventory)
                application_bindings.append({
                    "modulePath": host + f".app[{index}]",
                    "nedType": resolved_type,
                    "sourceFactIds": source_facts,
                    "configuredFields": app_fields,
                    "owner": _adapter_owner(binding),
                    "modelSource": _model_source(resolved_type, inventory, classification),
                })
                bound_types.add(resolved_type)
            offset += count

    # Explicit, fully qualified nested NED selections are dependencies too.
    # For example, an ARP policy selects the native module below ipv4.
    # Short names and empty selectors are not resolved by guessing here.
    declared_types = {row["type"] for row in inventory.get("declarations", ())}
    declared_types.update(row["type"] for row in inventory.get("productModules", ()))
    bound_types.update(
        setting.value for setting in plan.settings
        if setting.scope == "module" and setting.path.endswith(".typename")
        and type(setting.value) is str and setting.value in declared_types
    )
    ned_dependencies = []
    for ned_type in sorted(bound_types):
        model = _record_by_type(classification.get("models", ()), ned_type)
        if model is None:
            continue
        ned_dependencies.append({
            "nedType": ned_type,
            "sourceLineage": [
                {
                    "nedType": row["type"],
                    "sourceSha256": (
                        _record_by_type(classification.get("models", ()), row["type"])
                        or {}
                    ).get("sourceSha256"),
                }
                for row in model.get("sourceLineage", ())
            ],
            "submoduleDependencies": [
                {"slot": row.get("slot"), "reference": row.get("reference"),
                 "resolvedType": row.get("resolvedType"),
                 "dynamic": row.get("dynamic")}
                for row in sorted(model.get("submoduleDependencies", ()),
                                  key=lambda item: (item.get("slot", ""),
                                                    item.get("reference", "")))
            ],
            "sourceDeclaredConnections": model.get("direct", {}).get("connections"),
        })

    physical_interfaces = []
    for element in sorted(document.get("elements", ()), key=lambda item: item["id"]):
        if element.get("kind") != "network.interface":
            continue
        properties = element.get("properties", {})
        port_binding = properties.get("binding", {})
        physical_interfaces.append({
            "interfaceId": element["id"], "moduleId": element.get("parentId"),
            "mediaKind": properties.get("mediaKind"),
            "adminState": properties.get("adminState"),
            "gate": port_binding.get("gate"), "index": port_binding.get("index"),
        })
    graph_module_gates = [
        {"moduleId": node.identity, "nedType": node.ned_type,
         "modulePath": node_paths.get(node.identity),
         "vectorGates": [{"name": name, "size": size}
                         for name, size in sorted(node.gate_sizes.items())],
         "scalarGates": [{"name": name, "direction": direction}
                         for name, direction in sorted((node.scalar_gates or {}).items())]}
        for node in sorted(plan.nodes, key=lambda item: item.identity)
    ]
    connections = [
        link.stable_fingerprint()
        for link in sorted(plan.connections, key=lambda item: item.identity)
    ]
    groups = [
        group.stable_fingerprint()
        for group in sorted(plan.groups, key=lambda item: item.identity)
    ]

    catalogue = load_current_fact_catalogue()
    registered_fact_kinds = {kind for item in bindings for kind in item.kinds}
    registered_root_kinds = {
        kind for item in bindings for kind in item.native_root_app_kinds
    }
    unsupported_kinds = sorted(set(catalogue) - registered_fact_kinds)

    source_hash = canonical_json_sha256(document)
    manifest = {
        "schemaVersion": 1,
        "canonicalization": {
            "id": CANONICALIZATION,
            "encoding": "UTF-8",
            "objectKeys": "Unicode code-point lexical order",
            "arrays": "source order is retained; generated maps are sorted by stable identity",
            "whitespace": "compact JSON with one trailing LF",
            "nonFiniteNumbers": "rejected",
        },
        "source": {
            "documentId": document["id"], "revision": document["revision"],
            "schemaVersion": document["schemaVersion"],
            "canonicalSha256": source_hash,
        },
        "target": {
            "omnetppVersion": inventory.get("omnetppVersion"),
            "inetVersion": inventory.get("inet", {}).get("version"),
            "inventoryCanonicalSha256": canonical_json_sha256(inventory),
        },
        "generated": {
            "networkType": network_type, "nedPath": ned_path,
            "nedSha256": hashlib.sha256(ned_source.encode("utf-8")).hexdigest(),
            "iniSha256": hashlib.sha256(ini_source.encode("utf-8")).hexdigest(),
            "externalConfigurationFiles": [],
        },
        "support": {
            "configuredFacts": supported_facts,
            "configuredNativeRootApplications": supported_root_apps,
            "activeVersionedAdapters": adapter_bindings,
            "notSupportedFactKinds": [
                {"kind": kind,
                 "reason": "No source-controlled GraphBindingContract owns this fact version; compilation fails closed."}
                for kind in unsupported_kinds
            ],
            "supportedNativeRootApplicationKinds": sorted(registered_root_kinds),
            "notSupportedNativeRootApplicationKinds": {
                "policy": "closed-world",
                "scope": "every kind@version absent from supportedNativeRootApplicationKinds",
                "rejectionCode": "NOT_SEMANTICALLY_BOUND",
            },
            "nativeBehavior": "NOT_ASSERTED_BY_COMPILE_MANIFEST",
        },
        "moduleBindings": module_bindings,
        "nativeRoot": native_root_binding,
        "applicationBindings": sorted(
            application_bindings,
            key=lambda item: (item.get("modulePath", ""),
                              item.get("applicationId", ""),
                              item["owner"]["adapterId"]),
        ),
        "gateInterfaceMap": {
            "modules": (native_root_module_gates if plan.native_root is not None
                        else graph_module_gates),
            "interfaces": physical_interfaces,
            "groups": groups,
            "connections": connections,
        },
        "dependencies": {
            "activeAdapterEdges": sorted(adapter_edges,
                                          key=lambda item: (item["from"], item["to"])),
            "sourceDeclaredNedDependencies": ned_dependencies,
        },
    }
    return manifest
