"""Typed, protocol-neutral engine IR and source-bound graph projection."""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class EngineNode:
    identity: str
    ned_type: str
    ned_name: str | None
    gate_sizes: Mapping[str, int]
    parameters: Mapping[str, Any]
    gate_sizes_present: bool = False
    parameters_present: bool = False
    # Exact functional gate directions and vector sizes from pinned NED.
    scalar_gates: Mapping[str, str] = None
    # Only generated groups may parent nodes, never arbitrary INET internals.
    parent_group: str | None = None
    # Source-authored NED @display coordinates, distinct from UI layout.
    ned_position: tuple[int, int] | None = None
    # Pinned source-schema provenance, never a protocol or media contract.
    model_contract: str | None = None
    model_source_contract_sha256: str | None = None

    @classmethod
    def from_legacy(cls, item: Mapping[str, Any]) -> "EngineNode":
        return cls(item["id"], item["nedType"], item.get("nedName"),
                   copy.deepcopy(item.get("gateSizes", {})),
                   copy.deepcopy(item.get("parameters", {})),
                   "gateSizes" in item, "parameters" in item)

    def legacy_fingerprint(self) -> dict[str, Any]:
        record: dict[str, Any] = {"id": self.identity, "nedType": self.ned_type}
        if self.ned_name is not None:
            record["nedName"] = self.ned_name
        if self.gate_sizes_present:
            record["gateSizes"] = copy.deepcopy(self.gate_sizes)
        if self.parameters_present:
            record["parameters"] = copy.deepcopy(self.parameters)
        if self.scalar_gates:
            record["scalarGates"] = dict(sorted(self.scalar_gates.items()))
        if self.parent_group is not None:
            record["parentGroup"] = self.parent_group
        if self.ned_position is not None:
            record["nedPosition"] = {
                "x": self.ned_position[0], "y": self.ned_position[1],
            }
        if self.model_contract is not None:
            record.update(modelContract=self.model_contract,
                          modelSourceContractSha256=self.model_source_contract_sha256)
        return record


@dataclass(frozen=True)
class EngineGroup:
    identity: str
    parent_group: str | None = None
    # User-declared scalar ports oriented from the outside of this group.
    scalar_gates: Mapping[str, str] | None = None
    # Inout gates alone carry the group's explicit physical medium.
    physical_gate_media: Mapping[str, str] | None = None

    def stable_fingerprint(self) -> dict[str, Any]:
        record: dict[str, Any] = {"id": self.identity, "parentGroup": self.parent_group}
        if self.scalar_gates:
            record["scalarGates"] = dict(sorted(self.scalar_gates.items()))
        if self.physical_gate_media:
            record["physicalGateMedia"] = dict(sorted(self.physical_gate_media.items()))
        return record


@dataclass(frozen=True)
class EngineEndpoint:
    node_id: str
    gate: str
    index: int | None

    @classmethod
    def from_legacy(cls, item: Mapping[str, Any]) -> "EngineEndpoint":
        return cls(item["moduleId"], item["gate"], item["index"])

    def legacy_fingerprint(self) -> dict[str, Any]:
        record: dict[str, Any] = {"moduleId": self.node_id, "gate": self.gate}
        if self.index is not None:
            record["index"] = self.index
        return record


@dataclass(frozen=True)
class EngineConnection:
    identity: str
    source: EngineEndpoint
    target: EngineEndpoint
    channel_type: str | None
    channel_parameters: Mapping[str, Any]
    legacy_identity: str | None = None
    channel_parameters_present: bool = False
    direction: str = "bidirectional"
    # Owning NED compound (None at root); required at generated group gates.
    scope_group: str | None = None
    scope_declared: bool = False
    channel_model_contract: str | None = None
    channel_source_contract_sha256: str | None = None

    @classmethod
    def from_legacy(cls, item: Mapping[str, Any]) -> "EngineConnection":
        return cls(item["id"], EngineEndpoint.from_legacy(item["source"]),
                   EngineEndpoint.from_legacy(item["destination"]),
                   item.get("channelType"), copy.deepcopy(item.get("channelParameters", {})),
                   None, "channelParameters" in item)

    def legacy_fingerprint(self) -> dict[str, Any]:
        item: dict[str, Any] = {
            "id": self.legacy_identity or self.identity,
            "source": self.source.legacy_fingerprint(),
            "destination": self.target.legacy_fingerprint(),
        }
        if self.channel_type is not None:
            item["channelType"] = self.channel_type
        if self.channel_parameters_present:
            item["channelParameters"] = copy.deepcopy(self.channel_parameters)
        if self.channel_model_contract is not None:
            item.update(channelModelContract=self.channel_model_contract,
                        channelSourceContractSha256=self.channel_source_contract_sha256)
        if self.direction == "directed":
            item["direction"] = "directed"
        if self.scope_declared:
            item["scopeGroupId"] = self.scope_group
        return item


@dataclass(frozen=True)
class EngineSetting:
    scope: str
    path: str
    value: Any
    module_id: str | None = None
    pattern: str | None = None

    @classmethod
    def from_legacy(cls, item: Mapping[str, Any]) -> "EngineSetting":
        from .domain import DocumentError
        if not isinstance(item, Mapping):
            raise DocumentError("INVALID_OVERRIDE", "INI setting must be an object")
        if not {"scope", "path", "value"}.issubset(item):
            raise DocumentError("INVALID_OVERRIDE", "INI setting is missing mandatory fields")
        scope = item["scope"]
        allowed = {"scope", "path", "value"}
        if scope == "module":
            allowed.add("moduleId")
            if "moduleId" not in item:
                raise DocumentError("INVALID_OVERRIDE", "module INI setting requires moduleId")
        elif scope == "pattern":
            allowed.add("pattern")
            if "pattern" not in item:
                raise DocumentError("INVALID_OVERRIDE", "pattern INI setting requires pattern")
        if set(item) - allowed:
            raise DocumentError("INVALID_OVERRIDE", "unknown INI setting fields")
        return cls(scope, item["path"], copy.deepcopy(item["value"]),
                   item.get("moduleId"), item.get("pattern"))

    def legacy_fingerprint(self) -> dict[str, Any]:
        item: dict[str, Any] = {"scope": self.scope, "path": self.path, "value": copy.deepcopy(self.value)}
        if self.scope == "module":
            item["moduleId"] = self.module_id
        elif self.scope == "pattern":
            item["pattern"] = self.pattern
        return item


@dataclass(frozen=True)
class EngineNativeRoot:
    """Exact source-authorized native NED network, not a generated wrapper."""
    ned_type: str
    model_contract: str
    source_contract_sha256: str | None
    parameters: Mapping[str, Any]

    def stable_fingerprint(self) -> dict[str, Any]:
        return {
            "nedType": self.ned_type,
            "modelContract": self.model_contract,
            "modelSourceContractSha256": self.source_contract_sha256,
            "parameters": copy.deepcopy(self.parameters),
        }


@dataclass(frozen=True)
class EngineIR:
    identity: str
    revision: int
    seed: int
    time_limit: str
    nodes: tuple[EngineNode, ...]
    connections: tuple[EngineConnection, ...]
    settings: tuple[EngineSetting, ...]
    provenance: Any = None
    naming_policy: str = "legacy-ordered-v1"
    groups: tuple[EngineGroup, ...] = ()
    native_root: EngineNativeRoot | None = None

    @classmethod
    def from_legacy(cls, document: Mapping[str, Any]) -> "EngineIR":
        return cls(
            document["id"], document["revision"], document["seed"],
            document["simTimeLimit"],
            tuple(EngineNode.from_legacy(n) for n in document["modules"]),
            tuple(EngineConnection.from_legacy(c) for c in document["links"]),
            tuple(EngineSetting.from_legacy(s) for s in document["settings"]),
            copy.deepcopy(document.get("provenance")),
        )

    @classmethod
    def from_graph(cls, document: Mapping[str, Any]) -> "EngineIR":
        """Build from v3 resource identities; never create a v1/v2 document."""
        # Index authored gates once; never infer ports or links from geometry.
        elements = {item["id"]: item for item in document["elements"]}
        generic = (any(item.get("properties", {}).get("binding", {}).get("modelContract")
                       for item in document["elements"])
                   or any(item.get("properties", {}).get("channelModelContract")
                          for item in document["relations"])
                   or "nativeRoot" in document["simulation"])
        if generic:
            from .ned_source_classification import load_classification
            source_hashes = {row["type"]: row["genericSourceContractSha256"]
                             for row in load_classification()["models"]
                             if row.get("genericSourceContractSha256")}
        else:
            source_hashes = {}
        gates_by_parent: dict[str | None, list[Mapping[str, Any]]] = {}
        for element in document["elements"]:
            if element["kind"] == "network.gate":
                gates_by_parent.setdefault(element.get("parentId"), []).append(element)
        nodes = []
        for element in document["elements"]:
            if (element["kind"] in {"network.device", "network.module"}
                    and "binding" in element["properties"]):
                binding = element["properties"]["binding"]
                scalar_gates = {
                    part["properties"]["binding"]["gate"]: part["properties"]["direction"]
                    for part in gates_by_parent.get(element["id"], ())
                    if "binding" in part.get("properties", {})
                }
                nodes.append(EngineNode(element["id"], binding["nedType"],
                                        binding.get("nedName"),
                                        copy.deepcopy(binding.get("gateSizes", {})),
                                        copy.deepcopy(binding.get("parameters", {})),
                                        "gateSizes" in binding, "parameters" in binding,
                                        scalar_gates,
                                        element.get("parentId") if (
                                            element.get("parentId") is not None
                                            and elements[element["parentId"]]["kind"] == "network.group"
                                        ) else None,
                                        (binding["nedPosition"]["x"],
                                         binding["nedPosition"]["y"])
                                        if "nedPosition" in binding else None,
                                        binding.get("modelContract"),
                                        source_hashes.get(binding["nedType"])
                                        if binding.get("modelContract") else None))
        groups = tuple(
            EngineGroup(
                item["id"], item.get("parentId"), {
                    part["properties"]["binding"]["gate"]: part["properties"]["direction"]
                    for part in gates_by_parent.get(item["id"], ())
                }, {
                    part["properties"]["binding"]["gate"]:
                        part["properties"]["binding"]["mediaKind"]
                    for part in gates_by_parent.get(item["id"], ())
                    if part["properties"]["direction"] == "inout"
                },
            )
            for item in document["elements"] if item["kind"] == "network.group"
        )
        connections = []
        for relation in document["relations"]:
            if relation["kind"] not in {"network.physical-link", "network.directed-connection"}:
                continue
            directed = relation["kind"] == "network.directed-connection"
            def endpoint(port_id: str) -> EngineEndpoint:
                port = elements[port_id]
                binding = port["properties"]["binding"]
                # Physical interfaces use indexed vectors; generated boundaries use scalars.
                return EngineEndpoint(port["parentId"], binding["gate"],
                                      binding.get("index"))
            props = relation["properties"]
            connections.append(EngineConnection(
                relation["id"], endpoint(relation["sourceId"]), endpoint(relation["targetId"]),
                props.get("channelType"), copy.deepcopy(props.get("channelParameters", {})),
                relation.get("sourceIdentity", {}).get("id"),
                "channelParameters" in props,
                "directed" if directed else "bidirectional",
                props.get("scopeGroupId"), "scopeGroupId" in props,
                props.get("channelModelContract"),
                source_hashes.get(props.get("channelType"))
                if props.get("channelModelContract") else None,
            ))
        return cls(
            document["id"], document["revision"], document["simulation"]["seed"],
            document["simulation"]["simTimeLimit"], tuple(nodes), tuple(connections),
            tuple(EngineSetting.from_legacy(s) for s in document["inetOverrides"]["settings"]),
            copy.deepcopy(document.get("provenance")),
            "legacy-ordered-v1" if document.get("migrationMetadata") else "canonical-v3",
            groups,
            (EngineNativeRoot(
                document["simulation"]["nativeRoot"]["nedType"],
                document["simulation"]["nativeRoot"]["modelContract"],
                source_hashes.get(document["simulation"]["nativeRoot"]["nedType"]),
                copy.deepcopy(document["simulation"]["nativeRoot"].get("parameters", {})),
            ) if "nativeRoot" in document["simulation"] else None),
        )

    def resolved_ned_names(self) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
        """Return deterministic local names, group names and root-relative paths."""
        local_names = {
            node.identity: node.ned_name or (
                "m_" + hashlib.sha256(node.identity.encode("utf-8")).hexdigest()[:12])
            for node in self.nodes
        }
        group_names = {
            group.identity: "g_" + hashlib.sha256(
                group.identity.encode("utf-8")).hexdigest()[:12]
            for group in self.groups
        }
        parents = {group.identity: group.parent_group for group in self.groups}

        # Cache each compound path once instead of rebuilding its entire
        # ancestor chain for each of its nodes. Detect cycles and missing
        # source parents instead of silently flattening their topology.
        from .domain import DocumentError
        group_paths: dict[str | None, str] = {None: ""}

        def group_path(identity: str | None) -> str:
            if identity in group_paths:
                return group_paths[identity]
            stack: list[str] = []
            active: set[str] = set()
            cursor = identity
            while cursor not in group_paths:
                if cursor not in parents:
                    raise DocumentError("MISSING_REFERENCE",
                                        "compound group has an unknown ancestor")
                if cursor in active:
                    raise DocumentError("CYCLIC_PARENT",
                                        "compound module hierarchy is cyclic")
                active.add(cursor)
                stack.append(cursor)
                cursor = parents[cursor]
            path = group_paths[cursor]
            for group_id in reversed(stack):
                path = (path + "." if path else "") + group_names[group_id]
                group_paths[group_id] = path
            return group_paths[identity]

        paths = {
            node.identity: (
                (group_path(node.parent_group) + ".") if node.parent_group is not None
                else ""
            ) + local_names[node.identity]
            for node in self.nodes
        }
        return local_names, group_names, paths

    def stable_fingerprint(self) -> dict[str, Any]:
        """Versioned naming policy; not a legacy document or protocol ingress.

        A migrated v1/v2 document must reproduce the historical ordered digest.
        A natively authored v3 graph uses order-independent canonical sets of
        physical resources and settings, retaining stable IDs and exact values.
        """
        modules = [n.legacy_fingerprint() for n in self.nodes]
        links = [c.legacy_fingerprint() for c in self.connections]
        settings = [s.legacy_fingerprint() for s in self.settings]
        if self.naming_policy == "canonical-v3":
            def canonical(record: dict[str, Any]) -> str:
                return json.dumps(record, sort_keys=True, ensure_ascii=False,
                                  separators=(",", ":"), allow_nan=False)
            modules.sort(key=canonical)
            links.sort(key=canonical)
            settings.sort(key=canonical)
        result: dict[str, Any] = {
            "schemaVersion": 1, "id": self.identity, "revision": self.revision,
            "modules": modules, "links": links, "settings": settings,
            "simTimeLimit": self.time_limit, "seed": self.seed,
        }
        if self.groups:
            # Hierarchy participates in the canonical identity. Existing flat
            # documents preserve their prior NED names and stable digests.
            result["compoundGroups"] = sorted(
                (group.stable_fingerprint() for group in self.groups),
                key=lambda item: (item["id"], item["parentGroup"] or ""),
            )
        if self.naming_policy == "canonical-v3":
            # Domain-separate the new naming hash from legacy ordered hashes.
            result["namingPolicy"] = self.naming_policy
        if self.native_root is not None:
            result["nativeRoot"] = self.native_root.stable_fingerprint()
        if self.provenance is not None:
            result["provenance"] = copy.deepcopy(self.provenance)
        return result


def validate_engine_ir(
    plan: EngineIR,
    inventory: Mapping[str, Any] | None = None,
    *,
    enforce_gate_size_authority: bool = True,
) -> EngineIR:
    """Stable public boundary for the independently maintained IR validator.

    Keep old imports working for legacy clients and v3 projection adapters.
    The canonical EngineIR dataclasses do not own executable validation.
    """
    from .ir_validation import validate_engine_ir as validate
    return validate(
        plan, inventory,
        enforce_gate_size_authority=enforce_gate_size_authority,
    )
