"""Protocol-neutral, typed physical engine intermediate representation.

This module contains no protocol semantics and never executes simulation.
The canonical v3 graph is lowered directly into this IR. Older documents are
converted at the compatibility ingress, not used as the compiler's data model.
"""
from __future__ import annotations

import copy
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
        return record


@dataclass(frozen=True)
class EngineEndpoint:
    node_id: str
    gate: str
    index: int

    @classmethod
    def from_legacy(cls, item: Mapping[str, Any]) -> "EngineEndpoint":
        return cls(item["moduleId"], item["gate"], item["index"])

    def legacy_fingerprint(self) -> dict[str, Any]:
        return {"moduleId": self.node_id, "gate": self.gate, "index": self.index}


@dataclass(frozen=True)
class EngineConnection:
    identity: str
    source: EngineEndpoint
    target: EngineEndpoint
    channel_type: str | None
    channel_parameters: Mapping[str, Any]
    legacy_identity: str | None = None
    channel_parameters_present: bool = False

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
        return cls(item["scope"], item["path"], copy.deepcopy(item["value"]),
                   item.get("moduleId"), item.get("pattern"))

    def legacy_fingerprint(self) -> dict[str, Any]:
        item: dict[str, Any] = {"scope": self.scope, "path": self.path, "value": copy.deepcopy(self.value)}
        if self.scope == "module":
            item["moduleId"] = self.module_id
        elif self.scope == "pattern":
            item["pattern"] = self.pattern
        return item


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
        elements = {item["id"]: item for item in document["elements"]}
        nodes = []
        for element in document["elements"]:
            if element["kind"] == "network.device" and "binding" in element["properties"]:
                binding = element["properties"]["binding"]
                nodes.append(EngineNode(element["id"], binding["nedType"],
                                        binding.get("nedName"),
                                        copy.deepcopy(binding.get("gateSizes", {})),
                                        copy.deepcopy(binding.get("parameters", {})),
                                        "gateSizes" in binding, "parameters" in binding))
        connections = []
        for relation in document["relations"]:
            if relation["kind"] != "network.physical-link":
                continue
            def endpoint(port_id: str) -> EngineEndpoint:
                port = elements[port_id]
                binding = port["properties"]["binding"]
                return EngineEndpoint(port["parentId"], binding["gate"], binding["index"])
            props = relation["properties"]
            connections.append(EngineConnection(
                relation["id"], endpoint(relation["sourceId"]), endpoint(relation["targetId"]),
                props.get("channelType"), copy.deepcopy(props.get("channelParameters", {})),
                relation.get("sourceIdentity", {}).get("id"),
                "channelParameters" in props,
            ))
        return cls(
            document["id"], document["revision"], document["simulation"]["seed"],
            document["simulation"]["simTimeLimit"], tuple(nodes), tuple(connections),
            tuple(EngineSetting.from_legacy(s) for s in document["inetOverrides"]["settings"]),
            copy.deepcopy(document.get("provenance")),
        )

    def stable_fingerprint(self) -> dict[str, Any]:
        """Preserve existing generated NED names across the IR transition.

        This is a digest payload, not a legacy document used for validation,
        protocol dispatch or compilation.
        """
        result: dict[str, Any] = {
            "schemaVersion": 1, "id": self.identity, "revision": self.revision,
            "modules": [n.legacy_fingerprint() for n in self.nodes],
            "links": [c.legacy_fingerprint() for c in self.connections],
            "settings": [s.legacy_fingerprint() for s in self.settings],
            "simTimeLimit": self.time_limit, "seed": self.seed,
        }
        if self.provenance is not None:
            result["provenance"] = copy.deepcopy(self.provenance)
        return result
