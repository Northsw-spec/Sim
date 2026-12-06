"""Explicit pinned INET physical port/media binding registry.

Device discovery alone does not grant physical-port fidelity. All source
topology objects remain protocol neutral, and execution uses this separately
versioned adapter registry. This module never simulates packets.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .domain import DocumentError

INET_VERSION = "4.7.0"


@dataclass(frozen=True)
class PhysicalPortContract:
    id: str
    inet_version: str
    module_types: frozenset[str]
    gate: str
    media_kind: str
    inet_interface_prefix: str


PHYSICAL_PORTS: tuple[PhysicalPortContract, ...] = (
    PhysicalPortContract(
        id="inet-4.7.0-ethernet-ethg-v1", inet_version=INET_VERSION,
        module_types=frozenset({
            "inet.node.inet.StandardHost",
            "inet.node.inet.Router",
            "inet.node.ospfv2.OspfRouter",
            "inet.node.ethernet.EthernetSwitch",
        }),
        gate="ethg", media_kind="network.ethernet",
        inet_interface_prefix="eth",
    ),
)


def resolve_port(
    owner_type: str, gate: str, medium: str,
    inventory: Mapping[str, Any],
    *, contracts: Sequence[PhysicalPortContract] = PHYSICAL_PORTS,
) -> PhysicalPortContract:
    """Return one exact physical adapter, never a guessed INET gate mapping."""
    seen: set[tuple[str, str, str]] = set()
    for contract in contracts:
        for module in contract.module_types:
            key = (module, contract.gate, contract.media_kind)
            if key in seen:
                raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING",
                                    "physical port gate/media is owned by multiple adapters")
            seen.add(key)
    matches = [
        c for c in contracts
        if owner_type in c.module_types and gate == c.gate
        and medium == c.media_kind
    ]
    if len(matches) != 1:
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "no verified physical INET port adapter for "
            + owner_type + " " + gate + " " + medium,
        )
    contract = matches[0]
    if inventory.get("inet", {}).get("version") != contract.inet_version:
        raise DocumentError("UNSUPPORTED_BINDING", "physical port binding requires pinned INET")
    return contract


def validate_physical_execution(
    document: Mapping[str, Any], inventory: Mapping[str, Any],
    *, contracts: Sequence[PhysicalPortContract] = PHYSICAL_PORTS,
) -> None:
    """Prove every executable port and connection has one explicit media mapping."""
    elements = {item["id"]: item for item in document["elements"]}
    media: dict[str, str] = {}
    for item in document["elements"]:
        if item["kind"] != "network.interface":
            continue
        props = item["properties"]
        binding = props.get("binding")
        if not isinstance(binding, dict) or props.get("adminState") != "up":
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "interface lacks an active explicit physical INET binding")
        parent = elements[item["parentId"]]
        parent_binding = parent["properties"].get("binding")
        if not isinstance(parent_binding, dict):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "physical port parent has no declared NED model")
        resolve_port(
            parent_binding["nedType"], binding["gate"], props["mediaKind"],
            inventory, contracts=contracts,
        )
        media[item["id"]] = props["mediaKind"]
    for relation in document["relations"]:
        if relation["kind"] != "network.physical-link":
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "graph relation has no physical INET adapter")
        source = media.get(relation["sourceId"])
        target = media.get(relation["targetId"])
        if source is None or target is None or source != target:
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "physical link ends have different or unbound media families",
            )
