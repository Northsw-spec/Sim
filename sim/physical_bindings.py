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
    # None preserves the existing unrestricted Ethernet channel contract.
    # A specific media adapter may only use independently verified channels.
    channel_types: frozenset[str] | None = None
    required_channel_parameters: tuple[tuple[str, str], ...] = ()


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
    PhysicalPortContract(
        id="inet-4.7.0-ppp-pppg-v1", inet_version=INET_VERSION,
        module_types=frozenset({
            "inet.node.inet.StandardHost",
            "inet.node.inet.Router",
            "inet.node.ospfv2.OspfRouter",
        }),
        gate="pppg", media_kind="network.ppp",
        inet_interface_prefix="ppp",
        channel_types=frozenset({"inet.common.Cable"}),
        required_channel_parameters=(
            ("datarate", "quantity"),
            ("delay", "duration"),
        ),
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
    resolved_ports: dict[str, PhysicalPortContract] = {}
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
        resolved_ports[item["id"]] = resolve_port(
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
        # Different physical adapters can require specific, independently
        # reviewed channels and source-provided parameters. Never synthesize
        # PPP speed/delay from a plausible network convention or a NED default.
        props = relation["properties"]
        values = props.get("channelParameters", {})
        if not isinstance(values, Mapping):
            raise DocumentError("INVALID_PARAMETER", "channel parameters must be an object")
        for port_id in (relation["sourceId"], relation["targetId"]):
            contract = resolved_ports[port_id]
            if contract.channel_types is not None and props.get("channelType") not in contract.channel_types:
                raise DocumentError(
                    "NOT_SEMANTICALLY_BOUND",
                    contract.id + " requires an explicitly verified INET channel type",
                )
            for field, typed_kind in contract.required_channel_parameters:
                value = values.get(field)
                if (not isinstance(value, Mapping) or set(value) != {"type", "value"}
                        or value.get("type") != typed_kind):
                    raise DocumentError(
                        "NOT_SEMANTICALLY_BOUND",
                        contract.id + " requires explicit " + typed_kind + " channel parameter " + field,
                    )
