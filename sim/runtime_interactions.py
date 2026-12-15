"""Version-pinned, source-controlled restrictions on unsupported adapter combinations.

An independently verified physical event and an independently verified routing
protocol do not imply their combination is faithful. Block known invalid
cross-family execution at the adapter boundary, not in NetworkDocument v3.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .domain import DocumentError
from .engine_ir import EngineIR


@dataclass(frozen=True)
class UnverifiedComposition:
    identity: str
    inet_version: str
    event_kind: str
    endpoint_ned_types: frozenset[str]
    reason: str


COMPOSITION_BLOCKS: tuple[UnverifiedComposition, ...] = (
    UnverifiedComposition(
        identity="inet-4.7.0-ospfv2-physical-reconnect-v1",
        inet_version="4.7.0",
        event_kind="network.fault.link-up@1",
        endpoint_ned_types=frozenset({"inet.node.ospfv2.OspfRouter"}),
        reason=(
            "INET 4.7.0 Ospfv2::receiveSignal does not restart an "
            "INTERFACE_DOWN interface when F_CARRIER returns; real "
            "39s/41s product acceptance runs observed persistent missing routes"
        ),
    ),
)


# SHA-256 of the product INET 4.7.0 library with the OSPF carrier and IPv4
# route-idempotence patches, independently pinned when the native runner opens it.
PRODUCT_INET_LIBRARY_SHA256 = "4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0"


def _verified_ospf_reconnect(document: Mapping[str, Any], link: Mapping[str, Any],
                             node_types: Mapping[str, str], elements: Mapping[str, Any]) -> bool:
    """Limit native recovery to the tested two-sided point-to-point Ethernet profile."""
    ports = (link["sourceId"], link["targetId"])
    if any(node_types.get(elements[port].get("parentId")) != "inet.node.ospfv2.OspfRouter"
           or elements[port]["properties"].get("mediaKind") != "network.ethernet"
           for port in ports):
        return False
    interfaces = [fact for fact in document["facts"]
                  if fact["kind"] == "network.routing.ospfv2.interface"
                  and fact.get("ownerId") in ports]
    return (len(interfaces) == len(ports)
            and {interface["ownerId"] for interface in interfaces} == set(ports)
            and all(interface["kindVersion"] == 1
                    and interface["data"].get("networkType") == "point-to-point"
                    and interface["data"].get("areaId") == "0.0.0.0"
                    for interface in interfaces))


def require_verified_compositions(
    document: Mapping[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
    *, guards: Sequence[UnverifiedComposition] = COMPOSITION_BLOCKS,
) -> None:
    """Refuse only explicitly registered unsafe combinations.

    A source model remains loadable and editable; run/compile fails closed.
    These rules never rewrite topology, route tables, protocol or engine state.
    """
    identities = [rule.identity for rule in guards]
    keys = [(rule.inet_version, rule.event_kind, ned_type)
            for rule in guards for ned_type in rule.endpoint_ned_types]
    if (len(identities) != len(set(identities))
            or len(keys) != len(set(keys))
            or any(not rule.identity or not rule.endpoint_ned_types or not rule.reason
                   for rule in guards)):
        raise DocumentError("INVALID_COMPOSITION_REGISTRY",
                            "duplicate or incomplete runtime interaction guards")

    inet_version = inventory.get("inet", {}).get("version")
    by_kind: dict[str, list[UnverifiedComposition]] = {}
    for rule in guards:
        if rule.inet_version == inet_version:
            by_kind.setdefault(rule.event_kind, []).append(rule)
    if not by_kind:
        return

    node_types = {node.identity: node.ned_type for node in plan.nodes}
    elements = {item["id"]: item for item in document["elements"]}
    links = {item["id"]: item for item in document["relations"]
             if item["kind"] == "network.physical-link"}
    for fact in document["facts"]:
        kind = fact["kind"] + "@" + str(fact["kindVersion"])
        if kind not in by_kind:
            continue
        link = links.get(fact["ownerId"])
        if link is None:
            raise DocumentError("INVALID_FACT_OWNER",
                                "runtime link event references an unbound cable")
        endpoint_nodes = {
            elements[link["sourceId"]].get("parentId"),
            elements[link["targetId"]].get("parentId"),
        }
        for rule in by_kind[kind]:
            if not any(node_types.get(node_id) in rule.endpoint_ned_types
                       for node_id in endpoint_nodes):
                continue
            if (rule.identity == "inet-4.7.0-ospfv2-physical-reconnect-v1"
                    and inventory.get("engineArtifacts", {}).get("inetLibrarySha256")
                    == PRODUCT_INET_LIBRARY_SHA256
                    and _verified_ospf_reconnect(document, link, node_types, elements)):
                continue
            raise DocumentError(
                "UNVERIFIED_PROTOCOL_COMPOSITION",
                rule.identity + ": " + rule.reason,
            )
