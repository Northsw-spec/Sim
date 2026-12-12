"""DHCPv4 source-only address authority; no native DHCP protocol execution.

Historic @1 service facts remain arbitrary-data and unbound. Strictly typed
@2 facts represent intent, not leases. A future adapter must prove INET
client/server address ownership, DORA, renewal and negative traffic.
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
import ipaddress
import re
from typing import Any, Mapping

from .domain import DocumentError

SERVER = "network.service.dhcp-server@2"
CLIENT = "network.service.dhcp-client@2"
STATIC = "network.ipv4.address@1"
SOURCE_KINDS = frozenset({SERVER, CLIENT})
DURATION = re.compile(r"(0|[1-9][0-9]*)(?:\.([0-9]+))?(ns|us|ms|s|min|h)\Z")


@dataclass(frozen=True)
class AddressIntent:
    interface_id: str
    fact_id: str
    mode: str
    configured_address: str | None


@dataclass(frozen=True)
class ServerPool:
    server_id: str
    interface_id: str
    subnet: str
    start: str
    end: str
    lease_time: str
    router: str | None
    dns_servers: tuple[str, ...]


@dataclass(frozen=True)
class DhcpSourcePlan:
    addresses: tuple[AddressIntent, ...]
    pools: tuple[ServerPool, ...]
    runtime_status: str = "NOT_SEMANTICALLY_BOUND"


def _key(fact: Mapping[str, Any]) -> str:
    return fact["kind"] + "@" + str(fact["kindVersion"])


def _interface(fact: Mapping[str, Any]) -> str:
    roles = [r["targetId"] for r in fact["references"] if r["role"] == "interface"]
    if len(roles) != 1:
        raise DocumentError("INVALID_DHCP_SOURCE",
                            "DHCPv4 @2 fact needs exactly one owned interface")
    return roles[0]


def _server(fact: Mapping[str, Any], interface: str) -> ServerPool:
    data = fact["data"]
    try:
        subnet = ipaddress.IPv4Network(data["subnet"], strict=True)
        start = ipaddress.IPv4Address(data["poolStart"])
        end = ipaddress.IPv4Address(data["poolEnd"])
        lease = data["leaseTime"]
        match = DURATION.fullmatch(lease)
        if match is None or Decimal(lease[:-len(match.group(3))]) <= 0:
            raise ValueError("nonpositive DHCP lease")
    except (ValueError, KeyError) as error:
        raise DocumentError("INVALID_DHCP_SOURCE",
                            "DHCP server requires valid pool and positive lease") from error
    lo = int(subnet.network_address)
    hi = int(subnet.broadcast_address)
    if subnet.prefixlen > 30 or not lo < int(start) <= int(end) < hi:
        raise DocumentError("INVALID_DHCP_POOL",
                            "DHCP pool requires ordered host endpoints inside subnet")
    router = data.get("router")
    if router is not None:
        gateway = int(ipaddress.IPv4Address(router))
        if not lo < gateway < hi or int(start) <= gateway <= int(end):
            raise DocumentError("INVALID_DHCP_POOL",
                                "DHCP gateway must be an unleased host in the subnet")
    dns = tuple(data.get("dnsServers", ()))
    if len(set(dns)) != len(dns):
        raise DocumentError("INVALID_DHCP_POOL", "duplicate DNS server option")
    return ServerPool(fact["id"], interface, str(subnet), str(start),
                      str(end), lease, router, dns)


def plan_dhcp_source(document: Mapping[str, Any]) -> DhcpSourcePlan:
    """Read an already schema-validated v3 graph; never invent leased IPv4s.

    Do not infer L2 adjacency, routing or relay from matching subnets.
    A DHCP server may separately have a static IP on its own interface;
    a DHCP client may not have a simultaneous static IP on that interface.
    """
    static: dict[str, AddressIntent] = {}
    clients: dict[str, AddressIntent] = {}
    servers: dict[str, ServerPool] = {}
    for fact in document["facts"]:
        kind = _key(fact)
        if kind == STATIC:
            port = fact["ownerId"]
            if port in static:
                raise DocumentError("DUPLICATE_ADDRESS_AUTHORITY",
                                    "two primary static addresses own one interface")
            static[port] = AddressIntent(port, fact["id"], "static", fact["data"]["address"])
        elif kind == CLIENT:
            port = _interface(fact)
            if port in clients:
                raise DocumentError("DUPLICATE_ADDRESS_AUTHORITY",
                                    "two DHCPv4 clients own one interface")
            clients[port] = AddressIntent(port, fact["id"], "dhcp-unresolved", None)
        elif kind == SERVER:
            port = _interface(fact)
            if port in servers:
                raise DocumentError("DUPLICATE_DHCP_SERVER",
                                    "two DHCPv4 server pools own one interface")
            servers[port] = _server(fact, port)

    conflict = sorted(static.keys() & clients.keys())
    if conflict:
        raise DocumentError("CONFLICTING_ADDRESS_AUTHORITY",
                            "static IPv4 and DHCPv4 client both own " + conflict[0])

    return DhcpSourcePlan(
        addresses=tuple(sorted((*static.values(), *clients.values()),
                               key=lambda item: (item.interface_id, item.mode))),
        pools=tuple(servers[port] for port in sorted(servers)),
    )
