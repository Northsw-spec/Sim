"""Research-only, pinned INET DHCPv4 source/NED compatibility preflight.

The target engine code determines allocation by:
  ipAddressStart = (serverInterfaceAddress & subnetMask) + numReservedAddresses;
  for i in range(maxNumClients): candidate = ipAddressStart + i

A source document with an arbitrary DHCP pool can be stored, but only
this exact continuous range admits a *candidate* translation. The upstream
DhcpServer's explicitly requested-IP path has no pool-bound check; the
result MUST NOT authorize native execution. Real DHCP DORA, dynamic
configurator ownership, host apps and negative tests remain mandatory.
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
import ipaddress
import re
from typing import Any, Mapping

from .dhcp_source_contracts import SERVER, CLIENT, STATIC, plan_dhcp_source
from .domain import DocumentError, validate_document
from .physical_bindings import resolve_port

PINNED_INET_COMMIT = "dfe270b21f38856874e3ba50ef964bd557e4bb99"
PINNED_INET_VERSION = "4.7.0"
REVIEWED_NED_SOURCES = {
    "inet.applications.dhcp.DhcpClient": (
        "src/inet/applications/dhcp/DhcpClient.ned",
        "f7fd491f72a594dabf32f0c02bf515a9743373565277ccc2b957f2fbaa8b06e7",
    ),
    "inet.applications.dhcp.DhcpServer": (
        "src/inet/applications/dhcp/DhcpServer.ned",
        "5e82c701ddf92a5bc46d252966a7db271309263dfb2695cf53e6c062ccd02d0d",
    ),
}
LEASE = re.compile(r"(0|[1-9][0-9]*)(?:\.([0-9]+))?(ns|us|ms|s|min|h)\Z")
UNITS = {
    "ns": Decimal("0.000000001"), "us": Decimal("0.000001"),
    "ms": Decimal("0.001"), "s": Decimal(1),
    "min": Decimal(60), "h": Decimal(3600),
}
INT_MAX = 2**31 - 1
SUITABLE_RESEARCH_HOST = "inet.node.inet.StandardHost"


@dataclass(frozen=True)
class DhcpServerCandidate:
    fact_id: str
    device_id: str
    interface_id: str
    source_pool: str
    native_parameter_candidate: tuple[tuple[str, Any], ...]
    inet_interface_candidate: str | None
    blockers: tuple[str, ...]


@dataclass(frozen=True)
class DhcpClientCandidate:
    fact_id: str
    device_id: str
    interface_id: str
    inet_interface_candidate: str | None
    blockers: tuple[str, ...]


@dataclass(frozen=True)
class DhcpNativePreflight:
    """Never promotes discovered upstream NED types into product bindings."""
    source_commit: str
    server_candidates: tuple[DhcpServerCandidate, ...]
    client_candidates: tuple[DhcpClientCandidate, ...]
    global_blockers: tuple[str, ...]
    runtime_status: str = "NOT_SEMANTICALLY_BOUND"
    engine_execution_enabled: bool = False


def _seconds(value: str) -> int | None:
    match = LEASE.fullmatch(value)
    if match is None:
        return None
    numeric = value[:-len(match.group(3))]
    seconds = Decimal(numeric) * UNITS[match.group(3)]
    if not seconds.is_finite() or seconds != int(seconds):
        return None
    if not 1 <= int(seconds) <= INT_MAX:
        return None
    return int(seconds)


def _pinned_source_blockers(inventory: Mapping[str, Any]) -> tuple[str, ...]:
    inet = inventory.get("inet")
    if (not isinstance(inet, Mapping)
            or inet.get("version") != PINNED_INET_VERSION
            or inet.get("sourceCommit") != PINNED_INET_COMMIT):
        return ("UNREVIEWED_INET_SOURCE_REVISION",)
    declarations = inventory.get("declarations")
    if not isinstance(declarations, list):
        return ("MISSING_PINNED_DHCP_NED_DECLARATIONS",)
    for name, (path, digest) in REVIEWED_NED_SOURCES.items():
        matches = [item for item in declarations
                   if isinstance(item, Mapping) and item.get("type") == name]
        if (len(matches) != 1
                or matches[0].get("kind") != "simple"
                or matches[0].get("source") != path
                or matches[0].get("sourceSha256") != digest
                or matches[0].get("productBinding") is not None):
            return ("MISSING_OR_UNREVIEWED_DHCP_NED",)
    return ()



def _source_interface_candidate(
    node: Mapping[str, Any],
    interface: Mapping[str, Any],
    inventory: Mapping[str, Any],
) -> tuple[str | None, tuple[str, ...]]:
    """Read-only source-to-INET port name: exact pinned StandardHost ethg[index].

    Graph port IDs such as host-b-eth0 are NOT INET network interface names.
    Use the same reviewed physical port contract as the IPv4 source adapter,
    and separately check that the node actually declared this gate index.
    DHCP application binding/lease ownership is not implied by this mapping.
    """
    if _pinned_source_blockers(inventory):
        return None, ("DHCP_INTERFACE_ID_TO_INET_NAME_NOT_PROVEN",)
    binding = node.get("properties", {}).get("binding")
    props = interface.get("properties", {})
    port = props.get("binding")
    if (not isinstance(binding, Mapping)
            or binding.get("nedType") != SUITABLE_RESEARCH_HOST):
        return None, ("NODE_DHCP_UDP_APPLICATION_INTERFACE_NOT_REVIEWED",
                      "DHCP_INTERFACE_ID_TO_INET_NAME_NOT_PROVEN")
    if props.get("mediaKind") != "network.ethernet":
        return None, ("DHCP_INTERFACE_MEDIA_NOT_NATIVE_PROVEN",
                      "DHCP_INTERFACE_ID_TO_INET_NAME_NOT_PROVEN")
    if not isinstance(port, Mapping):
        return None, ("DHCP_INTERFACE_ID_TO_INET_NAME_NOT_PROVEN",)
    gate, index = port.get("gate"), port.get("index")
    sizes = binding.get("gateSizes")
    if (gate != "ethg" or type(index) is not int or index < 0
            or not isinstance(sizes, Mapping)
            or type(sizes.get(gate)) is not int
            or index >= sizes[gate]):
        return None, ("DHCP_INTERFACE_ID_TO_INET_NAME_NOT_PROVEN",)
    try:
        contract = resolve_port(
            SUITABLE_RESEARCH_HOST, gate, props["mediaKind"], inventory,
        )
    except DocumentError:
        return None, ("DHCP_INTERFACE_ID_TO_INET_NAME_NOT_PROVEN",)
    return contract.inet_interface_prefix + str(index), ()


def inspect_dhcp_native_compatibility(
    document: Mapping[str, Any], inventory: Mapping[str, Any],
) -> DhcpNativePreflight:
    """Read-only feasibility diagnostics, NEVER an engine binding contract.

    Document is validated first. Pool translation is only an algebraic
    candidate and is deliberately never emitted as EngineIR/INI/NED. This
    remains so even if no per-server warning were reported.
    """
    doc = validate_document(dict(document), inventory)
    plan = plan_dhcp_source(doc)
    elements = {item["id"]: item for item in doc["elements"]}
    static = {
        intent.interface_id: intent
        for intent in plan.addresses if intent.mode == "static"
    }
    # DhcpServer.cc derives its actual pool *network* from the static
    # interface netmask, not from a source-authored pool CIDR string.
    static_prefix = {
        fact["ownerId"]: fact["data"]["prefixLength"]
        for fact in doc["facts"]
        if fact["kind"] + "@" + str(fact["kindVersion"]) == STATIC
    }
    pool_by_id = {pool.server_id: pool for pool in plan.pools}
    servers: list[DhcpServerCandidate] = []
    clients: list[DhcpClientCandidate] = []
    for fact in sorted(doc["facts"], key=lambda item: item["id"]):
        kind = fact["kind"] + "@" + str(fact["kindVersion"])
        if kind not in {SERVER, CLIENT}:
            continue
        owner = fact["ownerId"]
        node = elements.get(owner)
        node_type = (node.get("properties", {}).get("binding", {}).get("nedType")
                     if node is not None else None)
        port = next(ref["targetId"] for ref in fact["references"]
                    if ref["role"] == "interface")
        interface = elements[port]
        native_interface, port_blockers = _source_interface_candidate(
            node, interface, inventory,
        )
        issues = list(port_blockers)
        if kind == CLIENT:
            # Even StandardHost must be proven to start unaddressed and to
            # install a real lease and routes only after DHCP ACK.
            issues.append("DYNAMIC_CLIENT_IPV4_AUTHORITY_NOT_NATIVE_VERIFIED")
            clients.append(DhcpClientCandidate(
                fact["id"], owner, port, native_interface, tuple(issues),
            ))
            continue
        pool = pool_by_id[fact["id"]]
        subnet = ipaddress.IPv4Network(pool.subnet)
        start = int(ipaddress.IPv4Address(pool.start))
        end = int(ipaddress.IPv4Address(pool.end))
        offset = start - int(subnet.network_address)
        capacity = end - start + 1
        static_ip = static.get(port)
        if static_ip is None:
            issues.append("DHCP_SERVER_INTERFACE_HAS_NO_STATIC_ADDRESS")
        else:
            addr = ipaddress.IPv4Address(static_ip.configured_address)
            if addr not in subnet:
                issues.append("DHCP_SERVER_INTERFACE_OUTSIDE_POOL_SUBNET")
            if static_prefix.get(port) != subnet.prefixlen:
                issues.append("DHCP_SERVER_INTERFACE_NETMASK_DIFFERS_FROM_POOL")
            if start <= int(addr) <= end:
                issues.append("DHCP_SERVER_INTERFACE_ADDRESS_IN_LEASE_POOL")
        lease_seconds = _seconds(pool.lease_time)
        if lease_seconds is None:
            issues.append("LEASE_TIME_NOT_EXACT_NATIVE_INTEGER_SECONDS")
        if not (1 <= offset <= INT_MAX and 1 <= capacity <= INT_MAX):
            issues.append("DHCP_POOL_NOT_REPRESENTABLE_BY_INET_COUNTERS")
        if pool.dns_servers:
            # DhcpServer.ned exposes no parameter for choosing DNS options.
            issues.append("DHCP_DNS_OPTIONS_NOT_MAPPED_TO_PINNED_NED")
        # Confirmed on the exact pinned INET binary using original PCAP
        # bytes on both interfaces and the native client's IPv4 state:
        # upstream offers/ACKs 192.0.2.220 despite pool .100-.199.
        # The isolated research-only PoolGuardDhcpServer fixes this
        # narrow case; production remains blocked, NOT bound.
        issues.append("PINNED_INET_DHCP_SERVER_OUT_OF_POOL_OFFER_NATIVE_PROVEN")
        # Real pinned native run 48627798530 on d05c519f (original PCAP
        # on client/server Ethernet recorders + original client IPv4 state)
        # proved an erroneous second OFFER for an already-leased address,
        # and a forbidden INIT-REBOOT ACK for a different BOOTP chaddr.
        # The isolated research-only server suppresses both responses.
        # The adversary is a second DHCP identity on one physical host;
        # this does NOT prove two hosts bound the same address, renewal
        # protection, owner authentication, or full RFC 2131 correctness.
        issues.append("PINNED_INET_DHCP_SERVER_OCCUPIED_ADDRESS_OFFER_NATIVE_PROVEN")
        issues.append("PINNED_INET_DHCP_SERVER_CROSS_MAC_INIT_REBOOT_ACK_NATIVE_PROVEN")
        # Real pinned-native run 48672476533, source 448afbe2: the
        # separate nonzero-ciaddr renew/rebind-shaped branch ACKs a
        # request from a different declared BOOTP identity, while the
        # isolated research guard suppresses it. Actual T1/T2 progress,
        # distinct physical hosts and identity authentication unproven.
        issues.append("PINNED_INET_DHCP_SERVER_CROSS_MAC_CIADDR_ACK_NATIVE_PROVEN")
        # A stronger real three-link EthernetSwitch experiment proved the
        # first and second physically distinct INET StandardHost interfaces
        # simultaneously hold .100 with the pinned upstream server;
        # the research guard leaves the second host unaddressed. Native
        # two-host DHCP step PASS on 48674919611 / c4ed5ec7.
        # This is an upstream defect blocker, not product authorization.
        issues.append("PINNED_INET_DHCP_SERVER_TWO_PHYSICAL_HOST_DUPLICATE_IPV4_NATIVE_PROVEN")
        # Pinned native run 48680563779 / source 41bbf291: the REAL
        # owner expired and unbound at t=30s, while the upstream server
        # refused to reuse its one already-expired pool slot at t=31s.
        # Isolated research guard DID allocate the freed .100; independent
        # original-PCAP, native-interface SCA and source replay both passed.
        # Still NOT a T1/T2 renewal, real DHCP release or product adapter.
        issues.append("PINNED_INET_DHCP_SERVER_EXPIRED_LEASE_NOT_REALLOCATED_NATIVE_PROVEN")
        # Native run 48686662291 / source ea3ae630: INET's original
        # unmodified DhcpClient actually renews by T1 unicast near 15s
        # and receives real ACK from upstream server. When a separate
        # research-only server intentionally drops renewal/rebinding
        # requests, the client transmits T2 broadcast near 26s.
        # Both original PCAP/SCA trials and offline raw replay PASS.
        # This is no proof of successful T2 ACK, every retry/expiry case,
        # standards-wide RFC 2131 or an executable v3 product adapter.
        issues.append("PINNED_INET_DHCP_CLIENT_T1_UNICAST_ACK_AND_T2_BROADCAST_NATIVE_VERIFIED")
        issues.append("DHCP_SERVER_DORA_AND_LEASE_STATE_NOT_NATIVE_VERIFIED")
        candidate = (
            *((("interface", native_interface),) if native_interface is not None else ()),
            ("numReservedAddresses", offset),
            ("maxNumClients", capacity),
            ("leaseTime", lease_seconds),
            ("gateway", pool.router),
        )
        servers.append(DhcpServerCandidate(
            fact["id"], owner, port,
            pool.subnet + ":" + pool.start + "-" + pool.end,
            candidate, native_interface, tuple(issues),
        ))

    global_blockers = list(_pinned_source_blockers(inventory))
    global_blockers.extend((
        "DHCP_GRAPH_ENGINE_ADAPTER_NOT_REGISTERED",
        # Original pinned native PCAPs and DhcpClient.cc agree that
        # sendRequest() regenerates xid, violating RFC 2131 SELECTING.
        # This is a standards-compatibility blocker, not just missing tests.
        "PINNED_INET_DHCP_CLIENT_XID_NOT_RFC2131_CONTINUOUS",
        "IPV4_CONFIGURATOR_DYNAMIC_EXCLUSION_NOT_NATIVE_PROVEN",
        "DHCP_PACKET_AND_STATE_EVIDENCE_NOT_REPLAYED",
    ))
    if not servers and not clients:
        global_blockers.append("NO_TYPED_DHCP_V2_SOURCE_FACTS")
    return DhcpNativePreflight(
        PINNED_INET_COMMIT,
        tuple(servers), tuple(clients),
        tuple(global_blockers),
    )
