# DHCP-ready source architecture (not an executable DHCP engine)

Status: NOT_SEMANTICALLY_BOUND. No simulated DHCP Discover/Offer/Request/Ack,
leases, renewal, rebinding, relay or native DHCP packet engine is claimed.

## Boundaries

The protocol-neutral v3 graph stores versioned source facts. Its separate
GraphBindingContract registry owns executable INET effects. The new
sim/source_semantic_contracts.py introduces a different non-executable
versioned validation registry. The central graph validator delegates
cross-fact source checking to it without adding DHCP-specific conditionals.
Validators get isolated input copies, may not mutate them or return engine
effects.

Historic network.service.dhcp-server@1 and dhcp-client@1 arbitrary-data
facts remain unchanged, preservable and NOT runnable.

New source-only DHCPv4 @2 facts require a network.device owner and exactly
one same-owner network.interface reference. A server defines canonical IPv4
subnet, poolStart, poolEnd, strictly positive leaseTime, optional router
and bounded dnsServers. The DHCP client fact declares an interface but NO
assigned IP address: its address authority remains dhcp-unresolved.

sim/dhcp_source_contracts.py builds an immutable source plan distinguishing
static declarations from dynamic unresolved intent. It blocks network or
broadcast pool endpoints, inverted or out-of-subnet ranges, routers inside
the allocation pool, nonpositive leases, duplicate server/client ownership
of one interface, duplicated DNS options and simultaneously static/DHCP
address authority on one interface.

The planner does not guess Layer-2 adjacency or that matching subnet
strings imply conflicting servers. VLANs, bridges, routing and DHCP relay
require separate explicit execution evidence.

A source-valid @2 DHCP document still cannot compile for INET. The
existing engine adapter planner rejects both kinds as NOT_SEMANTICALLY_BOUND.
Source validity is not a simulated network protocol.

## Engineering still required for genuine DHCP execution

1. Inspect and pin OMNeT++ 6.4.0 / INET 4.7.0 DHCP client/server NED
   signatures, parameters, hosts and initialization behavior.
2. Resolve dynamic lease authority with Ipv4NetworkConfigurator manual
   IPv4 assignment without inventing a static address on DHCP clients.
3. Build a dedicated source-owned GraphBindingContract with independent
   source oracles and exact verified module, host-app and INI effects.
4. Execute and replay authentic DORA packets, negative no-offer and
   wrong-subnet cases, pool exhaustion, expiry, renewal and rebinding;
   archive native protocol event and lease evidence.
5. Separately prove DHCP composition with VLAN, relay, DNS, IPv4 routing
   and multiple interfaces before enabling these combinations.

This phase improves the source architecture and explicit proof boundaries,
not the number of executable network protocols.

## Reviewed pinned INET DHCP mapping (research only)

The separate read-only `sim/dhcp_native_preflight.py` and
`tools/inspect_v3_dhcp_native.py` now inspect validated v3 source
against the exact INET 4.7.0 commit
`dfe270b21f38856874e3ba50ef964bd557e4bb99`, including
the reviewed source SHA-256 identity of both DHCP NED declarations.
The inventory labels them `DISCOVERED_UPSTREAM`, with no product binding.

### Mathematical native pool candidate

Actual DhcpServer.cc (pinned revision) calculates:

    ipAddressStart = (interfaceIPv4 & netmask) + numReservedAddresses
    for i in [0, maxNumClients): poolAddress = ipAddressStart + i

A source pool 192.0.2.100–192.0.2.199 within 192.0.2.0/24 therefore
corresponds algebraically to `numReservedAddresses=100` and
`maxNumClients=100`. `leaseTime` is integer seconds in NED and
must be exactly representable in that form (1.5h = 5400s; 0.5s is
not representable). No parameter is emitted into executable INI.

### Explicit compatibility blockers

The preflight flags missing/mismatched server interface addresses,
servers on NED devices whose DHCP+UDP application composition has not
been reviewed, unresolved graph-interface-to-INET-interface naming,
out-of-subnet/server-inside-pool conflicts, unrepresentable lease
durations and unimplemented DNS-option mapping. The NED server has
no documented `dnsServers` setting.

**Important upstream limitation:** in pinned `DhcpServer.cc`,
`getAvailableLease()` directly creates an entry for a client-requested
address without an explicit membership check against the configured
allocation interval in that branch. This is a source-observed issue;
its practical packet behavior must be established by a native
negative test. The preflight always blocks executable admission.

**Dynamic configurator ownership:** pinned
`Ipv4NetworkConfigurator.cc` only runs `configureInterface()` for
interfaces whose `InterfaceInfo.configure` flag is true.
An XML interface rule without an address constraint can set
that flag false. This suggests a way to leave DHCP clients
unaddressed while applying manually specified server addresses.
It is **not yet a tested DHCP startup/lease solution**.

The preflight also refuses to treat the presence of real DHCP
NED declarations, a syntactically valid source fact or a mathematical
pool mapping as executable protocol support. `GraphBindingContract`
ownership, native DORA traces and negative tests remain required.

References at pinned INET source revision:
- https://github.com/inet-framework/inet/blob/dfe270b21f38856874e3ba50ef964bd557e4bb99/src/inet/applications/dhcp/DhcpServer.cc
- https://github.com/inet-framework/inet/blob/dfe270b21f38856874e3ba50ef964bd557e4bb99/src/inet/applications/dhcp/DhcpClient.cc
- https://github.com/inet-framework/inet/blob/dfe270b21f38856874e3ba50ef964bd557e4bb99/src/inet/networklayer/configurator/ipv4/Ipv4NetworkConfigurator.cc

### Invoking the non-executable diagnostic

    python3 tools/inspect_v3_dhcp_native.py network-v3.json

This command only reports source candidate mapping and blockers.
Exit status 0 denotes that the *diagnostic* ran, never that DHCP
works or is supported by the product.
