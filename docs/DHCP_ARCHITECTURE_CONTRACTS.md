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
