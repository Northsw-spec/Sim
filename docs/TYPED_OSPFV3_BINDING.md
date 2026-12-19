# INET 4.7.0 OSPFv3 adapter contract

**Status:** Implemented in PR #7 as a bounded product adapter. Native behavior remains unverified until the updated exact PR head passes the pinned OMNeT++/INET workflow and independent evidence replay.

## Versioned facts

| Fact kind | Owner | Fields |
|---|---|---|
| `network.routing.ospfv3.instance@1` | `network.device` | Process ID and unique router ID |
| `network.routing.ospfv3.interface@1` | `network.interface` | Area ID, broadcast network type, router priority, and cost |

The adapter is pinned to INET 4.7.0 and activates for `inet.node.ospfv3.Ospfv3Router`. Its configuration stays in `sim/inet_ospfv3_binding.py`, registered through the generic graph-binding contract. The protocol-neutral planner, compiler core, and renderer have no OSPFv3-specific branch.

## Supported profile

The current profile requires exactly two OSPFv3 routers, two standard hosts, and one IPv6 network configurator. Each router has two enabled Ethernet interfaces and each host has one. The physical graph is a three-link line with one host at each end and a direct router-to-router transit link.

Each interface must have one explicit unicast IPv6 address in a unique, shared /64 for that link. Each host must have one default route through its adjacent router. Each router has one process fact and an interface fact for both interfaces. Router IDs must be unique. Router interface policy uses broadcast mode, router priority 0–255 and cost 1–65,535. Configuration is emitted as version-specific OSPFv3 process and interface XML, with computed OSPF checksums.

The adapter rejects unsupported router counts and topologies, missing interface policy, duplicate router IDs, router-owned static routes, competing routing facts, IPv4 facts, and IPv6 features outside the static-address/default-route profile. OSPFv2 and other protocol behavior remain separate adapters.

## Required native proof

The pinned-engine workflow runs a positive route case and a negative area-mismatch control. The evidence verifier checks hash-bound native captures, Ethernet FCS, OSPFv3 IPv6 pseudo-header checksums, Hello headers and neighbor identities, and a structurally valid Link State Update containing bounded LSAs on the transit link, and matching ICMPv6 echo packets crossing both routers in each direction with the expected hop-limit changes. The negative control requires no transit adjacency and no echo reply. These checks are acceptance requirements. Source tests and generated configuration alone do not establish native support.

This profile does not claim general OSPFv3 or RFC conformance, arbitrary areas or topologies, redistribution, route policy, authentication, graceful restart, multi-area operation, or broader IPv6 routing.
