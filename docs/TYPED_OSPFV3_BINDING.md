# INET 4.7.0 OSPFv3 adapter contract

**Status:** Implemented as a bounded product adapter in PR #7. The positive route case and area-mismatch control, including independent raw-PCAP replay, passed on exact PR HEAD `98b3715fb492e1d821c255b5c7bcf21248a9c547` in [pinned OMNeT++/INET run 50515315056](https://github.com/Northsw-spec/Sim/actions/runs/50515315056). This evidence is tied to that SHA. Any later revision requires its own exact-head checks before its status is reported.

## Versioned facts

| Fact kind | Owner | Fields |
|---|---|---|
| `network.routing.ospfv3.instance@1` | `network.device` | Process ID and unique router ID |
| `network.routing.ospfv3.interface@1` | `network.interface` | Area ID, broadcast network type, router priority, cost, Hello Interval, and Dead Interval in seconds |

The adapter is pinned to INET 4.7.0 and activates for `inet.node.ospfv3.Ospfv3Router`. Its configuration stays in `sim/inet_ospfv3_binding.py`, registered through the generic graph-binding contract. The protocol-neutral planner, compiler core, and renderer have no OSPFv3-specific branch.

## Supported profile

The current profile requires exactly two OSPFv3 routers, two standard hosts, and one IPv6 network configurator. Each router has two enabled Ethernet interfaces and each host has one. The physical graph is a three-link line with one host at each end and a direct router-to-router transit link.

Each interface must have one explicit unicast IPv6 address in a unique, shared /64 for that link. Each host must have one default route through its adjacent router. Each router has one process fact and an interface fact for both interfaces. Router IDs must be unique. Router interface policy uses broadcast mode, router priority 0–255, cost 1–65,535, a Hello Interval of 1–32,767 seconds, and a larger Dead Interval no greater than 32,767 seconds. The two router-facing interfaces must have matching timer values. There are no implicit timer values in this fact contract. Configuration is emitted as version-specific OSPFv3 process and interface XML, with computed OSPF checksums.

The bounded native fixture uses 1-second Hello and 4-second Dead Intervals so broadcast DR election and route convergence complete within the 24-second simulation. The exact values are checked in captured native Hello packets.

The adapter rejects unsupported router counts and topologies, missing interface policy, duplicate router IDs, router-owned static routes, competing routing facts, IPv4 facts, and IPv6 features outside the static-address/default-route profile. OSPFv2 and other protocol behavior remain separate adapters.

## Required native proof

The pinned-engine workflow runs a positive route case and a negative area-mismatch control. The evidence verifier checks hash-bound native captures, Ethernet FCS, OSPFv3 IPv6 pseudo-header checksums, Hello headers, router identities, areas, priorities and timers, plus a structurally valid Link State Update containing bounded LSAs on the transit link. It also checks matching ICMPv6 echo packets crossing both routers in each direction with the expected hop-limit changes. The negative control requires no transit adjacency and no echo reply. These checks are acceptance requirements. Source tests and generated configuration alone do not establish native support.

This profile does not claim general OSPFv3 or RFC conformance, arbitrary areas or topologies, redistribution, route policy, authentication, graceful restart, multi-area operation, or broader IPv6 routing.

## Pinned upstream references

- [INET 4.7.0 OSPFv3 splitter parameters](https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/routing/ospfv3/Ospfv3Splitter.ned) declare separate process and interface XML inputs.
- [INET 4.7.0 process parser](https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/routing/ospfv3/process/Ospfv3Process.cc) reads `HelloInterval`, `DeadInterval`, `InterfaceCost`, and `RouterPriority` from the interface configuration.
- [INET 4.7.0 interface implementation](https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/routing/ospfv3/interface/Ospfv3Interface.cc) uses the configured Dead Interval as the broadcast wait interval.
- [RFC 5340](https://www.rfc-editor.org/rfc/rfc5340) defines OSPF for IPv6 packet format and protocol behavior.
