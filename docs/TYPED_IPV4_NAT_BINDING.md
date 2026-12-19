# INET 4.7.0 IPv4 static UDP address-map contract

**Status:** Implemented as a bounded product adapter in PR #7. The behavior counts as verified only when its required native cases pass on the exact PR revision and the archived packet bytes pass independent replay. Check the live [PR #7 status](https://github.com/Northsw-spec/Sim/pull/7) for the applicable revision.

## Versioned source fact

`network.nat.ipv4.static-map@1` is owned by one INET `Router`. Its only data field is `protocol`, which must be `udp`. Three explicit references identify one inside `StandardHost`, the Router's inside interface, and its distinct outside interface. IPv4 addresses and prefixes come from existing `network.ipv4.address@1` facts. The adapter does not generate an address, port, interface, link, or route.

## Supported profile

The profile accepts one mapping per document. The inside host must have exactly one enabled Ethernet interface. It must connect directly to the Router's explicitly selected inside Ethernet interface, and both endpoints must have addresses in the same explicit host-capable IPv4 subnet. The Router's outside interface must have a different explicit subnet. Network and broadcast addresses are rejected as endpoint addresses. Router type, interface gates, source link and INET NAT-table declaration are checked against the pinned INET 4.7.0 inventory and compiled `EngineIR`.

The adapter owns only `ipv4.natTable.config` on the selected Router. It emits two INET 4.7.0 entries. The prerouting rule changes the destination address of matching UDP packets addressed to the Router's outside IPv4 address to the inside host's address. The postrouting rule changes the source address of matching UDP packets from the inside host's address to the Router's outside address. Ports are preserved. The filters are address-wide for UDP, so every UDP port matching either address rule is in scope. This profile does not provide per-port forwarding or a security policy.

Each `packetFilter` is the raw INET `PacketFilter` dynamic expression. INET 4.7.0 passes this field directly to `PacketFilter::setExpression`, so the rule uses `has(udp) && ipv4.destAddress.str() == '…'` without an `expr(...)` wrapper. See the pinned [Ipv4NatTable implementation](https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/networklayer/ipv4/Ipv4NatTable.cc) and [PacketFilter implementation](https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/common/packet/PacketFilter.cc).

The source oracle independently derives the expected setting from the typed fact, referenced interfaces and explicit address facts. It does not call the adapter's renderer. Competing raw `ipv4.natTable.config` settings are rejected. The adapter depends on the existing IPv4 configuration adapter and uses the ordinary v3 → `EngineIR` → compiler → OMNeT++/INET product path.

## Required native proof

The bounded positive case sends UDP echo traffic from an inside host through the selected Router to an explicitly addressed server. Native PCAP captures are required at the inside host and Router outside interface. Independent replay validates original file hashes, pinned INET Ethernet FCS, IPv4 and nonzero UDP checksums, address translation in each direction, preserved ports and payload bytes, and observed causal capture order.

A matched no-map control uses the same topology and traffic without the typed NAT fact. It requires the private source address to remain untranslated and checks the native server echo and upstream no-route counter. The negative control must not capture a private-address reply. Both cases are mandatory in `capabilities/engine-proof-coverage-v1.json` and the pinned native workflow.

## Explicit exclusions

This contract does not claim stateful NAT, TCP, other transport protocols, port-address translation, per-port mappings, pools, multiple mappings, rule-order configuration, hairpin behavior, ACL/firewall semantics, arbitrary topologies, packet-object identity, complete physical-path verification, or general RFC conformance. The INET 4.7.0 source and the captured evidence bound the claim to this exact version and profile.
