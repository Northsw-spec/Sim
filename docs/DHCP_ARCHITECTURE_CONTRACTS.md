# DHCPv4 – product contract and native acceptance

**Status:** One canonical executable product adapter for
`network.service.dhcp-server@3` and `network.service.dhcp-client@3`,
using the pinned OMNeT++ 6.4.0 / INET 4.7.0 runtime.
Older `@1` and `@2` service facts remain preservable as document data,
but do not execute. There is no parallel DHCP engine, sidecar or alternative
NED/INI-only execution pathway.

## Product architecture

- `NetworkDocument v3` contains the explicit devices, physical links,
  IPv4 server settings and versioned DHCP facts. A DHCP client has no
  preassigned IPv4 address.
- `sim/inet_dhcp_binding.py` owns the versioned lowering contract.
  `sim/binding_registry.py` checks source ownership and composability
  with typed IPv4 and ICMP apps. No DHCP logic is fabricated in Python.
- The ordinary `compile_document` and `tools/run_scenario.py` pathway
  emits NED/INI and executes the original pinned native network runtime.
- The only DHCP product C++ implementations are
  `sim.observers.CheckedDhcpServer` and
  `sim.observers.Rfc2131DhcpClient`. Their source hashes are pinned
  in `capabilities/inet-4.7.0.json` and checked before compilation.
  All network packets are constructed and delivered by the native engine.
- `tools/run_v3_dhcp_product_integration.py` executes the same
  product binding as the app and independently replays SHA-bound native
  evidence. The product test suite is mandatory in GitHub Actions.

## Admitted product profile

- One INET StandardHost server and 1–64 StandardHost clients.
- One directly connected Ethernet segment, optionally with one
  real INET EthernetSwitch. No arbitrary VLAN/router/relay topology.
- Explicit /24 server address, DHCP pool, integer-second lease duration,
  client start times and ordinary application traffic.
- IPv4 is dynamically installed by the native INET client after a real
  DORA exchange; no application-side synthetic assignments.
- T1 renewal is accepted only when native compiled client counters
  prove a sent DHCPREQUEST, accepted DHCPACK, and the actual interface
  IPv4 read after the native lease-binding routine.
- A bounded T2 recovery profile admits one typed physical server-link
  outage before T1 and restoration before native T2. A native
  `ScenarioManager` applies the authored disconnect/connect events;
  client counters distinguish unanswered T1 renewal from a real T2
  rebinding request and ACK, and the final address is read from the
  actual bound interface. Other outage schedules remain outside this
  DHCP product profile. The current native T2 case covers one client;
  concurrent T2 rebind behavior remains unverified.
- Lease expiry and reallocation remain unverified.

## Mandatory engine acceptance

The seven `v3-dhcp-product-evidence` cases are:

1. Two clients acquiring real DHCP addresses and using real PingApp.
2. Staggered native client startup.
3. No server offer before traffic: genuine negative control.
4. Last valid /24 address `192.0.2.254` bound on the actual interface.
5. Native T1 renewal with request, ACK, interface IPv4 and ICMP proof.
6. T1 request lost during an authored server-link outage, followed by
   native T2 broadcast rebinding, accepted ACK, bound interface IPv4
   and post-recovery ICMP.
7. Two different native clients renewing at different T1 times with
   actual interface IPv4 `192.0.2.100` and `192.0.2.101`, and ICMP
   from both clients after renewal.

Each scalar is read from the original `.sca` and its source run
is independently validated against the original `.vec/.vci`,
compiled module, scenario, engine hashes and clean current commit.
Successful traffic alone is not lease-lifecycle certification.

## DHCP server bounds and remaining work

`CheckedDhcpServer` validates pool membership and ownership and retires
expired leases before allocation; it delegates DHCPOFFER, DHCPACK
and UDP/socket behavior to INET. The supported product profile does
not certify DHCPRELEASE, DHCPDECLINE, relay, multiple servers,
conflict probing, client spoofing defenses, DNS negotiation, or
complete RFC 2131 semantics. Such features must be implemented
directly as normal product bindings, with positive and negative
native acceptance cases; they cannot be supplied by alternate
standalone implementations.

## Real PCAP inspection in the desktop app

`sim/dhcp_capture_analysis.py` and `sim/pcap_dhcp.py` parse a
user-uploaded original Ethernet DHCP capture, rather than inventing
network state. The local UI provides the authenticated
`POST /api/tools/dhcp-pcap/analyze` endpoint and the matching
`tools/analyze_dhcp_pcap.py` command. Checks include checksum
integrity, per-client DORA chronology, observed advertised lease
time, MAC/IP conflict candidates and RFC 2131 transaction IDs.
This analyzes captured traffic; it cannot prove the server's
internal lease database from a capture alone.

## Permanent product-only rule

`MASTERPROMPT.md` and `STYRDOKUMENT.md` require every future DHCP
change to be implemented through the single canonical v3
product flow. GitHub Actions enforce the repository-wide product
scope audit. Previously separate suites are not executable features
and must not return under another name.

## DHCPv6 information profile

The pinned INET DHCP client/server implement DHCPv4. Sim's separate
`SimDhcpv6Information` native application implements a bounded direct-Ethernet
IPv6 link-local Information-request/Reply exchange with the DNS server option.
The v3 adapter owns the server DNS address, client request policy and start time.
The IPv6 adapter owns link-local enablement. The client records the received
DNS bytes as native scalars. No operating-system resolver is modeled.

The source-owned native module uses INET UDP and IPv6 transport. Acceptance
requires the matching on-wire transaction, client/server identifiers, DNS
option and native client observations, with a no-DNS-request control. The
profile excludes stateful IA_NA/IA_PD allocation, relay, retries, renewal,
rebind and DHCPv6 authentication. Broader RFC conformance remains unverified.


## DHCPv6 IA_NA profile

A separate versioned adapter owns one direct Ethernet server and one client.
It models one IA_NA address, DUID-LL, IAID, Solicit/Advertise/Request/Reply,
and the advertised T1/T2 and address lifetimes. Version 1 requires the run to end before T1.
The client adds the address as tentative and invokes INET neighbour discovery
for DAD. A bound result requires the actual interface address to be permanent.
The source-owned IPv6 host layer exposes the native DAD entry through a small
neighbour-discovery subclass. The layer omits mobile IPv6, IPsec and MLD.

The native positive case requires ordered wire messages, matching identifiers,
lifetimes, DAD and the interface address. The negative control suppresses the
server offer and requires no bound address. No relay, retransmission, renewal,
rebinding, release, decline, prefix delegation or multiple-client pool is modeled.
Version 2 adds one bounded T1 Renew and, if unanswered, T2 Rebind cycle.
The server can independently suppress each reply. A successful reply extends
the actual interface address lifetimes. If both exchanges fail, the client
removes the address at valid-lifetime expiry. The run ends before a second
renewal cycle. No reacquisition after expiry is modeled.

The native cases cover renewal, rebind after an unanswered Renew, and expiry
after both unanswered exchanges. Replay checks message identifiers, IA_NA
contents and T1/T2 timing. The application does not model retransmission,
relays, prefix delegation or multiple servers. These profiles do not establish
full RFC 9915 conformance. Native evidence is valid only for the exact revision
and engine in the recorded run.
