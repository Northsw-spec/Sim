# Sim – mandatory executable product coverage

**Status:** Active product-only acceptance. The source of truth is
`capabilities/engine-proof-coverage-v1.json`. This document describes
the current product requirements; test or binary provenance must always
refer to the exact commit on which the tests actually ran.

## Only one product execution path

`NetworkDocument v3` → `EngineIR` → source-owned versioned
`GraphBindingContract` → `compile_document` → pinned native
OMNeT++/INET → original `.sca/.vec/.vci` and optional PCAP →
independent replay.

No separate packet engine, hidden feature mode, unregistered
adapters, alternate NED/INI runner, or isolated demonstration
is an executable product feature.

## Compile manifest and native-root application ownership

Each validated compile now emits a deterministic schemaVersion 1 compile
manifest using canonicalization sim-json-v1. It records source identity,
revision and hash; target engine/inventory; generated NED/INI hashes;
versioned adapter owners and module bindings; explicit supported and closed
unsupported sets; gate/interface mapping; and source-derived NED and adapter
dependencies. The manifest is archived and hash-bound by the run manifest,
then reconstructed from the source plan during independent replay. It states
that native behavior is not asserted by the compile manifest.

Native-root application claims use the same versioned GraphBindingContract
and independent source-oracle lifecycle as graph facts. The generic renderer
serializes typed native-root-module settings without PingApp semantics. The
native release contract contains four source-bound root PingApp behavior
cases and one causal single-packet control; the six construction-only cases
remain ENGINE_TESTED. These claims require exact-HEAD native raw evidence and
independent replay before status is upgraded.

## Required CI acceptance

The current source contract registers
**70 executable fact kinds**, **39 source-owned suites** and
**176 mandatory native cases**. All registered kinds must exist in the
declarative fact catalogue and the release proof contract. Each adapter-owned
Sim module must resolve to the product inventory, and its NED/C++ source must
be packaged with the matching inventory SHA-256. A regression test checks
these links together.

The verified main baseline used for maintenance PR #16 was
`main@714519376db6d0a24c19e856a4c01476a88003e4`, after PR #15. Static CI,
Linux packaging and the pinned native suite passed on that same baseline.
Those results do not prove later revisions. The live [GitHub Actions runs](https://github.com/Northsw-spec/Sim/actions) are authoritative for newer SHAs.

The static IPv4 UDP NAT @1 suite includes one positive translation case and
one matched no-translation control. The IPv4 UDP egress ACL @1 suite includes
deny, permit and no-policy controls. The SNMPv2c, Syslog, NTPv4 and TFTP suites
each exercise their bounded Sim-owned C++/NED app over INET's UDP socket layer,
with independent replay. None of these bounded profiles claims complete
application-protocol or RFC conformance.
The [NTPv4 specification](https://www.rfc-editor.org/rfc/rfc5905) defines the timestamp format and offset calculation. The bounded NTPv4 unicast suite requires positive and negative server clock offsets and a silent-server control. Replay checks the request, reply, origin and four timestamps on a direct IPv4 Ethernet link. Clock discipline, authentication and multicast are outside this profile.

The bounded TFTP octet-read suite requires a small file, a 512-byte boundary transfer with an empty final block, and a missing-file error. It replays the original UDP datagrams and transfer identifiers. Writes, option negotiation, other transfer modes and loss recovery are outside the verified scope.

### IPv4 ARP policy

The bounded ARP profile configures INET 4.7.0's native Arp module on an
addressed Ethernet StandardHost or Router. It exposes retry count, retry
interval and cache lifetime. Proxy ARP is available on Router interfaces
collectively. The source contract pins the IPv4 network-layer and ARP
declarations and rejects competing raw settings.

The required native cases use two Ethernet segments and a router. The source
host considers the remote destination on-link, so successful delivery depends
on the router answering its ARP request. The disabled control checks failed
resolution and no ICMP replies. Both cases retain packet captures alongside
the replayed native counters. General ARP conformance and per-interface proxy policy
are outside this profile. Native results apply only to the tested commit.

### IPv4 SCTP echo associations

The bounded profile configures INET's native SCTP client and echo server on
separate StandardHosts. Each server has one client. Each pair specifies the
port and stream count, while the client controls message size, count, ordering
and start time. The adapter enables SCTP on both hosts and rejects conflicting
raw application and transport settings.

The native positive case checks the client send and receive counts. A matched
control keeps the same association and transport setup while disabling the
server's echo response. The counters establish that requests were sent and
that the positive case received echoed replies while the silent-server case
received none. The profile does not independently measure per-stream ordering,
multihoming or partial reliability.

### IPv4 EIGRP routing

The bounded EIGRP profile configures INET 4.7.0's native Router EIGRP
process with an AS number, maximum paths, variance, explicit IPv4 Ethernet
prefixes and optional passive interfaces. It rejects overlapping prefixes,
competing routing or IPv6 facts, router-owned static routes and conflicting
raw settings. Router IDs are selected from the configured IPv4 addresses and
must be unique among the EIGRP routers.

The required direct-pair and passive-peer control compare ICMP delivery and
independently replay the hash-bound routing-table log before the probe.
This profile does not cover IPv6 EIGRP, redistribution, complex topologies,
vendor equivalence or general EIGRP conformance. Native results apply only to
the tested commit.

### IGMPv2 queries and Ethernet host memberships

The bounded profile configures INET 4.7.0's native Igmpv2 module on
StandardHost and Router. A Router querier owns the query interval, response
time and robustness. A membership owns one multicast group on an explicitly
addressed, active StandardHost Ethernet interface. The IPv4 configurator
applies group membership to the exact interface. Link-local multicast groups
and competing raw IGMP settings are rejected.

The two required native cases compare a host with and without membership on
the same direct link. SHA-bound Ethernet captures are replayed for
checksum-valid queries, the authored query interval and response time, and
the presence or absence of the membership report. Multicast forwarding,
IGMPv3 and general RFC conformance are outside this profile.

These counts define required evidence and do not certify behavior outside each
profile. Each suite has named case identities, an original source document,
reproducible native output and an independent verification report. The authoritative numbers and
identities are machine-readable in the manifest, not inferred from
test-file names.

- Typed IPv4, static routes, ICMP and network scenarios.
- OSPFv2, RSTP, VLAN and end-to-end TCP/UDP.
- Timed link-down/link-up and restored-control cases.
- Physical PPP, directed gate connections and compound hierarchy.
- Product WLAN IPv4/ICMP near/far acceptance on explicit `wlan0`
  interfaces using the stationary INET `AdhocHost` profile. Neither ad-hoc case
  asserts AP association, WPA, multi-radio operation or dynamic mobility.
- Separate stationary open infrastructure WLAN: one access point and one
  station; same-channel positive and off-channel negative controls exercise
  scanning, authentication, association and ICMP. No WPA, roaming or general
  multi-BSS support is implied.
- Native bounded v3 scale profiles, including 500 hosts and ten
  simultaneous ICMP sources. The additional scale cases require 50 hosts
  with ten simultaneous ICMP sources plus native UDP and TCP traffic
  on the same OMNeT++/INET event timeline (35 separate assertions).
- Seven mandatory product DHCPv4 @3 cases: DORA and timing/negative
  controls, final usable /24 address, T1 renewal, bounded T2 rebinding
  after a server-link outage, and independent two-client T1 renewal.
- Two bounded DNS A/UDP cases: an explicit positive A answer and an
  NXDOMAIN negative control. The profile uses one configured server and one
  client on a directly linked /24. Recursion, caching, zone transfer,
  non-A record types and TCP fallback remain outside its contract.
- Two bounded IPv4 static UDP address-map cases. One Router maps an explicitly addressed single inside StandardHost to its outside address across one routed path. The positive case replays inside and outside PCAP bytes for both request and reply translation. The matched no-map control requires the private source address to remain untranslated and a native upstream no-route counter. The address-wide UDP rules preserve ports. TCP, dynamic or stateful NAT, PAT, ACLs, multiple mappings and broad RFC conformance are outside the contract. See `docs/TYPED_IPV4_NAT_BINDING.md`.
- One bounded eBGPv4 route-cycle case passed its native proof on product-code
  HEAD `5c5e3db618b7737751cbde7b38a0d62ba9df9d7f`: two directly
  connected routers on Ethernet-/30, one connected advertised IPv4 prefix per
  router, native OPEN/UPDATE scalars and traffic probes before, during and
  after a source-authored peer-link outage. Independent replay checks the
  hash-bound INET routing-table log for route install, withdrawal and
  reinstallation. INET 4.7.0 requires typed `routerId` to match each local
  peering-interface IPv4 address. A follow-up fail-closed check rejects equal
  peer `connectRetryTime` values to avoid simultaneous active-open collisions.
  iBGP, policy filters, multipath, redistribution, alternate-path failover,
  IPv6/MP-BGP and general BGP/RFC conformance are out of scope.
- A bounded RIPv2 @1 adapter registers separate router-timer and interface
  policy facts. Its required positive case checks learned-route state and ICMP
  delivery. A causal negative case disables RIP on one explicitly typed peer
  interface while preserving the source topology and traffic. Independent
  replay checks the original hash-bound INET `.rt` file. Broader topologies,
  route expiry and general RFC 2453 conformance remain outside its contract.
- RIPng @1 uses a source-owned native SimRipng module because the pinned
  INET `RipPacket` schema serializes IPv4 route-entry addresses in RIPng mode.
  The bounded IPv6 direct-pair suite checks ICMPv6 route
  delivery, one-sided `NoRIP` behavior and independently replayed RIPng PCAP
  messages. The suite is mandatory on the exact product HEAD before these fact
  kinds receive native coverage. Broader topologies, redistribution, route
  expiry and general RFC 2080 conformance remain outside the profile.

The static audit checks the exact set of registered fact kinds and
required suite IDs before any expensive engine run. The native
audit then requires original evidence from the **same clean HEAD**
and the pinned engine binaries. Missing, duplicate, malformed
or misattributed evidence must fail closed.
A mandatory idle or construction-only case (even one also listed under
`requiredCaseIds`) must **never** contribute to coverage of an executable
protocol fact kind. Fact coverage requires positive asserted native behavior;
negative and observation-only identities are excluded before fact collection.

The IPv4 suite retains the nine asserted traffic cases and adds two mandatory
model-only route-dump controls (requested and disabled, identical effective
Cmdenv logging). They carry no scalar assertions and remain ENGINE_TESTED;
both original raw manifests must be accounted for and independently replayed.
They demonstrate native log observability, never extra positive fact coverage.

## Evidence integrity

A positive claim requires the actual compiled engine to run the
authored product document, expected native scalars to be observed,
and independently replayed hashes covering original raw output.
The verifier checks source and engine identity, raw file containment,
exact case IDs and declared assertions. A source-only unit test or
passing browser smoke is never a substitute for engine behavior.

Hash matching protects archive consistency; it is not an external
digital signature attesting that a third party ran the engine.

## Scope of verification

The existence of a type or an INET upstream model does not prove
production fidelity. In particular, the tested stationary ad-hoc and open
single-BSS infrastructure WLAN profiles are not a comprehensive Wi-Fi implementation; typed OSPFv2 is not
automatically multi-area/ABR correctness; and bounded DHCPv4 DORA/T1/T2
cases do not imply a complete lease lifecycle. Relay, multi-server,
general lease expiry remains outside the accepted DHCPv4 scope. Separate DHCPv6 information, pre-T1 IA_NA and bounded renewal/rebind/expiry profiles have their own native evidence cases.
Cisco IOS, FortiOS, MPLS and other unregistered product functions remain
unsupported unless separately implemented and accepted in the canonical
product flow. The bounded eBGPv4 proof above does not imply general BGP
support.

## Permanent architectural policy

Both governance documents forbid standalone feature prototypes,
sidecars and independent execution paths. Static CI runs
`tools/audit_product_scope.py` to reject prohibited
first-party source or workflow labels. Actual product code,
its integration tests and its genuine native acceptance are
retained; non-product paths cannot be treated as coverage.

## General INET / native-root release coverage

The pinned general-model native workflow now creates `v3-general-model-evidence/suite-report.json` and is a required input to the same-commit release auditor. The fourteen exact source-owned case identities include three directed/channel cases, four native LinearNetwork PingApp cases (forward, reverse, nested-conditional, and dual-source) with independently replayed traffic scalar assertions, one causal one-packet control, and six *observation-only* NED construction cases (`ENGINE_TESTED`) with deliberately empty behavior rubrics. The control keeps source, destination, topology, run window, engine and seed fixed against the forward case and changes only the adapter-owned PingApp `count` from three to one; replay requires exactly one transmitted and received packet. All fourteen original raw engine manifests must be present, uniquely accounted for, and traceable to the same engine build and source commit. A missing, extra, renamed, incorrectly promoted or un-replayed native-root case blocks release. This is **not** a claim of packet delivery by the six native root/compound construction cases. The remaining native-root and standalone compound construction cases require separate source-bound traffic generation and assertions; the native PingApp cases cover only the selected source-bound hosts and one nested-conditional configuration.

The three single-source native PingApp positive cases must also match immutable per-case source and scalar assertion contracts (`requiredNativeRootByCase`): endpoint direction, INET root type, simulation length, seed, packet count, and exact nested NED child parameters. A different passing model or scalar rubric is not interchangeable evidence.

The additional `general-dual-native-icmp-positive` case requires two simultaneous
pinned native PingApp sources on the same real INET timeline and independently
replayed `pingTxSeq:count >= 2` and `pingRxSeq:count >= 2` for **each** host;
the exact two-source document and four scalar rubrics are mandated by
`requiredNativeMultiProbeByCase`. Neither the three single-source cases nor
`ENGINE_TESTED` construction cases substitute for this evidence.

The bounded [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) / [RFC 5426](https://www.rfc-editor.org/rfc/rfc5426) syslog profile requires delivery and a severity-filter control over IPv4 UDP. Replay checks the exact header, message, endpoints and schedule. TCP, TLS, persistence and general syslog conformance remain outside this profile.

The bounded [SNMPv2c](https://www.rfc-editor.org/rfc/rfc1901) [GET](https://www.rfc-editor.org/rfc/rfc3416) profile verifies sysName.0 and an unknown-object response over UDP. Independent replay validates BER, community, OID, request identifiers, values and endpoints. Writes, traps, bulk and SNMPv3 are outside this profile.

The bounded IPv4 PIM-DM and PIM-SM profile verifies native PIMv2 Hello
headers and UDP multicast delivery through two routers, with one-peer and
downstream-disabled controls. Hash-bound PCAP replay checks all six ports,
payloads, checksums and the PIM-SM shared-tree Join to a directly connected
RP. Register, remote RP, full neighbor state and State Refresh are outside
the verified profile. State Refresh is rejected on the pinned engine.
