# DHCPv4 source contracts and bounded native INET execution

**Versions:** Historical `network.service.dhcp-server/client@1` and `@2`
remain source-only and `NOT_SEMANTICALLY_BOUND`. Explicit `@3` facts
are executable through the pinned INET 4.7.0 network engine using the
compiled `sim.observers.CheckedDhcpServer` and `Rfc2131DhcpClient`
applications; Python never fabricates DHCP packets or leased IPv4s.

## Executable @3 boundary

The supported product profile is one pinned StandardHost DHCP server and
1..64 StandardHost clients, on a single directly wired Ethernet segment
or one EthernetSwitch, with one manually configured IPv4 server interface.
The client IPv4 interfaces are deliberately left unassigned until native
DHCP traffic runs. A typed `startTime` may schedule server/client boot
within the simulation; a missing start time means `0s`.

Native `leaseTime` is a signed 32-bit **integer number of seconds**.
Equivalent units such as `1min` or `60000ms` are normalized to `60s`;
fractional seconds, overflow, network/broadcast server addresses,
unselected/disabled cable endpoints and conflicting address ownership
are rejected before execution. The native RFC 2131 DHCPREQUEST subclass
implements state-dependent xid preservation, INIT-REBOOT requests,
T1 RENEWING unicast and T2 REBINDING broadcast encoding. Product
cases prove both a single client and two independently renewing clients
on a genuine Ethernet switch. For each client, native .sca scalars
record a sent T1 request, an ACK actually processed by INET, and the
exact IPv4 address read back from the native interface after bindLease().
The concurrent case requires **distinct** addresses 192.0.2.100 and
192.0.2.101 plus successful ICMP from both hosts after separate renewals.
The single-address .254 boundary case also verifies the bound IPv4,
rather than inferring it from a successful ping. All raw scalars are
independently replayed from hash-bound original engine evidence, without
relying on the presence of Cmdenv EV_INFO messages.
Product admission remains strictly **before native T2**, because server-outage T2,
lease expiry, NAK and reallocation in the product have not yet been
independently proven. Do not equate packet format support with complete
lease lifecycle certification. The independent evidence suite also proves
initial DHCP-backed ICMP and a negative no-offer control.

T2 rebinding, lease expiry after server failure, relay, multi-server
operation, DNS options, DHCPv6 and arbitrary Ethernet/VLAN topologies
remain outside this product binding. T1 renewal is a separately gated
case with native client scalars; it is not general renewal certification.
Separate @2 historical research below is preserved as such.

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

## Historical @2 research roadmap (retained for provenance)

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

This historical phase established source architecture and explicit proof
boundaries. It predates the bounded executable @3 product binding above.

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


## Native DHCP client/server research suite (separate from source adapter)

The research-only fixture in tools/typed_v3_dhcp_native_fixture.py
is explicitly **legacy v1 NED/INI research** (filename retained for this
PR), NOT a v3 DHCP model. v3 correctly rejects unbound raw configurator XML.
The fixture uses two INET StandardHost nodes and an Eth100M link, one real
Ipv4NetworkConfigurator and explicit *raw* INET DHCP app parameters.
There are **no executable v3 DHCP facts**. The configurator XML grants
a static address only to the server (192.0.2.1/24), and has an explicit
client interface rule with no address or mask.

The positive case starts DhcpServer at t=0 and the DhcpClient at t=0.
The negative control has exactly the same topology, source parameters,
seed, client start and ping probes but postpones server startup until
t=100s (beyond the 14s simulation horizon). Both run under the exact
pinned OMNeT++ 6.4.0 / INET 4.7.0 binary.

tools/run_v3_dhcp_native.py makes the experiment an independent
fail-closed native CI requirement: source graph validation and generated
NED/INI structural checks, native application log assertions in the
original run (Discover, Offer, Request and ACK in chronological order),
a required PingApp native scalar result from the client after
configuration, a no-ACK/no-IP-assignment/unreachable-ping negative,
original run-log SHA-256, same SHA, same seed, clean repository, and
independent raw manifest replay through the existing verified-case
runner.

**Limitations:** native *log* evidence and an ICMP reply scalar are
not a decoded DHCP frame trace. Native packet payloads, client
pre-DHCP IPv4 interface table snapshots, expiry/renewal, DNS options,
requested-address out-of-pool negative, VLANs and relay all require
separate trials. The native research experiment MUST NOT change
the product DHCP @2 kinds from NOT_SEMANTICALLY_BOUND or be counted
as a working typed source adapter.

### First native result and falsification follow-up

First archived native attempt on f0213a0f (workflow 48448608305):
the positive scenario ran successfully and produced original PingApp
scalars Pings sent=7 and pingRxSeq:count=7. It still correctly FAILED
the DORA rubric: its original Cmdenv run.log used express mode
and included none of the seven requested EV_INFO messages.
This result does NOT establish DHCP packet sequence or pre-lease state.

The next source-pinned run explicitly disables Cmdenv express mode
and requests info logs for the native research modules. The
assertion contract remains strict: both independent scalar checks
and DORA messages must pass, in original source-ordered raw logs.
Negative control still forbids a lease and ACK.

## Exact DHCP source interface candidates

The source-only preflight now uses the existing versioned physical
port registry to derive a candidate INET interface name. A typed
StandardHost Ethernet ethg[0] may be mapped to eth0 only after checking
the declared gate vector size and the pinned INET inventory. Source
interface IDs and their suffixes are never accepted as INET names.
Unknown gates, indexes outside the declared gate vector, non-Ethernet
interfaces, other NED node types and changed engine versions retain
DHCP_INTERFACE_ID_TO_INET_NAME_NOT_PROVEN and yield no name candidate.
Even a valid candidate is not an executable DHCP app: client address
ownership, actual packet evidence and an engine binding contract remain
blocking requirements. Preflight still returns NOT_SEMANTICALLY_BOUND
and engine_execution_enabled=False.

A further pool safety rule checks the server's *actual static IPv4
prefix length* against the DHCP pool CIDR prefix. Pinned DhcpServer.cc
derives the allocation subnet from the server interface's address and
netmask; an apparently compatible IP such as 192.0.2.1/16 does NOT
implement a 192.0.2.0/24 source pool and must remain blocked.

## Independent native kernel delivery chronology

The original, SHA-256 verified positive and negative Cmdenv run.log files
from successful pinned native run 48449524999 were independently parsed
for real OMNeT++ Event number, simulation time, packet identity, message
class and exact destination module. Evidence shows the positive DORA
sequence reaching both UDP/application and Ethernet MAC modules on each
hop: Discover arrives at server DHCP app at 0.00002509 s, Offer reaches
client DHCP app at 0.00005234 s, Request arrives at server DHCP app at
0.00007839 s, and ACK reaches client DHCP app at 0.00010564 s. The first
client PingApp reply arrives at 5.00002932 s, after the ACK. The
negative control sends Discover across the Ethernet link, but no server
DHCP application event, Offer, ACK, or ping reply occurs.

The new source-owned verifier sim/verified_native_dhcp_kernel_events.py
requires 13 correctly ordered native events in the positive case and two
in the unavailable-server control, including strictly positive link
transit times, exact module and packet types, and bounded time/event
ordering. The engine CI now runs this verifier on each original SHA-bound
run.log; it is not a trace derived from synthetic fixtures. A separate
16-test adversarial suite rejects spoofed log snippets, missing or
reordered events, wrong module/packet type, zero link transit, duplicate
ACK, and a response in the no-offer control.

This is native kernel event dispatch evidence, **not decoded DHCP packet
payload bytes**, proof of unconfigured client address at a sampled native
time, or authorization of executable DHCP @2 GraphBindingContract facts.


## Native client IPv4 interface table snapshots (research)

The existing DORA log+kernel proof establishes packet dispatch and
client PingApp reachability, but it does not *read* the client's
Ipv4InterfaceData. A separate passive INET C++ simple module
(sim/observers/cpp/DhcpInterfaceAddressProbe.cc) now samples the actual
client.eth0 native interface table at INITSTAGE_LAST, before event t=0,
and again at t=1s. The module cannot assign, mutate or lease an IP.
It records exactly six scalars: before/after unassigned, IPv4 address
and netmask. No applications or v3 source facts are registered.

tools/run_native_dhcp_address_probe.py builds the observer against
the pinned OMNeT++/INET binary, loads it only into generated
**legacy v1 native research** NED/INI, and executes the original
DORA and delayed-server control. Each raw native .sca is SHA-256
identified, parsed with bounded independent source-owned
sim/verified_native_dhcp_interface_scalars.py, and checked to require:

- Both clients have IPv4 address zero/unassigned before any t=0 event.
- Only the real DHCP client with an active server acquires exactly
  192.0.2.100 and netmask 255.255.255.0 at t=1s.
- Without an available server the client remains unassigned at t=1s.
- The two cases have identical normalized NED topology, but distinct
  server-start INI inputs, one exact pinned engine and observer library.
- The report includes source commit, binary identities and original
  NED/INI/native .sca/native log SHA-256 fingerprints.

This witness complements but does not replace the independently
SHA-256-replayed DORA packet/kernel control. Direct scalar readings
are only two instants for a single pinned Ethernet client; lease
renewal/expiry, relay, decoded Ethernet/UDP/DHCP packet bytes and
typed v3 GraphBindingContract are still not proved by this experiment.


## Native Ethernet DHCP payload byte verification (research boundary)

The pinned INET DhcpMessageSerializer.cc writes BOOTP fields, RFC 2131
magic cookie and DHCP option TLVs. Native PCAP can provide independent
packet-byte evidence stronger than DHCP-related EV_INFO text or kernel
event names. This phase adds a source-owned bounded decoder
sim/pcap_dhcp.py for original classic DLT 1 captures, rejecting invalid
IPv4/UDP checksums, corrupt DHCP magic/BOOTP fields, missing option end,
duplicate semantic options, truncated datagrams and unsupported link
types. It checks matching xid, client hardware address, DHCP message
order, offered/requested address, server identifier and lease duration.

tools/run_native_dhcp_address_probe.py now also uses **trusted,
runner-owned** INET PcapRecorder settings on exactly client.eth[0] and
server.eth[0] in each isolated *legacy v1 native research* run; neither
the compiler nor user-authored v3 DHCP facts can specify these capture
settings. All four original native .pcap files must exist, contain
complete DHCP records and be SHA-256 identified. The positive case
requires one DORA exchange at both independent recording points;
the delayed-server control requires Discover-only. The runner demands
identical serialized DHCP payload hashes across the two recording
points; it does not infer a causal delivery exclusively from PCAP.
The existing independent native kernel dispatch proof and direct
IPv4-interface-state observer remain separate constraints.

The decoder's synthetic adversarial test bytes demonstrate parser
behavior only and **cannot count as native packet evidence**. The
new runtime capture gate must pass on the pinned real engine before
the actual byte-level DHCP claim is established. Unsupported/corrupted
native output fails closed rather than fabricating a valid capture.
DHCP relay, expiry, renewal, pool exhaustion, DNS options and a runnable
v3 GraphBindingContract remain separate unproven requirements.

### Native serialization requirement discovered in actual engine CI

Initial native PCAP run on commit c4325751 stopped at t=0 when the
pinned INET Ipv4HeaderSerializer rejected a DHCPDISCOVER whose IPv4
header retained default `CHECKSUM_DECLARED_CORRECT` rather than an
actual computed checksum. The original failed evidence archive contains
zero-length recorder files, so it is **not** a byte-level DHCP proof.
The real pinned `Ipv4.ned` and `Udp.ned` specify an explicit `computed`
mode; the trusted research runner now sets `*.client/server.ipv4.ip`
and `*.client/server.udp` checksumMode to `computed` only for these
byte-recording runs. An unreviewed user source setting is rejected.
No executable v3 DHCP or new checksum simulation is introduced.


### Native DHCP packet-byte observation and RFC 2131 XID incompatibility

The first byte-capture run 48609403724 generated four real classic
Ethernet PCAP files and successfully parsed each DHCP packet's native
IPv4/UDP checksums, BOOTP client MAC, magic cookie, server option,
offered IP and lease time. It failed the initial byte-proof assertion
because that assertion incorrectly assumed one transaction ID across
all four packets. Original SHA-bound native observations show:

- DHCPDISCOVER xid=494155588; DHCPOFFER xid=494155588.
- DHCPREQUEST xid=2134003008; DHCPACK xid=2134003008.
- Both pairs have client MAC 0a:aa:00:00:00:01, and the ACK assigns
  192.0.2.100/24 with lease time 30 seconds.

This is not a packet-decoder error. In pinned INET 4.7.0 source
DhcpClient.cc sendDiscover() chooses a random xid and sendRequest()
chooses a NEW random xid even in SELECTING/REQUESTING:
https://github.com/inet-framework/inet/blob/dfe270b21f38856874e3ba50ef964bd557e4bb99/src/inet/applications/dhcp/DhcpClient.cc
(lines 512-525 and 587-600). RFC 2131 states the DHCPREQUEST must
contain the same xid as the DHCPOFFER in that exchange:
https://datatracker.ietf.org/doc/html/rfc2131.

The native research oracle now requires exact DISCOVER/OFFER and
REQUEST/ACK pair continuity, explicitly proves this pinned upstream
xid discontinuity and always reports rfc2131DoraConformant=false
even when authentic native byte evidence passes. The product-level
DHCP preflight adds the unconditional blocker
PINNED_INET_DHCP_CLIENT_XID_NOT_RFC2131_CONTINUOUS.
An RFC 2131-compliant executable product binding would require an
independently pinned/proven corrected client implementation.
Merely relaxing the verifier or accepting the current engine as
standards-correct is prohibited. The v3 DHCP GraphBindingContract
remains NOT_SEMANTICALLY_BOUND.

## Isolated RFC 2131 SELECTING/REQUESTING native corrective experiment

Native original packets proved pinned INET 4.7.0 DhcpClient generated
an additional xid on its DHCPREQUEST, breaking the RFC 2131 initial
transaction. A standalone C++ research subclass named Rfc2131DhcpClient
uses the *same* pinned base class, only overriding `sendRequest()`
while the state is REQUESTING. It keeps the xid generated by
`sendDiscover()`, retains existing BOOTP/option format, and refuses
other states (INIT_REBOOT, RENEWING and REBINDING) until they have their
own independent tests. This is not a generally deployable DHCP client.

The native observer workflow builds two **source-owned** research C++
modules into one separately SHA-verified shared library: the passive
client IPv4 state probe and the isolated corrected client. The
experiment uses four actual pinned-engine runs, two per variant:
upstream vs corrected client, each paired with a no-server control.
The original v1 source fixture, source-document SHA and NED topology
are held equal within corresponding cases. Only a fixed trusted
runner-level client typename changes, never an expert/user source
setting or the production v3 `GraphBindingContract`.

Original Ethernet PCAP bytes must independently prove (a) original
Discover/Offer and Request/ACK xid pairs with discontinuity, and (b)
the corrected client with one matching xid across all four packet
headers. Both must have the same valid lease IPv4 address/mask and
no-server controls. Unknown states fail closed, and full RFC 2131
DHCP conformance remains unproven even if the corrected initial
exchange passes. The global product blocker for the *unpatched*
pinned client remains in place.

## Isolated native requested-IP outside-pool adversarial server experiment

Pinned INET 4.7.0 `DhcpServer::getAvailableLease` uses the requested
IPv4 option 50 without checking whether the address is within its
configured `ipAddressStart`/`maxNumOfClients` range. The existing
product preflight already carried the blocker
`PINNED_INET_DHCP_SERVER_OUT_OF_POOL_OFFER_NATIVE_PROVEN` (previously a pending native-negative proof).

The native observer workflow now builds two additional research-only
C++ subclasses against pinned INET: `OutOfPoolDhcpClient`, which sends
DHCPDISCOVER requesting 192.0.2.220, and `PoolGuardDhcpServer`, which
refuses requested addresses outside its native allocation range before
delegating valid requests to the original server. The known source
fixture configures pool 192.0.2.100 through 192.0.2.199, and
192.0.2.220 is deliberately inside the /24 subnet but **outside the
configured pool**. RFC 2131 section 4.3.1 requires the server to treat
requested addresses as valid only when eligible for allocation; it may
instead assign a different available address or decline to respond.

The trusted research runner uses three additional real-engine cases:
original server with malicious option-50 DISCOVER, guarded server with
identical attacker/source graph, and guarded server with an ordinary
unrequested-address DISCOVER. Every new C++ class is selected by
replacing *exactly one* original INI typename after source validation;
no user v3 source fact can select a probe. Fail-closed verification
requires: original server offers and ACKs the forbidden .220, client
really owns .220 in native IPv4InterfaceData; guarded server produces
only DISCOVER with no OFFER/ACK, client stays unassigned; guarded server
still offers and assigns a normal .100 lease when not attacked.
Both original Ethernet capture points, packet payload SHAs and native
.sca scalar provenance must agree. Independent synthetic adversarial
unit tests never count as real native observations.

The server correction is **research-only** and limited to this pool
boundary. DHCP lease uniqueness, collision handling, renewals, relays,
multiple client interfaces, and full RFC 2131 compliance are not
proved. No product GraphBindingContract is enabled.

## Research-only occupied-lease collision negative (pinned native OFFER proven)

Review of the exact INET 4.7.0 `DhcpServer::getAvailableLease()` source
shows a second, independent risk. When `requestedAddress` is specified,
the upstream code checks for an *unallocated* existing record and
otherwise assigns `leased[requestedAddress] = DhcpLease()` without
rejecting an address whose record is already `leased=true`. That
discards the prior server-side lease owner and enables a conflicting
DHCPOFFER. The already-proven out-of-pool guard does not prevent this.

The isolated research-only `PoolGuardDhcpServer` now additionally
rejects an already occupied requested IP before delegating. The
`LeaseCollisionDhcpClient` experiment performs one genuine initial
DORA on `.100`, then, only after receiving the real initial ACK,
sends a second DISCOVER requesting the occupied `.100` with a
different BOOTP `chaddr` and client identifier.
Original pinned native run 48627798530 at source revision `d05c519f980d099c7a3008e106ccf5d66474572e` **did** emit the conflicting OFFER; the corrected research server emitted no second OFFER. The dedicated native observer step reported `occupiedLeaseOfferGuardNativeVerified=true`.
The trusted native runner captures both Ethernet recording points,
requires the complete initial DHCP exchange and validates the real
first client's `Ipv4InterfaceData` address, while failing closed on
extra packets, altered requests, or mismatched provenance.

**Important evidence boundary:** this tests *two distinct DHCP identities
on one physical host*, not two independently connected physical hosts.
Even a successful original native comparison proves the duplicated
**offer** and original client's installed lease, not that a second
physical client received a second ACK or installed the same address.
No claim of server lease-map ownership after the conflicting offer,
general uniqueness, renewal safety, or complete DHCP compliance is authorized.
The product preflight keeps the **confirmed upstream bug** blocker
`PINNED_INET_DHCP_SERVER_OCCUPIED_ADDRESS_OFFER_NATIVE_PROVEN`.
The isolated native experiment is not an executable typed-v3 DHCP adapter;
`NOT_SEMANTICALLY_BOUND` remains, regardless of research success.

## Research-only DHCP INIT-REBOOT ownership negative (pinned native ACK proven)

The exact pinned INET 4.7.0 `DhcpServer::processDhcpMessage()`
branches for INIT-REBOOT and RENEWING/REBINDING look up
`leased[requestedIp]` / `leased[ciaddr]` and can send an ACK without
checking the incoming DHCP BOOTP `chaddr` against the stored lease's
`mac`. This is a separate defect from the out-of-pool and occupied
requested-address DISCOVER paths. A missing owner check is **not**
proof that a second physical host bound an address or that normal DHCP
is cryptographically authenticated.

A research-only `CrossMacRebootDhcpClient` sends a request for the
already leased `192.0.2.100` with a different BOOTP/client-ID MAC
(`02:11:22:33:44:55`) **after** the first client's native ACK,
without a `serverIdentifier` and with `ciaddr=0`. This selects the
pinned server's INIT-REBOOT handling. On pinned native run 48627798530 at `d05c519f980d099c7a3008e106ccf5d66474572e`, the original server **ACKed** the forged request (with stored owner MAC and forged xid), while the corrected `PoolGuardDhcpServer` rejected requests
for active leases whose BOOTP `chaddr` differs from the stored owner.
Normal same-owner REQUEST/ACK remains allowed. The protection compares
claimed MAC addresses only; spoofing the owner's own MAC is still
possible, so **no security authentication** is claimed.

The trusted native runner now requires two original Ethernet PCAP
recorders, source/topology/shared-library identity, the initial
real DORA and first client's genuine `Ipv4InterfaceData` address, and
an upstream inappropriate ACK versus protected absence of that ACK.
The independent fail-closed verifier and 12 source-only adversarial
tests were supplemented by actual source-pinned native byte/IPv4-state
observations. The dedicated native run reported
`crossMacInitRebootGuardNativeVerified=true` and `status=PASS`.
The product preflight retains the **upstream defect** blocker
`PINNED_INET_DHCP_SERVER_CROSS_MAC_INIT_REBOOT_ACK_NATIVE_PROVEN`.
This only proves the particular BOOTP identity mismatch, not all renewal
or rebinding semantics. No cryptographic MAC authentication, second
independent physical client or deployable RFC 2131 server is proven.
Typed v3 DHCP remains `NOT_SEMANTICALLY_BOUND`; no product adapter was registered.

## Cross-MAC nonzero-ciaddr rebind-shaped negative (pinned native ACK proven)

The pinned INET 4.7.0 server has a third distinct DHCPREQUEST
control-flow path. When `ciaddr` is nonzero and the DHCP server
identifier does not equal the server's own address, the
renew/rebind path looks up `leased[ciaddr]` and sends a DHCPACK
without checking the incoming BOOTP `chaddr` against the stored
lease owner's MAC. The earlier confirmed INIT-REBOOT path has
`ciaddr=0` and uses Option 50; **it does not test this branch**.

A research-only `CrossMacCiaddrDhcpClient` runs normal DHCP DORA,
then sends one broadcast DHCPREQUEST from a *second declared BOOTP
identity* (`02:11:22:33:44:55`, xid `0x61C0111F`) with
`ciaddr=192.0.2.100` and **no** requested IPv4 Option 50 nor
server identifier Option 54. In the actual pinned native DHCP step
of run `48672476533` at commit `448afbe2822d97ad721a59cd0546e19febf24d18`,
the original server **unicast an inappropriate ACK** to `192.0.2.100`
with the original lease-owner MAC; the research guard **refused** the
mismatched request. The native runner compares original and
guarded runs using both physical Ethernet PCAP capture points,
the decoded `ciaddr`/Option 50/server-ID/UDP destination, packet
SHA and checksum status, the first client's native IPv4InterfaceData
state and identical source/topology/library provenance.

The source-only tests are adversarial, **not native evidence**,
but the pinned native runner separately completed and passed the
real original-vs-guard scenario. The preflight retains the upstream
defect blocker
`PINNED_INET_DHCP_SERVER_CROSS_MAC_CIADDR_ACK_NATIVE_PROVEN`.
The forged packet comes from one host with two BOOTP identities,
not two independent physical clients. It is
*rebind-shaped*, not proof of actual elapsed T1/T2 timers, RFC 2131
renewal correctness, MAC authentication, lease expiration or full
DHCP product binding. Typed v3 DHCP remains
`NOT_SEMANTICALLY_BOUND`.

## Two independent native INET hosts competing for one address (native verified)

The earlier occupied-address experiment used two BOOTP client identities on
**one physical StandardHost**. The new `native_two_host_dhcp_document()`
source fixture and `tools/run_native_dhcp_two_host_probe.py` instead
construct three INET StandardHost nodes (server, original client, second
challenger) and one real `EthernetSwitch`, connected by three physical
`Eth100M` channels. Both client interfaces are explicitly unaddressed
by the IPv4 configurator. The original client starts at t=0; a separate
native `InPoolClaimDhcpClient` on the challenger host starts at t=2s,
explicitly asking for the owner's `192.0.2.100` via DHCP Option 50.

The new passive C++ `DhcpTwoHostAddressProbe` reads each host's distinct
`interfaceTable.eth0.Ipv4InterfaceData` during INITSTAGE_LAST, at t=1s
(owner leased; challenger not yet started), and at t=2.5s. It records
18 native original `.sca` scalars covering both interface addresses,
unassigned flags and netmasks. The Python verifier requires complete
original DHCP byte captures at **three physical Ethernet endpoints**,
initial first-client DORA, a delayed second-client Discover/Offer/Request/
ACK on the upstream server and Discover-only on the research guard,
source-identical BOOTP requests, actual IPv4/UDP checksums, and independent
matching client-versus-server payload hashes.

The decisive additional requirement is that on the original INET server
both independent physical hosts' native IPv4 interface tables really
contain `192.0.2.100` concurrently, while the guarded control retains
the original owner's `.100` and leaves the challenger unaddressed.
This is a research-only native negative; source-only fixtures alone do
not establish it. On pinned native run 48674919611 at source commit
`c4ed5ec742f70aa0824a9f883edd0a3dd34917cf`, the dedicated
two-host DHCP CI step **passed**, independently observing the first
and second host as concurrently bound to `192.0.2.100` on the original
server, and the second host unassigned on the corrected research server.
The complete native matrix from that commit was superseded by later
changes, so the two-host step PASS is not a claim about a newer HEAD.

The source preflight now records the confirmed upstream defect as
`PINNED_INET_DHCP_SERVER_TWO_PHYSICAL_HOST_DUPLICATE_IPV4_NATIVE_PROVEN`
without registering executable product DHCP.

A second fail-closed stage, `tools/replay_native_dhcp_two_host_evidence.py`,
reopens archived raw bytes **outside the original simulation process**:
it checks the pinned engine identity and exact source commit, recompiles
the source-only fixture to compare original NED/INI bytes, rechecks the
compiled C++ observer's recorded SHA, reads two original `.sca` files
and all six original Ethernet PCAP files, validates each recorded SHA,
redecodes the wire packets and host IPv4 scalars, and independently
reruns the cross-server contradiction oracle. A forged cached PASS
summary, copied decoded packet, altered NED/INI or host IPv4 result
must fail. The source-only adversarial tests of this replayer are
**not** native evidence; current-HEAD success requires the dedicated
offline replay CI stage itself to pass.

Even the strong two-physical-host evidence proves one intentionally
colliding source fixture, not lease expiration or reallocation, relay,
normal renewal or rebinding T1/T2 progress, client conflict detection,
full RFC 2131 correctness, or deployable DHCP. Product DHCP remains
`NOT_SEMANTICALLY_BOUND` and PR #3 remains Draft.

## Positive second-host DHCP pool control (research only)

The earlier negative two-host trial proved that pinned upstream INET may
bind two different physical hosts to one IPv4 address, while a research
guard stops the collision. That alone cannot rule out a degenerate
"fix" that rejects every request from a second host.

A **new positive control** uses the **same three StandardHosts, actual
EthernetSwitch, three Eth100M links, source document, no preassigned client
addresses and native IPv4InterfaceData observer**. This time the second
host runs upstream's **ordinary DhcpClient** (no initial Option 50)
and starts at t=2s. Both the unmodified upstream server and
`PoolGuardDhcpServer` must complete two real DHCP DORA exchanges,
assign `192.0.2.100` to the first client and `192.0.2.101` to the
separate second client by t=2.5s, with both interfaces' masks set.
The guard must not cause a gratuitous denial of a free lease.

`verify_native_dhcp_second_free_lease()` checks all eight real packets
on each server Ethernet recorder, two independent physical-host
recorders, source MAC, DHCP Options, distinct offered/ACKed addresses,
raw-payload hashes, checksums, timing and all 18 native IPv4 interface
scalars for **each** server variant. The first client must remain on
`.100`, and the second must be on `.101` in BOTH upstream and
guarded cases. The native runner includes the two additional controls
(`upstream-legitimate` and `guarded-legitimate`) and fails closed if
the positive and negative research scenarios disagree. The independent
raw evidence replayer now reopens **12 original PCAPs, four native .sca
files and eight NED/INI files** across four native runs, compares their
source-owned models and reruns the positive and negative verifiers.

**Scope:** this tests only two hosts, one subnet, one pinned native
engine and a narrow free-pool versus deliberate collision choice. It
does not establish pool exhaustion, expiry, compliant renewal or
rebinding, relay, DNS or a production-ready DHCP implementation. The
positive native control must pass on the exact current commit before
a full proof can be claimed. Product DHCP remains
`NOT_SEMANTICALLY_BOUND`.

## Separate 30-second expired lease reuse negative (native + replay PASS)

The pinned INET 4.7.0 `DhcpServer::sendAck()` stores the time of its
last ACK in `DhcpLease::leaseTime`. The unmodified server's
`getAvailableLease()` scans `leased` flags without comparing this
timestamp with the configured 30-second lifetime. This differs from
the previously native-confirmed **collision** error.

A new **research-only** fixture `native_dhcp_expiry_document()`
uses the same three true INET StandardHosts and actual EthernetSwitch,
but restricts the configured DHCP pool to **one** address,
`192.0.2.100`. The original owner is a controlled C++
`LeaseHoldOwnerDhcpClient` which deliberately suppresses T1/T2
renewal, takes its ordinary native lease at t=0, and lets the actual
client's 30-second lease timer unbind its **real** IPv4 interface. This
models an absent owner; it does not assert normal client renewal
behavior. A distinct unmodified `DhcpClient` on the second physical
StandardHost starts at t=31s without a requested-address Option 50.

The two exact-source controls are:
* **Pinned original server:** first client is unassigned at t=30.5s;
  the new client requests at 31s but receives no offer because upstream
  still marks the expired single pool slot `leased=true`.
* **Research-only `LeaseReclaimDhcpServer`:** the same source graph,
  packet timing, owner absence and original server code except a
  guarded one-slot expiry check using
  `lease.leaseTime + 30s <= simTime()`. The free slot is then
  offered and ACKed through **upstream's real** native DORA path,
  giving the second host `192.0.2.100` at t=32.5s.

A separate native `DhcpExpiryAddressProbe` passively records
**24 scalar measurements** for both physical hosts before events,
at t=1s, t=30.5s, and t=32.5s. It never writes an interface address.
The negative/positive oracle checks six source-owned Ethernet PCAP
recorders, DHCP options, T1/T2 durations in initial ACK,
native timing, checksum state, all actual IPv4 interface snapshots,
unmodified/guarded DHCP requests and source/library identity.
The independent file-based replayer opens the original two native
`.sca`, six original PCAP, four NED/INI and compiled native binary
files and checks their hashes and source matches before recomputing
the same proof. 17 source-only negative-oracle and 11 source-only
archive-tampering tests do not count as native evidence.

On [pinned native CI run 48680563779](https://github.com/Northsw-spec/Sim/actions/runs/48680563779)
at source commit `41bbf2917fd4e9d8a53dc6b0bbc72ae5e683a6a3`, **both**
the native lease-expiry scenario and the independent raw-PCAP/SCA/NED/
INI replay completed **PASS**. The first run exposed a too-strict
recorder assumption: on the shared native switch, each Ethernet
recorder captured the *entire* broadcast DHCP sequence, including
the other client's frames. The fail-closed verifier was corrected to
require **all** expected packet hashes on **all three** original physical
capture points; both steps then passed without relaxing byte equality.
The corresponding original native scalar files confirm that the first
host unbound at t=30.5s, while only the isolated research server gave
the second host `.100` at t=32.5s.

Preflight retains the real-source defect blocker
`PINNED_INET_DHCP_SERVER_EXPIRED_LEASE_NOT_REALLOCATED_NATIVE_PROVEN`
rather than authorizing product DHCP. This does not prove correct T1/T2
renewal/rebinding, production lease reallocation, other pool sizes,
network partitions, lost packets, a client RELEASE, conflict detection
or full RFC 2131 semantics. Product DHCP stays
`NOT_SEMANTICALLY_BOUND`, PR remains Draft, and main is untouched.

## Separate real native DHCP T1/T2 timer-wire experiment (native pending)

This new research suite uses the same fixed 3-StandardHost, real
EthernetSwitch, 3-link network, 30-second single-address lease, but
the first StandardHost now runs **INET's unmodified DhcpClient**
(no research owner subclass). The second StandardHost is present,
with its normal DhcpClient start at t=31s, **after** the simulation
ends at t=28s.

On the first exact-source run the unmodified INET server must ACK
the T1 unicast DHCPREQUEST to 192.0.2.1 near t=15s. On the second
a research-only DhcpRenewalBlackholeServer responds to initial DORA
as normal but ignores nonzero-ciaddr renew/rebind REQUEST traffic.
The unmodified client must then send real T1 unicast at ~15s, and
native T2 broadcast at ~26s. It must retain native IPv4 .100 through
t=27s in BOTH cases, before 30s expiry. A passive observer snapshots
both original host interface tables at init, 1s, 16s, 27s (24 scalar
fields per case); the source is never allowed to preassign .100.

The new fail-closed wire oracle and independent raw replay demand
source-owned INI/NED, engine and compiled-library identity, six real
Ethernet NIC PCAP recordings, both native host .sca files, checksums,
complete DHCP packet hashes, T1/T2 time windows and destinations,
correct BOOTP ciaddr, and correct switched-link visibility (unicast
does not reach the dormant second host; T2 broadcast does). Adversarial
source tests exercise invalid timings, packet options, source identity,
missing native interface state and forged native report/archived bytes.

Native verification must PASS on the exact commit before promoting
the pending preflight blocker
`PINNED_INET_DHCP_CLIENT_T1_T2_PACKET_PATH_NEEDS_NATIVE_PROOF`.
Even if successful, this is narrow proof of T1 renewal ACK and an
unanswered T2 request: not proof of successful T2 rebinding,
network partition semantics, retry exhaustiveness, later expiry,
overall RFC 2131 or production DHCP. Product DHCP remains
`NOT_SEMANTICALLY_BOUND`; keep PR Draft, do not merge.

### Verified T1/T2 original-client native result (exact-source)

At source commit [ea3ae630](https://github.com/Northsw-spec/Sim/commit/ea3ae6309009d73df5a75ff093f19b0fc9457ba4),
[pinned native workflow #48686662291](https://github.com/Northsw-spec/Sim/actions/runs/48686662291)
reported **SUCCESS for both**:
- `Research-only real INET unmodified DHCP client T1 ACK and unanswered T2 rebinding request`
- `Independently reparse archived native T1/T2 DHCP PCAP, SCA, NED and INI`

These native steps compiled the actual C++ research server and passive
observer, ran both cases with the original native `DhcpClient`, and
then independently checked the original SHA-bound source, 6 NIC PCAP,
2 native scalar, NED, INI and compiled-library evidence. Positive
T1 unicast+ACK and unanswered negative T1 unicast followed by T2
broadcast are demonstrated with host IPv4 .100 still bound through
t=27s. The packet loss is intentional in a controlled research
server; no successful T2 ACK is asserted. The complete *workflow*
may contain other still-running protocol steps and is distinct from
these two dedicated PASS assertions.

The product preflight now records the narrow positive evidence as
`PINNED_INET_DHCP_CLIENT_T1_UNICAST_ACK_AND_T2_BROADCAST_NATIVE_VERIFIED`
without enabling product DHCP. It remains a blocker pending full
protocol lifecycle semantics. Full RFC 2131, expiry under loss,
client retransmission, actual T2 rebinding success, and network
partitions are not established. PR remains Draft; main unchanged.

## Working application feature: import and analyze original DHCP PCAP

`sim/dhcp_capture_analysis.py` is a real **application service**
instead of a synthetic protocol oracle. It takes actual original
classic Ethernet PCAP bytes through `sim/pcap_dhcp.py`, checks that
the capture is complete with correct IPv4 checksums and valid UDP
checksums when present, and returns a bounded per-client DHCP packet
timeline, observed advertised lease intervals, and diagnostic
warnings. It compares advertised ACK lease validity across different
MAC identities to identify potential address collisions, notices
DISCOVER/OFFER/REQUEST xid discontinuity and checks offered/ACKed
addresses against a user-specified pool (never guessed from source).

The local desktop app provides a UI at `/advanced` and an
authenticated same-origin `POST /api/tools/dhcp-pcap/analyze` HTTP
endpoint. The real CLI `tools/analyze_dhcp_pcap.py` reads a local
user-chosen PCAP and reports the same JSON evidence. Uploads are
strictly bounded to 8 MiB, are base64-decoded with validation, accept
no filesystem path, and the UI inserts untrusted packet metadata using
textContent. Source-only test bytes exercise operational error paths;
they do not constitute native evidence.

This feature **is working packet inspection**, not an executable DHCP
protocol simulator. A DHCPACK on the wire is not proof of client
installation or server internal state. Existing source-product DHCP
blockers remain in place. PR stays Draft.

## Executable combined native checked DHCP server

`sim/observers/cpp/CheckedDhcpServer.cc` and
`sim/observers/CheckedDhcpServer.ned` implement an actual compiled
INET 4.7.0 `DhcpServer` subclass instead of a source-only negative
verifier. The native C++ implementation rejects out-of-range Option
50 and ciaddr requests, rejects occupied cross-MAC requests, expires
and reuses timed-out pool entries, and delegates actual initial DORA
and renewal packet I/O to upstream INET. It does not write simulated
IPv4 addresses through Python or return fabricated BOOTP packets.

The user-invokable `tools/run_native_checked_dhcp.py` actually builds
the code and executes the original and checked server in three
source-identical physically-switched INET scenarios: collision,
legitimate second host and one-slot expiry. Each case must have
original packet bytes and passive real interface-table scalar evidence.
`tools/replay_native_checked_dhcp_evidence.py` separately reopens all
18 PCAP, 6 scalar, original log and source-matched INI/NED files, checks
hashes, reparses and reproduces all three native oracle outcomes.
These source-owned gates are required in the pinned engine workflow,
and a rejected/failed native stage never counts as working code.

The native server currently lacks completeness for INIT-REBOOT,
DHCPRELEASE, DHCPDECLINE, relay, MAC spoofing and broad RFC 2131
behaviour. It is not automatically enabled for user-authored v3 DHCP
facts and never bypasses the DHCP product admission preflight.
