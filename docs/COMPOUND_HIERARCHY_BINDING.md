# Generated NED compound-module hierarchy (2026-12-06)

Same Draft PR #3. This is **production architecture code**, not a
documentation or presentation hierarchy. Independent network/INET runs
are required to call the implementation ENGINE_TESTED.

## New canonical graph and EngineIR representation

- Source identity `network.group` with `properties: {}` is an explicit
  generated NED compound *container*, not an existing INET network device.
  Nested groups use `parentId` pointing to another `network.group`.
- Functional `network.module` and physical `network.device` resources may
  reference a generated group with `parentId`, provided that each actual
  connection stays inside its direct owning group. `EngineNode.parent_group` and
  `EngineIR.groups` retain the hierarchy; legacy/v1/v2 and all ungrouped
  v3 models preserve their existing NED hash and root structure.
- The NED renderer emits **actual separately declared `module SimGroup_…`**
  compound types, with child compound instances and real INET functional
  submodules. Each `connections:` block contains only connections whose
  two endpoint modules are direct children of that compound, or one endpoint
  is an explicit gate of the owning group (inside) / a direct child compound
  instance (outside). Both sides are separately validated.
- `EngineIR.resolved_ned_names()` supplies **one shared, full dotted
  nested path** to the NED compiler and protocol adapters, including
  `Ipv4NodeConfigurator.networkConfiguratorModule`. This avoids the
  incorrect short-name reference to a configurator inside a pod.
  A source `site→west-pod→source`
  is compiled as a true `g_site.g_west.m_source` hierarchy rather than
  emitted as a root module.
- Source graph ownership and link topology participate in canonical naming,
  while generation is deterministic under permutation of input collections.
- No new packet engine, no virtual machine, no newly invented protocol state.

## Strict scope and prohibited shortcuts

Executable bindings now include **functional modules with verified directed
INET gates** and **physical network devices with version-bound Ethernet/PPP
interfaces and channels**. A physical cable between two devices directly
owned by the same generated compound is a normal local NED `<-->`
connection. Direct cross-group links without explicit source-declared
boundary gates **still fail** with `HIERARCHY_BOUNDARY`.

The new `network.gate` on a generated `network.group` declares a
*scalar*, NED `input`, `output` or physically-typed `inout`
**compound boundary** port.
Every directed `network.directed-connection` touching a group gate must
declare `properties.scopeGroupId` (group ID, or null for root).
Exactly one inside and one outside arc must connect each boundary port.
The inside direction is the inverse of the exterior direction, according
to OMNeT++ NED semantics. A group gate can **never** silently become an
Ethernet/PPP port, have an index, synthesize a channel or skip an owning
compound level. Both source schema and post-adapter EngineIR enforce this.

Generated physical `inout` boundary gates carry exactly one
`properties.binding.mediaKind` from the pinned physical port family
registry (`network.ppp` or `network.ethernet`); they cannot be used as
functional input/output gates. A physical connection path crossing generated gates must contain **exactly
one** version-verified transmission channel: `inet.common.Cable` with
explicit `datarate`/`delay` for PPP, or `inet.node.ethernet.Eth100M`
for Ethernet. The two inner NED arcs must be explicitly channel-less.
This is **not** a synthetic cable through hierarchy: three local
connection records exist in the source, but only one is a physical
transmission channel. This follows the OMNeT++ kernel invariant prohibiting
two datarate channels on the same connection path. Missing or
duplicate gate-side connections, unverified media and cross-level
shortcuts are rejected. Only physical ports actually exercised in
same-SHA motor evidence may be called ENGINE_TESTED. Timed fault events
on generated physical boundary cables stay fail-closed until ScenarioManager
is independently verified for this port shape. Nested placement inside
arbitrary existing INET device types remains blocked.

Group parent/ownership cycles, invalid owners, fabricated INET types in
group metadata and modifications of hierarchy by protocol adapters are
blocked. This is not a claim that arbitrary INET compound internals can
be extended.

## Same-SHA pinned engine test

`tools/run_v3_compound_integration.py` contains twelve source-driven
cases for real OMNeT++ 6.4.0 / INET 4.7.0 verification, including
a specific scoped-name regression (subject to exact-HEAD engine proof):

- `compound-two-pods-positive`: a generated site compound containing
  nested *west* and *east* compound modules. Both contain an independently
  bound real `ActivePacketSource.out --> PassivePacketSink.in`.
- `compound-east-slow-control`: same source graph and seed, except east
  source is explicitly slowed from 0.7 seconds to 5 seconds.
- `compound-two-pods-scoped-names`: two *different* generated compound
  scopes each contain `source` and `sink` as repeated **local**
  NED instance names. The full INET/scalar module paths must remain
  different (`g_site.g_west.source` vs `g_site.g_east.source`).
  Duplicate names *within one scope* still fail before compilation.
  Previously, an overly global uniqueness check wrongly rejected
  these perfectly valid hierarchical models.
- `compound-ppp-direct-positive`: two INET hosts and a typed IPv4 configurator
  nested beneath site/physical-pod; a real PPP Cable and ICMP ping.
- `compound-ethernet-ppp-positive`: nested INET hosts/router with explicit
  IPv4 routes, Ethernet and PPP cables, plus actual end-to-end ICMP.
- `compound-cross-pod-positive`: a real INET ActivePacketSource feeds an
  east-pod PassivePacketSink via west output and east input boundary gates,
  each source-declared connection scoped at its correct NED compound.
- `compound-cross-pod-slow-control`: same source topology with an explicitly
  slower west source; independent packet observations must change.
- `compound-cross-ppp-positive`: cross-group real INET PPP host-to-host ping,
  via one explicit `Cable` transmission channel at site scope and two
  channel-less local NED boundary arcs.
- `compound-cross-mixed-positive`: real INET Ethernet-router-PPP ping, with
  the routed PPP leg passing through two generated inout group boundaries
  with only one Cable transmission channel on the full physical path.
- `compound-cross-mixed-missing-route`: identical explicit mixed-media
  hierarchy but an absent static route; negative L3 observations must fail
  rather than silently autoconfigure connectivity.
- `compound-cross-ethernet-positive`: real Ethernet inout gates across
  site-level east/west compounds, with the PPP router-to-server leg local
  inside west; one Eth100M transmission channel is explicitly authored
  at site scope and boundary arcs remain channel-less.
- `compound-cross-ethernet-missing-route`: the Ethernet cross-compound
  topology remains intact, but host A lacks a needed static route, so the
  independent engine assertions must record packet drops.

All cases must have independent raw replay, positive scalar assertions against
the full nested module paths, identical engine binaries and clean SHA.
They enter the same evidence release gate as the other registered proofs.
A source-only PASS does not count as engine verification.

The first real-engine attempt with three PPP Cable datarate channels
**FAILED** with `More than one channel with data rate found in the
connection path`. This was a real model defect, not an asserted PASS.
The boundary transmission-path validator now rejects this source topology
before execution and allows one explicit transmission channel only.

Sources: [OMNeT++ packet transmissions](https://doc.omnetpp.org/manual/ch-simple-modules#sec:simple-modules:packet-transmissions),
[OMNeT++ NED language – modules and connections](https://doc.omnetpp.org/manual/ch-ned-lang),
[OMNeT++ NED appendix – connection hierarchy](https://doc.omnetpp.org/manual/appendix-ned-ref),
[INET 4.7 queueing modules](https://inet.omnetpp.org/docs/4.7/users-guide/ch-queueing.html).

## 2026-12-07 – Scope-korrekt modulnamngivning

`EngineIR.validate_engine_ir` and the shared NED compiler formerly
rejected any repeated `nedName`, even when the modules lived under
different generated compound ancestors. OMNeT++ NED module names are
unique **within their parent compound scope**. This restriction
unnecessarily prevented reusable nested physical/functional subnetworks.

The validator now keys explicit names on `(parentGroup, nedName)`.
The renderer performs the final namespace check **per compound**,
including collisions with generated subcompound names. Absolute
`module_names` remain distinct and are still used for INI scopes,
INET configurator paths and native engine scalar evidence. Legacy
flat v1/v2 modules still share `parentGroup=None` and thus retain
their old global uniqueness rule. Naming-policy hashes, graph IDs
and source-document values are not rewritten.

**Falsification:** source-level tests in
`tests/test_compound_hierarchy.py` verify positive two-scope reuse
and negative same-scope duplicates, deterministic NED/INI after
reordering, full-path uniqueness and exact original graph preservation.
The added real-engine case
`compound-two-pods-scoped-names` requires complete run-identity
and independent raw scalar replay **on the commit that contains this
change**. Do not claim engine acceptance before that run passes.

Upstream: [OMNeT++ NED connections and module scopes](https://doc.omnetpp.org/manual/ch-ned-lang)
and [NED reference – submodules](https://doc.omnetpp.org/manual/appendix-ned-ref).



## 2026-12-08 – Explicit engine-side NED position, not UI coordinates

The canonical v3 `network.device` / `network.module` binding may now
declare an optional `nedPosition: {x, y}`, where both values must be
explicit bounded nonnegative integers (0–100000). The typed `EngineIR`
preserves the position as versioned **engine input** and the compiler
emits the exact NED annotation `@display("p=x,y");` for that submodule.
It participates in the canonical model naming hash. Changing drag/zoom/
zone layout in the graphical user interface **must not** change this
physical model input.

This lays a principled groundwork for physical wireless mobility and
radio placement, because INET modules may optionally initialize mobility
from NED `@display` position. It is **not** by itself a functioning Wi-Fi
radio, a declared PHY, a wireless association, a coverage prediction, or
an automatically inferred radio connection. INET requires an explicitly
configured radio-medium model for shared wireless connectivity; a
wireless device never acquires an Ethernet/PPP physical cable by virtue
of display proximity. A future real radio-model binding must provide
the medium/interface/mobility configuration and independently replay
real OMNeT++/INET runs with negative controls before receiving any
wireless capability claim.

Typed validation rejects malformed/missing/extra coordinate fields,
booleans, decimals, negative and unbounded values, and attempted NED
annotation injection. The adapter effect guard rejects mutation of
these source-owned coordinates by protocol plugins. Tests cover
source determinism, changed canonical model hash and unchanged
absolute module paths. The pinned real-engine `compound-two-pods-scoped-names`
case now also requires real INET acceptance of four explicitly authored
position annotations, under the **same-HEAD evidence gate**.

Sources: [INET 4.7 network configuration](https://inet.omnetpp.org/docs/4.7/users-guide/ch-networks.html),
[INET 4.7 interface differences](https://inet.omnetpp.org/docs/4.7/users-guide/ch-network-interfaces.html).


## 2026-12-08 – First stationary WLAN compilation contract

\`sim/inet_wireless_boundary.py\` now performs **source-only**,
fail-closed validation of a deliberately small INET 4.7.0 model:
\`WirelessHost\`, \`AdhocHost\`, and \`AccessPoint\` require one
root \`Ieee80211ScalarRadioMedium\` named \`radioMedium\`,
one explicitly configured \`numWlanInterfaces = 1\` each, a
source-authored \`nedPosition\`, and explicit per-node
\`StationaryMobility\` with \`initFromDisplayString = true\` **and**
\`updateFromDisplayString = false\`. Wildcard mobility settings,
alternate medium paths, unbound positions and nested/multi-radio
arrangements fail before NED emission. UI movement is not model movement.

This check never asserts association, RF path loss, received ICMP,
802.11 frame fidelity, or a supported executable wireless fact.
Typed IPv4/ICMP WLAN adapters and matched real-engine **positive and
negative** radio packet cases with independently replayed raw files
remain mandatory before any WLAN execution claim. Neither source
compilation nor a passing test of non-wireless engine scenarios
substitutes for these proofs.

References:
- https://inet.omnetpp.org/docs/4.7/users-guide/ch-networks.html
- https://inet.omnetpp.org/docs/4.7/users-guide/ch-80211.html
- https://inet.omnetpp.org/docs/4.7/api/types/inet.mobility.static.StationaryMobility.html


## 2026-12-08 – First real ad-hoc WLAN falsification suite (ENGINE PROOF REQUIRED)

\`tools/run_v3_wireless_integration.py\` now requires two pinned engine
runs using real INET 4.7.0 \`AdhocHost\`,
\`Ieee80211ScalarRadioMedium\` and \`Ipv4NetworkConfigurator\`:
a short-range positive (20 NED position units), and a very distant
negative control (89,820 units). Both use the same sourced UDP workload,
stationary mobility policy, seed, and no physical NED cables. The positive
must show sender **and** receiver application packet counters. The
negative must show sent packets but **zero** received packets. Every
case must pass the canonical runner and independent raw replay on the
*same* commit. The registered engine-proof coverage contract now
requires both cases, with no possible silent omission.

IMPORTANT: These source inputs are \`NOT_SEMANTICALLY_BOUND\` experimental
INI/NED overrides, not a new product-level, typed Wi-Fi interface/IPv4
adapter. The configured IPv4 auto-assignment in this isolated upstream
research test does not alter Sim's supported typed/manual IPv4 rules.
A passing radio experiment is narrow empirical evidence, not proof of
arbitrary Wi-Fi, AP association, vendor behavior, realistic RF calibration,
802.11 packet-level fidelity or product release readiness. Until the
new exact-commit real INET suite passes, even these two observed
radio outcomes remain unverified.

Upstream:
- https://inet.omnetpp.org/docs/4.7/users-guide/ch-80211.html
- https://inet.omnetpp.org/docs/4.7/api/types/inet.node.inet.AdhocHost.html


## 2026-12-08 – First typed, logical wlan0 + manual IPv4 / ICMP (engine-required)

INET \`AdhocHost\` exposes the logical \`wlan[0]\` interface and separately
the \`radioIn[]\` physical signal reception gate. They are **not**
interchangeable. The canonical v3 \`network.interface\` source may now
declare \`mediaKind: "network.wlan"\` and
\`binding: {"wlanIndex": 0}\`, only for the pinned INET 4.7.0
\`AdhocHost\` with \`numWlanInterfaces: 1\`.
\`sim/inet_wlan_interface_binding.py\` projects that index to INET
\`wlan0\`, without fabricating a gate, channel or cable. Duplicate logical
indices, non-integer/out-of-range indices, wrong model families, unbound
positions and invented physical WLAN cables fail closed.

The existing typed IPv4 \`network.ipv4.address@1\` contract can now
express **manual** WLAN addresses on \`wlan0\`. The existing versioned
\`network.traffic.icmp@2\` PingApp adapter admits source \`AdhocHost\`
for **this narrow experimental composition**. No new fact kind is
registered, no untyped IPv4-address inference is permitted, and static
routes on AdhocHost remain intentionally unbound. The old NED-only
research fixtures continue to exist separately.

The release-blocking exact-commit real INET matrix now demands two
**additional** typed cases: authored wlan0 IPv4 near/positive PingApp
replies and a distance-only far/negative control that still sends
PingApp requests but receives none. Engine-run byte provenance,
independent replay and the global coverage gate are mandatory. Until
these tests actually pass on HEAD, the typed combination is NOT
verified. Even after they pass, it does not prove AP association,
802.11 frame identities, RF calibration, vendor features or arbitrary
wireless media/topologies. Documentary visualizations remain separate
from observed engine packet effects.

Sources: https://inet.omnetpp.org/docs/4.7/api/types/inet.node.inet.AdhocHost.html
and https://inet.omnetpp.org/docs/4.7/users-guide/ch-80211.html


### 2026-12-08 – Raw-engine adversarial failure: connected route suppressed

The first typed ad-hoc ICMP near run on \`70fbbe4\` **failed**:
INET recorded 9 PingApp requests, 0 replies,
\`hostA.ipv4.ip.packetDropNoRoute:count = 9\` and 0 MAC transmissions.
The original untyped UDP *research* scenario had used the wildcard
\`**.netmaskRoutes = ""\` as part of its setup; copying it into the
manually addressed typed IPv4 fixture disabled connected interface
routes while \`addStaticRoutes=false\` correctly forbade invented
shortest-path routes. Successful Python compilation was therefore
not valid protocol evidence. The typed fixture no longer supplies the
conflicting wildcard, and \`sim/inet_ipv4_binding.py\` now rejects
a user-supplied suppression of the connected-route kernel policy.
The research-only upstream UDP fixture remains unchanged.

This is a fault diagnosis from preserved original \`.sca\`, INI,
manifest and native log, NOT a success claim. A new complete pinned
real-engine run and independent raw replay on the corrected SHA
must pass before acceptance.


## 2026-12-08 – First infrastructure AP-bridge/SSID experiment (proof pending)

The new independent research-only \`v3-infrastructure-evidence\` suite
contains two same-seed, same-topology real pinned INET 4.7.0 cases:
\`WirelessHost\` -> \`AccessPoint\` -> \`StandardHost\` UDP. Only the
AP-to-wired-host segment uses a real declared \`Eth100M\` cable between
\`ethg[0]\` interfaces. The station-to-AP RF segment is provided solely
by one explicit \`Ieee80211ScalarRadioMedium\` and source NED
positions, **never** a fictitious WLAN cable. The pinned physical port
contract for \`AccessPoint.ethg[]\` now recognizes a true INET Ethernet
gate; it is **not** a new WLAN port adapter.

The source declares full IEEE 802.11 station management
(\`Ieee80211MgmtSta\` + \`Ieee80211AgentSta\`) and AP management
(\`Ieee80211MgmtAp\`), not the simplified management models
that omit scanning/authentication/association. It pins the AP SSID and
the station's allowed \`defaultSsid\`. The two cases differ ONLY in
the station's SSID filter, apart from document identity and expected
delivery rubric. Both must show \`UdpBasicApp\` sent packets; only the
matching-SSID case may show the required \`UdpSink\` receptions, while
the mismatch must show zero receptions. \`GlobalArp\` continues to
be explicit and confined to this unbound upstream NED/INI research
fixture; neither normal ARP exchange nor RF path-loss calibration
is claimed.

**Evidence boundary:** App-layer delivery and a negative SSID filter
alone do NOT directly prove management association frames, successful
authentication state transitions or packet bytes. Therefore the
experiment's claim is narrowly **SSID-dependent observed UDP delivery
through a real upstream AP bridge**, not '802.11 association proven'.
A future real raw management-frame/event-vector capture is required
before any association-handshake claim. Until the exact-HEAD pinned
binary experiment and independent raw replay PASS, even the narrower
bridge/SSID delivery claim remains unverified.

Upstream references:
- https://inet.omnetpp.org/docs/4.7/api/types/inet.node.wireless.AccessPoint.html
- https://inet.omnetpp.org/docs/4.7/api/types/inet.node.inet.WirelessHost.html
- https://inet.omnetpp.org/docs/4.7/api/types/inet.linklayer.ieee80211.mgmt.Ieee80211MgmtAp.html
- https://inet.omnetpp.org/docs/4.7/api/types/inet.linklayer.ieee80211.mgmt.Ieee80211AgentSta.html


### 2026-12-08 – Independent association-agent counter falsification

After the first 70/70 successful real-engine experiment on
\`bfbfd3f\`, the preserved unmodified \`.sca\` files were inspected
rather than inferring an AP handshake from received UDP alone:

| INET upstream station \`wlan[0].agent\` raw scalar | Matched SSID | Wrong SSID |
|---|---:|---:|
| \`sentRequest:count\` | 3 | 40 |
| \`acceptConfirm:count\` | 3 | 0 |
| \`dropConfirm:count\` | 0 | 39 |
| \`UdpBasicApp packetSent:count\` | 36 | 36 |
| Wired \`UdpSink packetReceived:count\` | 36 | 0 |

The mandatory raw-evidence rubric is now **strengthened** to require
native agent request and accepted/rejected management confirmation
counters in **both** cases, in addition to UDP transmission/delivery.
No threshold was weakened, and the original SSID-only source delta
is preserved. A new complete, exact-commit pinned run is required
before claiming these newly mandatory signals passed.

**No false frame claim:** these are management-agent *count* results,
not a decoded association-request or association-response frame,
nor a complete state-machine or authentication proof. Recording and
decoding management frames (with observed AP/station addresses) is a
separate future validation step.

## 2026-12-08 – Independent native INET station-agent E/T/V sequence proof

The infrastructure Wi-Fi suite now requires a **separate, source-pinned
raw-vector inspector** (sim/verified_wifi_agent_trace.py), after the
engine-run manifest, SHA-256 integrity and independent raw replay succeed.
It reads only the verified original results/General-#0.vec bytes via a
bounded, no-follow file descriptor. It resolves the exact source station
through the compiled NED network type and the source node's NED name.
This rejects spoofed module names or missing/ambiguous vectors.

The positively matched SSID must have the exact sequence of native
INET 4.7 station-agent E/T/V request codes 1, 2, 4 (scan, authenticate,
associate), with matching accepted confirmations in the same code
order and nondecreasing simulation event/time and no rejected commands.
The association confirmation must predate the authored 5 s application
start. The mismatched SSID must issue only scanning requests, with
rejected scan confirmations and absolutely no accepted confirmation
or association request. The source fixture, SSID-only negative
difference, exact binary SHA and existing UDP assertions are unchanged.
All raw observed event numbers/timestamps and the source SHA are
retained in the suite report; every malformed code, missing signal,
invalid time, nonmonotone event or ambiguous declaration fails closed.

**Evidence boundary:** This is the actual INET management **agent
primitive timeline**. The code **does not claim** actual transmitted
802.11 association-request or response frame bytes, a MAC-level
packet flow, WPA/WPA2/WPA3 authentication or vendor fidelity. Those
claims require independent per-frame capture with endpoints/subtype.
A source-only pass is not proof; exact-HEAD pinned CI and full
coverage audit must pass to accept this incremental claim.

Upstream: https://inet.omnetpp.org/docs/4.7/api/files/src-inet-linklayer-ieee80211-mgmt-Ieee80211Primitives.msg.html

### Native .vec module name scope – diagnosed fail-closed regression

On the first raw trace gate, the strict parser correctly refused a
module name that began with the source compiler's NED package name
'sim.generated.' instead of the native engine's network instance name
'SimNetwork_...'. The production compiler returns a qualified
GeneratedModel.network_type; raw INET .vec signal declarations are
prefixed with the unqualified generated network instance name.
The integration call now drops **only** that static NED package qualifier
before appending the exact source station and wlan[0].agent. A source
regression test fixes this source-to-engine namespace projection.
No vector signal was ignored, fabricated, loosened or renamed to
satisfy the test. A new complete pinned real-engine run is mandatory.


## 2026-12-08 – First real 802.11 MAC header byte capture (independent proof pending)

INET 4.7.0 includes a native PcapRecorder at each NetworkInterface
with \`recordPcap\` / \`pcapRecorder[0]\`. The research-only v3 infrastructure
scenario can now be executed with an explicitly runner-owned,
bounded opt-in that writes two **classic, DLT 105 IEEE80211** files at the source-station \`hostA.wlan[0]\` and
\`accessPoint.wlan[0]\`. This requires no new engine binary, radio cable
or falsely registered SSID product fact. The two same-seed cases differ
only in the source station's SSID, not in topology or capture settings.
Native PCAP controls are NEVER accepted from a user-authored v3
`inetOverrides` setting: `UNSAFE_INI_SETTING` remains mandatory.
The trusted runner flag `--record-wifi-pcap` injects only two
source/INET-version-specific capture options, with exact file
paths and module identities recorded in the original run manifest.
The independent verifier recompiles that flag and replays *both*
original PCAP files and SHA-256 digests, in addition to the prior
scalar/vector/agent checks. Unexpected native capture files fail closed.

\`sim/pcap_wifi.py\` reads bounded immutable raw PCAP bytes and
decodes the true 802.11 Frame Control type/subtype and three original
MAC address fields, never a reconstructed source configuration.
Malformed/truncated files, non-802.11 link type, unreasonable sizes
and empty management captures fail closed. The integration harness
demands SHA-256 equality against the independently replayed
run's manifest for **both** capture sources. Positive source scenario
requires native probe/authentication/association frame types; the
negative wrong-SSID control must record scanning but no association
or authentication management frames. Until full pinned real INET
tests pass the new \`v3-infrastructure-pcap-evidence\` suite, these
are claims of required observations, not verified product capabilities.

**Interpretation boundary:** Native classic PCAP by itself does not
carry unambiguous per-record capture *direction*, independent air-hop
causal delivery or WPA security proof. The 802.11 header MAC
transmitter and receiver are genuine original frame bytes, not
proof that a given recorder was the radio transmitter. Future
Radiotap/PCAPng or per-frame event evidence is still needed for
stronger direction and signal fidelity.

Upstream INET 4.7:
- https://inet.omnetpp.org/docs/4.7/api/types/inet.networklayer.common.NetworkInterface.html
- https://inet.omnetpp.org/docs/4.7/api/types/inet.common.packet.recorder.PcapRecorder.html
- https://inet.omnetpp.org/docs/4.7/users-guide/ch-collecting-results.html


### Adversarial correction: protected result ownership

The first PCAP implementation attempt was correctly rejected by the
source-only test suite: the fixture tried to include native
\`recordPcap\` in the user's \`inetOverrides\`, which the existing
\`sim/compiler.py\` rejects as \`UNSAFE_INI_SETTING\`. The test failure
was real and was **not** bypassed. The implementation was replaced
with an explicit trusted runner opt-in throughout compiler, runner,
manifest and independent replay. Only the runner writes the recording
INI. The source document remains unable to choose output paths,
file format, recorder mode or native packet filter.


### Native FCS serialization requirement exposed by the real engine

The first runner-owned PCAP run on commit \`6992b18\` failed
**inside INET's original PcapRecorder**, before any application
traffic, because an \`Ieee80211FcsTrailer\` in default \`declared\`
mode has no real 32-bit FCS bytes to serialize.
This is not a missing motor binary or a false proof result.
The pinned INET 4.7.0 Ieee80211Mac model explicitly supports
\`fcsMode = "computed"\`; the native PCAP showcase also requires
computed packet checksums.

Only the trusted \`--record-wifi-pcap\` opt-in now emits
\`*.hostA.wlan[0].mac.fcsMode = "computed"\` and the matching AP
MAC option, with \`**.checksumMode = "computed"\` to serialize
encapsulated payloads. Normal runs retain their unmodified defaults.
Recorded and non-recorded runs are **not interchangeable**:
the capture scenario intentionally exercises computed-FCS behavior.
New real binary runs, exact SHA replay, positive and negative
management frame observations and regression tests remain mandatory
before any validated claim.

References:
- https://inet.omnetpp.org/docs/4.7/api/types/inet.linklayer.ieee80211.mac.Ieee80211Mac.html
- https://inet.omnetpp.org/docs/4.7/api/whatsnew.html


## Native radio-level causal arrival, not just duplicated WLAN PCAP

The bounded Wi-Fi infrastructure PCAP cases now also use the trusted
runner's native **kernel eventlog**. The first run exposed a real
test design problem: the existing shared evidence harness mandated
at least one declared **Ethernet** cable SendHop whenever eventlogging
was enabled. That is correct for normal positive Ethernet tests but
contradicts the wrong-SSID negative case (no wired packet delivery).
The harness now demands an explicit and stricter
\`eventlog_cable_policy\`: default \`require-received\` retains all
previous positive proofs; the wrong-SSID case explicitly requires
\`require-absent\` (zero physically source-bound cable sends or
receiver-module arrivals). There is **no** skip/optional mode.

The SHA-verifier authenticates the unchanged original \`sim-kernel.elog\`
bytes against the runner manifest and replay report. New independent
\`sim/verified_wifi_radio_hops.py\` matches the *real* OMNeT++:
- \`MC\` module ancestry: exactly source-bound WirelessHost, AccessPoint,
  their \`wlan[0]\` and pinned \`Ieee80211Radio\` modules;
- \`GC\` input gates and \`BS\` original WirelessSignal message-ID,
  tree-ID, class and name on the actual sending radio;
- \`SD\` direct send to the opposite network node's real \`radioIn[0]\`,
  with \`SH\` traversal via that node and its \`wlan[0]\`;
- \`ES\` kernel scheduled arrival with the same message-ID, source radio,
  destination radio, causal send event and strictly checked propagation
  timestamp;
- a later, independent \`E\` event at the exact **destination radio
  module**, with the same message-ID/cause/arrival time and higher
  event number.

Every WirelessSignal in this exact bounded scenario must have a
matching executed destination event. The matching SSID case must
show \`Auth\`, \`Auth-OK\`, \`Assoc\`, \`AssocResp-OK\` flowing in the
correct directions and causal sequence before UDP start. Wrong-SSID
must show repeated \`ProbeReq\` and **no** authentication/association
signals or wired-cable delivery. Original radio-signal count must
match each original MAC PCAP file's packet count (aggregate integrity
comparison, NOT identity joined to PCAP bytes).

**Crucial limit:** A real OMNeT++ kernel dispatch to the opposite
radio module is *not automatically* successful MAC decoding, RF
signal-strength calibration or real-world air delivery. The earlier
802.11 PCAP data proves MAC header bytes independently, but PCAP
contains no native OMNeT++ message IDs. This adds a verified causal
**kernel module-hop** without falsely claiming a packet-ID join
to serialized PCAP frames, receiver MAC acceptance or WPA.

Reference: https://doc.omnetpp.org/manual/appendix-eventlog-file-format


## Native 802.11 MAC upper/lower boundary – raw scalar and E/T/V proof

INET 4.7.0 documents \`Ieee80211Mac.packetReceivedFromLower\`,
\`packetSentToUpper\` and \`packetDropped\`. The real infrastructure
AP/STA PCAP + eventlog suite now additionally reads exact
\`results/General-#0.sca\` and \`results/General-#0.vec\` bytes
**after** independent full engine replay and SHA checks. A separate
bounded verifier (\`sim/verified_wifi_mac_boundary.py\`) resolves only
the two source-bound \`wlan[0].mac\` modules and actual sender/sink
\`app[0]\` scalars. Each native MAC scalar \`...:count\` must match
exactly its corresponding E/T/V \`...:vector(packetBytes)\`
sample length; missing/duplicate signal, invalid packet lengths,
nonmonotone native event/time, fake modules and absent raw SHA fail
closed. E/T/V timestamps of the AP's forwarded data must fall in
the original 5–14 s authored application window.

**Previously manually observed** in the actual 2026-12-08 INET
raw engine case (72/72 predecessor):
- Correct SSID: AP \`packetReceivedFromLower:count=42\`,
  \`packetSentToUpper:count=36\`,
  \`packetDrop:count=0\`; wired UdpSink receives 36.
- Wrong SSID: AP \`packetReceivedFromLower:count=80\`,
  \`packetSentToUpper:count=0\`,
  \`packetDrop:count=0\`; wired UdpSink receives 0.
- The station's MAC also receives native lower-layer packets in
  both cases; its own upper-boundary counter is zero in this
  one-directional UDP fixture.

**Interpretation:** A wrong station SSID does NOT imply MAC's
\`packetDropped\` counter is incremented. Probe/beacon exchanges
are received at MAC even without an accepted station association,
and the agent's negative SSID filter prevents the UDP data
path from becoming operational. A positive \`packetSentToUpper\`
is genuine INET MAC **upper interface emission**, not necessarily
per-frame IEEE 802.11 CRC acceptance independently proven for
every radio signal. There is still no direct join of a particular
PCAP frame byte sequence to a native radio message ID, MAC event,
or UDP sink packet. The new suite assertion is therefore deliberately
named \`NATIVE_INET_WIFI_MAC_UPPER_BOUNDARY_VECTOR_AND_SCALAR_ONLY\`,
with explicit \`individualFrameAcceptedByMacVerified=false\`,
\`perFrameRadioToMacIdentityVerified=false\`, and
\`malformedFrameDropBehaviorVerified=false\`. Separate corrupted-FCS
negative tests would be necessary to claim validated MAC drop
behavior rather than merely zero recorded drops.

Upstream:
https://inet.omnetpp.org/docs/4.7/api/types/inet.linklayer.ieee80211.mac.Ieee80211Mac.html


## Native INET Arp over real infrastructure WLAN (new mandatory binary probe)

Unlike the earlier research path, this separate, source-authored
experiment explicitly substitutes \`inet.networklayer.arp.ipv4.Arp\`
for \`GlobalArp\` on actual INET WLAN and wired host. It retains
the original topology, one real AP→wired-node Eth100M cable,
common seed, full STA/AP management, timed UDP source and
SSID-matched/SSID-mismatched negative control. **No source-authored
PCAP setting** is permitted. The trusted runner independently opts
into real Wi-Fi DLT105 PCAP plus bounded native kernel event logging.
Ethernet DLT1 capture is deliberately disabled in this experiment,
because the pinned INET engine cannot serialize the AP's ARP bridge
frame FCS under this configuration.

The new \`sim/verified_wifi_arp_wire.py\` requires the original
scalar file to show the *runtime* \`Arp\` type on the exact station
and recipient modules, exact ARP resolution/request/reply counters
and corresponding real E/T/V samples, with 28-byte ARP packet
lengths, valid ordering and no ambiguous evidence. The runtime
suite requires original SHA digests and independent verifier replay,
actual source-bound 802.11 LLC/SNAP RFC826 request/reply byte
captures at both recorded WLAN interfaces, and zero such
frame activity and cable hops under the wrong-SSID control.
**Matching original Wi-Fi PCAP frame payloads are not independent
proof of a causally tracked ARP exchange or a unique radio
message ID**, even when true wired-cable kernel arrivals exist. This stays explicitly research-only, until
the full real-engine gate and negative control pass.

Source: INET 4.7 user guide, IPv4/ARP; AccessPoint native L2 bridge.


### Native Ethernet FCS serialization – falsified adjustment and alternative proof

The first ordinary-ARP research case \`08afaa0\` failed when INET's
AP Ethernet \`PcapRecorder\` attempted to serialize a declared-only
Ethernet FCS. Attempting to force \`EthernetInterface.fcsMode =
"computed"\` in opt-in PCAP mode on \`19ef914\` failed with the
**same original engine exception**. The ineffective change is
**reverted**, along with its test; no falsely passing claim is retained.

I inspected the actual original native Wi-Fi DLT105 PCAP from the
failed run. It already contained a real IEEE 802.11 data frame,
LLC/SNAP EtherType 0x0806 and 28-byte RFC826 ARP Request from
10.0.0.1 to 10.0.0.2 at t=5.000050s. The Ethernet recorder itself
failed before committing its intended bytes.

New \`sim/verified_wifi_arp_pcap.py\` instead interprets exactly
the **original, SHA-bound, real 802.11 data-frame bytes** from
the station and AP. The fail-closed decoder handles MAC header
length/ToDS/FromDS/QoS and validates LLC/SNAP and RFC826 ARP
request/reply opcode, sender/target hardware/IP fields. The
positive scenario requires reversed original ARP header candidates
from both native Wi-Fi PCAPs, a real Arp sender/recipient E/T/V,
and independent kernel cable-hops with received events on the
physical AP→wired cable. The wrong-SSID scenario must not record
any native 802.11 ARP data frames, Arp reply at the wired node,
wired app packet or kernel cable-hop.

**Interpretation:** Two network interface PCAP streams can contain
identical observed frame bytes. This does not independently prove
MAC reception, individual ARP request-to-reply causality, or
one-to-one radio kernel message ID ⇄ ARP payload identity.
No raw Ethernet PCAP proof is claimed for this experiment.

Reference: https://inet.omnetpp.org/docs/4.7/api/types/inet.linklayer.ethernet.basic.EthernetInterface.html


### Wrong-SSID native Arp negative control: no request is emitted

The first complete, successful native ARP + Wi-Fi PCAP positive
engine case on \`fee9ddf\` showed the real STA module emitted **one**
original Arp Request, the wired recipient emitted **one** original
Arp Reply and the wired UDP sink received **36** packets. Both
original 802.11 PCAP files contain RFC826 ARP Request/Reply
bytes (including a duplicated original request). This positive
case **passed all independent SHA, E/T/V, native scalar and NED
runtime type checks**.

The native, wrong-SSID control ran without an engine crash but the
initial research **rubric itself** was wrong. It required an ARP
Request even from a station that had never associated. The original
run reports **0** for STA \`arpRequestSent\`,
\`arpResolutionInitiated\`, \`arpResolutionCompleted\`,
recipient \`arpReplySent\`, original 802.11 ARP data frames,
wired sink UDP packets and physical wired-kernel hops. Those
are coherent **negative** observations, not missing expected
successful traffic. The negative rubric and independently replayed
ARP parser now **require exactly zero** for each forbidden
operation instead of permitting ARP network activity.

This is not a reduction in a positive proof threshold: the
matching-SSID case still requires at least one actual native
28-byte request, one reply, one completed resolution, genuine
802.11 frame bytes and delivered UDP traffic.


## Pinned INET 4.7.0: verified AP FromDS Address3 source-rewriting limitation

A new adversarial test first required the 802.11 FromDS=1
**original source** MAC in Address3 to agree with the
RFC826 ARP sender MAC in the embedded LLC/SNAP payload. This is
the relevant IEEE 802.11 three-address semantic, so the test
must not be silently relabeled a successful link-layer fidelity
proof when the actual native recording contradicts it.

The **real, SHA-authenticated** 802.11 DLT105 PCAP from the ordinary
\`Arp\` positive bridge case showed:

| Source-bound original octets | STA uplink ARP Request | AP downlink ARP Reply |
| --- | --- | --- |
| ToDS / FromDS | 1 / 0 | 0 / 1 |
| Receiver Address 1 | AP \`0a:aa:00:00:00:01\` | STA \`0a:aa:00:00:00:03\` |
| Transmitter Address 2 | STA \`0a:aa:00:00:00:03\` | AP \`0a:aa:00:00:00:01\` |
| Address 3 | broadcast \`ff:ff:ff:ff:ff:ff\` | **AP \`0a:aa:00:00:00:01\`** |
| Actual RFC826 ARP sender MAC | STA \`0a:aa:00:00:00:03\` | **wired host \`0a:aa:00:00:00:04\`** |

The discrepancy is now independently traced to the **exact
pinned upstream INET 4.7.0 C++ source**, not guessed from a
successful UDP count:

\`src/inet/linklayer/ieee80211/mac/Ieee80211Mac.cc\`,
\`Ieee80211Mac::encapsulate()\`, access-point branch:

\`\`\`cpp
if (mib->bssStationData.stationType == Ieee80211Mib::ACCESS_POINT) {
    header->setFromDS(true);
    header->setAddress3(mib->address);
    header->setReceiverAddress(destAddress);
}
\`\`\`

Here \`mib->address\` is the AP's own MAC. The original
RFC826 ARP payload retains the *different* wired peer's
sender MAC. Accordingly the version-specific source-bound
research proof now **requires and exposes this observed
rewriting**, rather than declaring transparent 802.11 MAC
source forwarding to be correct or replacing the real
native bytes with a synthetic frame.

The evidence reports
\`transparent80211SourceMacFidelityVerified=false\` and
\`pinnedInet47ApAddress3RewritingObserved=true\`
(positive case). A deliberately positive L2 source fidelity
claim would **fail on this pinned engine**; any separate
standards-conformant implementation or INET version upgrade
needs a fresh, independent byte-level test. The confirmed
native local ARP request/reply, completed resolution,
SSID-negative isolation, wired kernel cable arrivals
and 36 UDP deliveries remain legitimate, *narrower* claims.

Pinned upstream source:
https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/linklayer/ieee80211/mac/Ieee80211Mac.cc

IEEE 802.11 Address3 source semantics:
https://web.mit.edu/6.263/www/802_11tut.pdf


## Projected local NED-name collisions (2026-12-08)

`EngineIR` uses explicit `nedName` when supplied and otherwise derives a local instance name `m_<sha256(identity)[:12]>`. Generated compound instances use `g_<sha256(group identity)[:12]>`. Both classes occupy **the same child-name namespace in their immediate NED scope**. Previously, validation checked only conflicts between two explicit module names and missed an explicit module shadowing an implicit module alias or a generated group alias. This could accept a source graph that compiles into conflicting OMNeT++ NED instance names. The model now validates all **projected** module aliases and generated compound aliases together by `(parentGroup, projectedName)`, fail-closed with `DUPLICATE_NED_NAME`. An identical leaf alias in two different NED scopes remains valid; IDs, source facts, vendor bindings and protocol behavior are unchanged.

New adversarial tests cover legacy-flat automatic versus explicit aliases, nested module alias shadowing, generated compound alias shadowing, and positive re-use of an identical leaf alias in a separate NED scope. This is a source/EngineIR structural correction, **not** by itself native engine-delivery evidence or a change to the OSPF physical-reconnect blocker.
