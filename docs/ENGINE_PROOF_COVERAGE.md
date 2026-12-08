# Sim – bevisstyrt protokollregister och releasekontroll

Datum: 2026-12-06. PR #3 ska fortsatt vara Draft.

## Varför en ny release-grind behövs

Ett protokoll kan få en deklarerad faktatyp, ett Python-bindningskontrakt
och gröna enhetstester utan att någon verklig
OMNeT++/INET-motor någonsin har bearbetat dess trafik.
Det räcker inte för en nätverkssimulator avsedd för felsökning
eller utbildning. Skillnaden mellan **källkodsmässig
representation**, **körbart motorstöd** och **uppmätt
verklighetsnära beteende** måste vara maskinellt kontrollerbar.

## Versionerat källkontrakt

`capabilities/engine-proof-coverage-v1.json` innehåller
**alla exakt registrerade exekverbara faktatyper**, varje
relevant motorrapport och förväntat antal testfall.
`tools/audit_engine_coverage.py --mode static` jämför
källkatalogen med `GRAPH_BINDINGS` och avvisar borttagna,
dubblerade eller oregistrerade faktatyper/sviter.

## Verklig motorgrind

Efter de versionslåsta OMNeT++ 6.4.0/INET 4.7.0-körningarna
kräver `--mode engine` följande samtidiga invarianta bevis:

- Alla i manifestet förväntade svitrapporter finns på aktuell commit.
- Antal positiva, negativa och belastningsfall stämmer exakt.
- Varje funktionellt fall har passerade, entydiga
  skalär-assertioner och verifierad oberoende råreplay.
- Råfils- och manifest-SHA-256 är deklarerade; engine-binärernas
  SHA-256 är identiska mellan samtliga testfall.
- Ett uppmätt positivt scenario kan bara styrka
  `network.*@version` om dess eget `document.json` matchar
  råkörningens ursprungs-hash och dess faktalista innehåller
  just den faktatypen.
- Varje typ som är *körbar* enligt `GRAPH_BINDINGS`
  måste finnas i minst ett sådant faktiskt positivt motortest.
- Ett faktiskt observation-only-skaltest redovisas tydligt
  och får inte byta skepnad till ett funktionellt PASS.

Ny motoradapter utan exekverat bevis måste alltså ge rött
CI-resultat, inte bara en ny knapp i gränssnittet.

## Exekvering

Källkontrakt:

`python3 tools/audit_engine_coverage.py --mode static`

Verkligt motortest (efter att sviterna har körts):

`python3 tools/audit_engine_coverage.py --mode engine --evidence-root /path/to/runner-temp --commit <exakt-40-teckens-HEAD-SHA> --output /path/to/coverage-report.json`

Det producerade protokollet dokumenterar vilka faktatyper som
faktiskt styrkts och hur många fall som granskats. Det sparas
bland övriga hashade evidensartefakter.

## Kända avgränsningar

Bevisgrinden kan inte visa att *alla* giltiga topologier
fungerar, att Cisco IOS eller FortiOS motsvaras av generiska
INET-modeller eller att framtida protokoll redan finns.
Den är ett **minimikrav på efterprövbar verifiering**, inte
en utsaga om generell Packet Tracer-ekvivalens.
En positiv OSPF `instance@2`-konfiguration i ett
enområdesnät är exempelvis inte ett komplett
ABR-/multi-area-bevis.

Ingen merge eller produkt-release bör ske enbart för att
denna matris blir grön; även licens, säkerhet, omfattning,
verklig utrustningsfidelitet och reproducerbar byggkedja
måste godkännas separat.

## Tidslinjebunden felinjektion som ny körbar familj

Efter att `network.fault.link-down@2` har registrerats
måste det finnas ett **positivt motortest av själva
länkavbrottets effekt**, inte endast ett lagrat felobjekt.
Den typade faktan äger en fysisk länk och en tidpunkt.
`v3-fault-evidence` innehåller ett verkligt fall utan
fel och ett med fel, där nätverk, frö, protokollfakta,
PingApp och topologi är oförändrade. Ett giltigt
felutfall kräver uppmätt *partiell* paketförlust
när ScenarioManager bryter kabeln. Originala
`document.json`, individuella råresultathashar
och pinned motorbinärer kontrolleras av samma
generella release-grind. Fall och faktaregister
har uppdaterats tillsammans för att undvika
grön CI där arkitekturen bara låtsas stödja fel.


## Typed WLAN extension – release gate

The required \`v3-wireless-evidence\` suite contains **four** cases:
two original upstream NED/INI ad-hoc near/far UDP research controls
and two new typed \`network.wlan\` \`wlanIndex=0\` manual-IPv4/PingApp
near/far controls. These cases are independently replayed against
pinned OMNeT++/INET binary hashes at the exact revision and checked
by \`tools/audit_engine_coverage.py --mode engine\`. The suite is
mandatory even though it does **not** create a new registered fact kind.
A green source-only test is not a valid engine proof.


## Native infrastructure Wi-Fi proof gate (research only)

The \`v3-infrastructure-evidence\` suite is **mandatory** and includes:
\`infrastructure-ssid-matched-udp-positive\` (source sends and wired
sink receives) plus
\`infrastructure-ssid-mismatched-udp-negative\` (source still sends but
wired sink receives zero), both with identical pinned INET 4.7.0
AccessPoint/WirelessHost/Ethernet source apart from station SSID filter.
Both require SHA-linked raw engine observations and independent replay.
Neither test creates a typed Wi-Fi SSID fact, claims physical association
frames, nor upgrades discovery labels to verified protocol coverage.

## SHA-bound native station-agent E/T/V evidence requirement

Each mandatory infrastructure case must independently prove exact
station-agent request/accept/reject code order from SHA-verified
original INET .vec bytes, not just aggregate scalar counts. The
positive SSID case proves native scan/authenticate/associate
**agent commands and confirmations** before application traffic;
the negative SSID case proves scan-only retries and zero accepted
confirmations. This additional check is fail-closed inside the
same real integration runner after independent raw replay. The
suite remains an upstream research scenario, not a fully registered
SSID product adapter or a decoded 802.11 MAC frame proof.


## Native IEEE 802.11 header byte-capture release gate

The source-only infrastructure MAC research test has **two**
additional release-blocking real INET cases under
\`v3-infrastructure-pcap-evidence\`. Both require the original
source-bound station and AP PCAP files, SHA-256 verification against
independently replayed engine manifests, bounded strict
DLT_IEEE802_11 parsing, genuine management subtype and MAC header
bytes. One case has matched SSID; the wrong-SSID control must not
show authentication or association frames. This does not register
an executable 802.11 vendor/security fact or assert WPA.

## Wi-Fi eventlog radio path study (raw exploration gate)

Both existing native WLAN PCAP proof cases now additionally request the
trusted runner's bounded `record-eventlog=true` option, which emits the
original `results/sim-kernel.elog`. This does **not** make a packet-hop
or air-delivery claim. The runner and independent verifier must first
confirm the exact original eventlog SHA-256, 16 MiB ceiling and complete
SimulationEnd record. Analysis of native `MC/E/BS/ES/SD` records will then
determine whether a source-bound radio TX -> medium -> destination-radio
receive chain with unambiguous per-message identity exists. PCAP files at
two interfaces may contain duplicates of the same captured bytes; matching
them alone cannot prove a radio reception. This gate keeps the difference
explicit and does not change compiled OMNeT++/INET binary artifacts.


## Native Wi-Fi kernel radio SendDirect / receiver-event proof gate

Both mandatory \`v3-infrastructure-pcap-evidence\` cases now additionally
require actual hashed OMNeT++ \`.elog\` E/BS/SD/SH/ES cause-and-effect,
with explicit source-bound module ancestry, true peer radioIn gates,
unaltered message ID, strictly checked simulated arrival time and an
executed receiver radio-module event. Matched SSID requires a timed
and directionally correct Auth/Auth-OK/Assoc/AssocResp-OK sequence.
Wrong-SSID requires scan-only radio signals and zero source-bound
**Ethernet** cable crossings, but must still prove native wireless
send/receive dispatches. Reused static/fabricated counter or PCAP
bytes alone cannot pass this gate. This is native kernel packet
dispatch, not complete MAC receiver acceptance or WPA security proof.


## Mandatory same-commit MAC upper-boundary raw-vector proof

The existing two source-only 802.11 infrastructure-PCAP real-engine
cases additionally require SHA-pinned native \`.sca\` scalar counts
to agree with each \`.vec\` lower/MAC-upper/drop packet-length signal.
The matched SSID positive case requires observed AP-MAC upper-layer
packets in the authored UDP send interval and matching wired sink
packet counts. The wrong-SSID negative case requires genuine MAC
lower-layer receive activity but zero upper-layer data forwarding
and zero wired sink reception. This is native upper-boundary
telemetry and **not** per-frame decoder/FCS acceptance proof.


## Version-pinned native local ARP infrastructure release gate

New **v3-infrastructure-native-arp-evidence** suite, two compulsory
positive/negative cases in the same seed and model. This changes
only a research-mode ARP source override from \`GlobalArp\` to
real INET \`Arp\`, with only the station SSID differing across
controls. It requires actual NED runtime module identity
and native 28-octet ARP request/reply E/T/V samples, matching
scalar counters and original, SHA-verified DLT105 802.11
LLC/SNAP ARP Request/Reply bytes at both station/AP WLAN
interfaces. Wired cable traversal is independently verified
using kernel E/BS/SH/ES events, and the positive case now separately
requires source-bound native DLT1 Ethernet PCAP recordings from **both**
declared ends of the AP-to-host cable. Exact RFC826 28-octet payloads
must agree with the captured 802.11 request/reply and have unique full
Ethernet frame hashes on both cable ports. The wrong-SSID case must
fail to reach the wired receiver or emit any 802.11 ARP data frames.
INET 4.7.0 creates a **0-byte headerless recorder output** when there
is no Ethernet frame. This output is NOT a valid PCAP, and the
negative case explicitly records incomplete Ethernet evidence, not
a PCAP-derived claim of zero traffic. The negative gate therefore
continues to require separate native kernel/ARP/WLAN observations.
This is not proof of physical RF fidelity, WPA, or per-packet unique
radio/ARP/PCAP causal identity.


## Explicit IEEE80211 Address3 fidelity boundary for pinned native-Arp case

The real engine gate for \`v3-infrastructure-native-arp-evidence\`
must **not** treat native IPv4/ARP reachability or copied raw
RFC826 payload as proof of transparently preserved original
MAC source identity in 802.11 FromDS data headers.
The current pinned upstream \`Ieee80211Mac::encapsulate()\`
AP branch writes \`Address3=mib->address\`, observed as AP's
own MAC in the native ARP Reply while the original RFC826
ARP sender remains the wired host's distinct MAC.
The two distinct address observations must be recorded,
not conflated. Positive/negative requirements for native
\`Arp\` module, packet counters/vectors, LLC/SNAP ARP octets,
radio/kernellog events, and UDP receipt all remain mandatory.
Claims are bounded to *working INET native ARP research
path* with \`transparent80211SourceMacFidelityVerified=false\`;
a standards-fidelity assertion remains unproved.


## Adversarial raw RFC826 cross-medium timeline consistency gate

The native-Arp positive scenario must have one **common original
RFC826 request/reply payload pair** across the two separately source-bound
802.11 recorder outputs. Merely finding *different*, internally
plausible ARP exchanges in each recorder is insufficient. Identical
byte streams still do not constitute independent receiver observations.

For that common payload pair, **both** declared Ethernet cable-end
PCAPs must independently contain one complete request and one complete
reply with identical original RFC826 bytes, coherent source/target
addresses and matching full Ethernet frame SHA-256. A new conservative
PCAP time-window condition rejects any evidence without the ordered
sequence:

1. Wi-Fi uplink ARP request.
2. Ethernet request at **both** cable-end recorders.
3. Ethernet reply at **both** cable-end recorders.
4. Wi-Fi downlink ARP reply.

Microsecond/nanosecond native PCAP timestamps must be valid; reversed,
out-of-order, ambiguous, truncated, misattributed and mismatched frames
fail closed. The gate is recorded as
`CONSISTENT_NATIVE_RFC826_CROSS_MEDIUM_PCAP_TIMELINE_ONLY`.
It verifies an observed ordering **only**, not packet-instance identity,
physical cable delivery, independent Wi-Fi receiver acceptance or
an unbroken radio-to-Ethernet causal chain. Those claims remain false.
The wrong-SSID negative control cannot obtain a positive timeline.


## Pinned native 802.11 frame FCS integrity gate

The native-ARP research case consumes original DLT105 802.11 PCAP
recordings from INET 4.7.0. The pinned recorder is configured to
export a four-octet little-endian 802.11 FCS on every frame; native
recorded test vectors have matching IEEE 802.11 CRC-32 over all octets
preceding that FCS. The bounded ARP interpreter must validate this
CRC-32 for **every** recorded frame, including management/control
frames, before deciding whether any original LLC/SNAP ARP data frames
are present. A damaged SNAP header must not silently be counted as
absence of ARP in a negative SSID control.

PCAP record truncation, omitted/mismatched FCS, fragmented, protected
or null-data frames posing as plain, whole ARP data units fail closed.
Both WLAN source-bound owners must report full validated FCS counts
before a common RFC826 payload candidate can be considered. Native
FCS presence is an explicit requirement for this **pinned INET
recorder**, not a universal assertion about every DLT105 PCAP capture
in other tools or hardware. IEEE 802.11 CRC-32 detects accidental
byte corruption; it is **not** cryptographic authenticity, proof of
receiver-side MAC acceptance, RF fidelity, or unique packet identity.


## Pinned native Ethernet FCS integrity gate (complements 802.11 FCS)

The same positive `v3-infrastructure-native-arp-evidence` pinned
INET 4.7.0 research run exports **DLT1 Ethernet with original 4-byte
little-endian FCS** on the AP wired interface and wired host interface.
The original archived positive run contains **38 original frame
records on each cable-end recorder** (including 2 ARP frames per port),
and all 76 original Ethernet frames independently pass CRC-32 over
the preceding Ethernet bytes. In the archived wrong-SSID control both
Ethernet recorder files are exactly zero bytes and have **no valid
PCAP header**; they cannot support a positive FCS verification or
PCAP proof of zero packets.

To avoid incorrectly asserting that every Ethernet PCAP contains
FCS, the general DLT1 parser's default behavior is preserved. The
positive native-ARP research case explicitly invokes an opt-in
`require_pinned_inet47_original_fcs` check on the **original,
SHA-bound PCAP from both source-bound cable ports**. It checks full
capture length and CRC-32 of **every recorded Ethernet frame**
(including non-ARP), then verifies the parsed RFC826 observations
remain identical to the already independently replayed originals.
The negative case records FCS evidence as **unavailable**, not as a
verified zero-frame PCAP.

Tampering with native destination/source MAC, ARP bytes, non-ARP
payload or any FCS must fail even when the file SHA-256 has been
recomputed; intentional capture truncation, absent FCS, and empty
recordings must also fail the positive gate. CRC-32 validates bytes
under the pinned recorder convention only: it is **not**
cryptographic authenticity, independent cable-delivery observation,
unique packet-instance causality, or general Ethernet vendor fidelity.


## Dual-source WLAN-to-Ethernet original PCAP timing gate

The native RFC826 candidate is selected by the **unique common
request+reply byte payload and BSSID across the two WLAN source owners**.
The comparison retains the separately SHA-bound original request and
reply observation records for BOTH `host-a` and `access-point`. It
rejects multiple plausible repeated pairings on either recorder;
merely finding one possible match on the other recorder is not
sufficient. The selected candidate's original AP/ARP source metadata
comes from the uniquely selected pair, **not** from an earlier
unrelated transaction in the host recorder.

The positive cross-medium condition now checks the full original
chronology across all FOUR source-bound PCAP owners:

1. Both WLAN recorder request timestamps occur before the earliest
   wired-Ethernet cable-end request.
2. Both wired-Ethernet requests precede both wired replies.
3. Both wired replies precede the earliest WLAN recorder reply.
4. Each WLAN owner's own original request precedes its reply.

Original PCAP microsecond/nanosecond precision is preserved. The
result records `wifiRequestTimeSecondsByOwner`,
`wifiReplyTimeSecondsByOwner`, and
`bothSourceBoundWlanRecorderTimelinesVerified=true`. These are
necessary **consistency conditions**, not proof of causal packet
forwarding, independent RF reception or unique retransmission
identity. A syntactically valid second WLAN capture with correct
RFC826 bytes but *inconsistent* original timestamps must fail closed.

The RFC826 packet shape and the 802.11 MAC header/address layout
were cross-checked against the independent standards and the pinned
INET 4.7 API:

- https://www.rfc-editor.org/rfc/rfc826
- https://inet.omnetpp.org/docs/4.7/api/types/msg-inet--Ieee80211DataHeader.html
- https://inet.omnetpp.org/docs/4.7/users-guide/ch-80211.html


## Pinned infrastructure ARP L2 envelope fidelity (DLT105 + DLT1)

Original SHA-checked native INET 4.7.0 PCAP inspection established
for this *specific untagged wired/AP infrastructure research fixture*:

- Uplink Wi-Fi ARP request: 802.11 **ToDS** station-to-AP uses
  receiver Address1 = AP BSSID (unicast) while **destination Address3
  is Ethernet broadcast** `ff:ff:ff:ff:ff:ff`. The ARP request
  sender MAC matches the station's 802.11 transmitter/source. RFC826
  request's target hardware field is zero.
- Both DLT1 Ethernet cable-end recordings: the original RFC826
  request is a **broadcast Ethernet frame** from the station MAC,
  **without VLAN tagging**.
- Both DLT1 Ethernet cable-end recordings: the reply is a **unicast
  Ethernet frame** to the requesting station's MAC, from the wired
  host's original RFC826 sender MAC, without VLAN tagging.
- Downlink Wi-Fi ARP reply: **FromDS** AP-to-station, recipient
  Address1 is the requesting station. The pinned INET 4.7.0 AP still
  rewrites Address3 to its own MAC; transparent original wired
  Ethernet source MAC preservation is NOT claimed.

The bounded positive native-ARP proof now fails if a frame's ARP
payload is correct but its 802.11 Address3 or Ethernet destination
is wrong (for example a forged unicast ARP request), if an Ethernet
frame unexpectedly carries a VLAN tag, or if the Ethernet source
disagrees with its original ARP sender. This is intentionally a
**fixture-specific** L2 contract: other legitimate networks can
use VLAN-tagged Ethernet or other ARP traffic shapes, and generic
PCAP parsing is **not** changed or restricted.

Two new positive flags record only validated shape consistency:
`nativeInfrastructureArpL2BroadcastAndUnicastEnvelopeVerified`
and `nativeInfrastructureEthernetArpUntaggedVerified`.
This remains *neither* proof of independent receiver acceptance
*nor* complete physical packet forwarding / causal identity.
Relevant independent standards/API references:
https://www.rfc-editor.org/rfc/rfc826 and
https://inet.omnetpp.org/docs/4.7/api/types/msg-inet--Ieee80211DataHeader.html


## IEEE 802.11 QoS/A-MSDU and opaque-fragment fail-closed gate

The native DLT105 WLAN RFC826 inspector is a **plain, complete,
unaggregated MSDU** decoder, not a general 802.11 reassembler or
decryptor. The first 2 bytes of the QoS Control field occur after
the 24-byte MAC header (after Address4 at byte 30 in four-address WDS
frames), followed by an optional 4-byte HT Control field if the
QoS/Order bit requires it. IEEE 802.11 QoS Control **bit 7** indicates
**A-MSDU Present**. Such an MPDU carries an A-MSDU subframe format
with separate destination, source and length fields before each
nested MSDU. Its body must not be interpreted as one ordinary
LLC/SNAP packet, even when attacker-controlled bytes happen to start
with an RFC826-looking SNAP header.

The source-only adversarial tests deliberately construct real
CRC32-FCS-valid QoS MPDUs, including three- and four-address variants
and an HT Control variant. They verify:

- Plain QoS Data frames with **A-MSDU bit cleared** are decoded
  at the correct shifted LLC/SNAP offset and retain original
  RFC826 bytes.
- QoS frames with **A-MSDU bit set** are **rejected** whether
  they contain a fake flat LLC/SNAP ARP header or a correctly formed
  aggregated subframe. They can provide neither a positive decoded
  ARP candidate nor a negative **zero ARP** proof unless a real
  A-MSDU subframe decoder is implemented and independently tested.
- Protected or fragmented 802.11 data frames are **rejected even
  if their visible bytes do not start with SNAP**. Opaque encrypted
  payload and missing earlier fragments must not be silently
  classified as absent ARP in the negative SSID case.
- Header bytes and the original 4-byte FCS must be nonoverlapping;
  the CRC-protected FCS trailer is excluded from plain payload
  extraction.

These conservative rules apply **only to the bounded pinned native
INET 4.7.0 research proof**, whose archived positive and negative
DLT105 originals show no QoS/A-MSDU, protected, or fragmented data.
Other legitimate 802.11 deployments commonly use QoS, encryption,
fragmentation, aggregation and VLANs; this is **not** a rejection of
their correctness or a simulation of their decryption/reassembly.
A valid CRC32 is still not cryptographic authenticity or proof
of frame reception.

Independent implementation/standards corroboration:

- IEEE 802.11 QoS Control bit 7 and subframe representation:
  https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/ieee802_11.html
- Linux `mac80211` checks `IEEE80211_QOS_CTL_A_MSDU_PRESENT`
  before A-MSDU handling:
  https://kernel.googlesource.com/pub/scm/linux/kernel/git/mellanox/linux/+/03fc0a2dc9f8c292fad8a1bcfb6d1f0dec1824be/net/mac80211/rx.c
- IEEE 802.11 14-byte A-MSDU subframe header description:
  https://s3-us-west-1.amazonaws.com/ptab-filings/IPR2023-01140/1013
- INET 802.11 data frame protocol definitions:
  https://inet.omnetpp.org/docs/4.7/api/types/msg-inet--Ieee80211DataHeader.html


## Pinned native PCAP full-record time-order integrity gate

The original bounded native-ARP research case uses **two WLAN DLT105
recorders and two Ethernet DLT1 recorders** from one deterministic
OMNeT++ 6.4.0 / INET 4.7.0 run. Original archived data from commit
`bc34f963` were independently parsed before this change:

- Matched SSID: **248** WLAN records per owner and **38** Ethernet
  records per port, all original timestamps nondecreasing.
- Wrong SSID: **280** WLAN records per owner, all original timestamps
  nondecreasing; both Ethernet recorders are headerless **zero-byte**
  outputs and do not establish any Ethernet timeline.

This is a property of the **pinned sequential engine recorder**, not
the generic PCAP format: INET's documented packet dumper writes packets
at `simTime()` and OMNeT++ processes events in nondecreasing
simulation time. By contrast, ordinary PCAP files can contain
out-of-order records, e.g. after merging multiple capture sources;
Wireshark supplies `reordercap` for exactly that case.

The native **DLT105 inspector** now verifies a nondecreasing original
timestamp for **every** bounded source record, including non-ARP
management/control and wrong-SSID negative frames, before emitting
`original80211RecordTimeOrderVerified=true`. The two source-bound
WLAN owners must each present this independently verified flag to the
ARP candidate comparer, which only then emits
`allSourceBound80211RecordTimeOrderVerified=true`.

The generic **DLT1 Ethernet parser remains permissive** for arbitrary
PCAPs. Only `require_pinned_inet47_original_fcs=True`, already
restricted to the original native research recorder, also enforces
full-record chronological order. Each positive cable-end recorder
must report `nativeEthernetRecordTimeOrderVerified=true`.
Zero-byte negative Ethernet recorder files explicitly report
unavailable/false time-order verification rather than inventing a
zero-packet PCAP.

The implementation compares **integer** timestamp ticks using
the PCAP global header's exact microsecond/nanosecond precision.
Equal timestamps are valid (multiple events may share `simTime()`);
strict decreases fail closed **even if all original 802.11/Ethernet
FCS CRC32 checks pass and the ARP request/reply itself remains
plausibly ordered**. Tests falsify both positive and negative WLAN
proofs and the positive Ethernet gate using altered *record headers
only*, including non-ARP frames. A monotonic recording is necessary
evidence consistency, **not** a proof of causal packet forwarding,
independent wireless reception or synchronized clocks in an
unrelated real-world capture.

External references:
- https://inet.omnetpp.org/docs/4.7/developers-guide/ch-packets.html
- https://doc.omnetpp.org/manual/ch-simple-modules
- https://www.wireshark.org/docs/man-pages/reordercap



## OSPFv2 XML Router node paths in real NED compound hierarchies

INET 4.7.0 documents `<OSPFASConfig><Router name="...">` as an
explicit **node path** identifying the router whose OSPF settings
are configured. The earlier graph adapter built the XML using each
router's **local** NED name (`R1`, `R2`), even when the real compiled
router resided in a generated compound path such as
`g_<site>.g_<pod>.R1`. A local name is ambiguous across multiple
NED scopes and may not select the intended target.

`project_v3_ospfv2_to_ir` now resolves the *same* identity-to-full
relative-NED-path map used by `EngineIR.resolved_ned_names()`, the
NED writer and the IPv4 configurator adapter. Flat router paths are
unchanged; grouping does not introduce a guessed OSPF area, Router
ID, route or any new packet semantics.

Three source-only adversarial tests assert actual generated Router
XML node paths, preserve deterministic output under source-document
reordering, and distinguish two same-leaf-name routers in distinct
NED scopes. The last test is strictly an *adapter-level identity*
test, not a fully connected physical topology.

A separate **real pinned OMNeT++/INET run** in the existing OSPF
integration workflow uses precisely the same original positive
OSPF/IPv4/ICMP facts, links, expectation rubric, seed and simulation
time, with all original physical modules inside two nested generated
NED compound groups. It demands real ICMP/routing observations and
independent immutable evidence replay. This extra grouped case
tests runtime path resolution; merely compiling XML is not counted
as proof. The flat positive and multi-area mismatch negative
controls remain mandatory and unchanged.

This is still not evidence that every arbitrary compound topology,
all OSPF states, virtual links, or vendor-specific OSPF behaviors
are supported.

INET 4.7 OSPFv2 node-path contract:
https://inet.omnetpp.org/docs/4.7/api/types/inet.routing.ospfv2.Ospfv2.html



## Native grouped OSPF coverage-ledger completeness

The first real nested OSPF run did pass independently, but the
`v3-ospf-evidence` report's additional `nestedPositive` observation
was initially **not included in the global evidence ledger**:
`audit_engine_coverage.py` treated every OSPF `primary-negative`
report as exactly two cases. It therefore still reported 74/74
although the OSPF suite had executed three distinct simulations.
This discrepancy is a proof-accounting defect, **not** an OSPF
packet-forwarding failure.

The OSPF suite now has an explicit, version-checked
`primary-negative-nested` format with **three mandatory case IDs**:
flat positive, area-mismatch negative and the nested positive. The
runner declares `cases=3` in the actual `suite-report.json`.
The engine auditor **must** parse and verify all three cases,
including their original separate SHA-bound manifests, actual
assertions, identical pinned engine binaries, exact source commit
and independent raw replay. Missing or malformed `nestedPositive`,
negative control or case count fails closed; the nested run cannot
be a decorative unaudited sidecar. The source-only test directly
falsifies these omissions.

The required total after this change is **75 audited cases across
17 suites**, provided the *same-commit real engine audit* itself
passes. Source-level counts alone are not sufficient acceptance.



## Typed ICMP PingApp versus NED `numApps` authority

INET 4.7.0 `ApplicationLayerNodeBase` declares
`int numApps = default(0)` and the real submodule vector
`app[numApps]: <> like IApp`. A generated host may explicitly
assign `numApps` in its NED declaration. OMNeT++ distinguishes
a *fixed* NED assignment from a default or an INI setting: a fixed
NED value cannot be superseded by `omnetpp.ini`.

The typed UDP/TCP adapters already reject an authored NED
`numApps` when they own the host's application vector, but
the typed ICMP PingApp adapter previously **did not**. It wrote
`numApps=N` and `app[i]` to INI despite a competing source NED
`numApps`, permitting a model that compiles into conflicting
application authorities. The ICMP adapter now refuses that case
**at the protocol-binding boundary**, including value-agreeing
NED `numApps=1` and both supported `StandardHost` and
`AdhocHost` families.

Two adversarial source tests cover explicit NED `numApps` values
0/1/2 for the conventional routed PingApp fixture and a
source-owned ad-hoc typed PingApp. They also preserve the normal
valid typed PingApp compilation. This is intentionally a **source
configuration consistency test**, not evidence that the actual
engine has run a conflicting input, nor proof of new ICMP protocol
behavior.

INET 4.7.0 sources:
https://inet.omnetpp.org/inet/docs/4.7/api/files/src-inet-node-base-ApplicationLayerNodeBase.ned.html
https://inet.omnetpp.org/inet/docs/4.7/api/types/inet.node.inet.StandardHost.html

OMNeT++ NED-versus-INI precedence:
https://doc.omnetpp.org/manual/ch-ned-lang



## Exact accounting of source-authored host application facts

The graph's typed host-app composition previously checked only that
a multiplexed host ended with **at least two** apps. This is
insufficient when three different executable app facts exist on a
host: a trusted, source-controlled adapter can accidentally emit no
app for one of those facts, while the other two apps still satisfy
`total >= 2`. Likewise, a renderer can drop one of two declared
PingApp facts, change its provisional `numApps=2` to 1, and hide
the omission behind one independently emitted UDP app.

The compiler now computes an immutable-by-convention **per-host,
per-adapter app-count obligation from the original validated facts
and the registered adapter schedule, before invoking renderers**.
The compositor accepts each multiplexed host only when:

- Every registered source app owner has **exactly one** returned
  provisional bundle, with no extra or impersonated adapter IDs;
- Its emitted `numApps` equals the count of distinct executable app
  facts owned by that adapter for that exact host, including repeated
  ICMP @2 facts;
- All the existing bundle/slot validation, duplicate prevention,
  deterministic sorting and 16-app resource cap still hold.

The newly required source inventory is not inferred from emitted
INI settings. This closes a real **silent omission** failure mode
at the protocol-independent binding boundary without changing
the INET 4.7.0 application implementation or the timing engine.

Four additional source-only adversarial tests cover a genuine
three-protocol source/dual-service target inventory; a registered
TCP adapter silently dropping one client's entire bundle; a
registered ICMP adapter dropping the second PingApp while retaining
a valid one-app bundle; and syntactically valid bundles falsely
claiming a different adapter's source fact. The first two omission
cases would pass the earlier `total >= 2` acceptance gate.
These are **contract tests**, not fake OMNeT++ delivery proofs.

Existing pinned native multiapp real-engine cases and all other
required cases must still pass on the same commit, with their raw
source manifests and independent replay verified by the 75-case
global engine-proof auditor.


## Complete original-run accounting for every native suite (2026-12-08)

The global pinned-engine coverage audit now requires a strict **one-to-one mapping between reported native cases and every archived original `manifest.json` in each of the 17 mandatory suites**. Existing integrity checks still verify the source commit, clean working tree, SHA-256 of each original manifest and source artifact, assertion rubric, identical engine binaries, and independent replay. The new accounting check refuses either (1) two named cases claiming the same original engine run or (2) an additional original engine run that is not represented in the report—even if that unreported run failed while all the selected cases passed. A claimed original absent from the source archive also fails closed.

This prevents cherry-picking only successful native runs for the global coverage ledger. The adversarial unit test creates three distinct original manifests (including a deliberately failed one), first requires complete accounting, then verifies rejection of an omitted original, a duplicate manifest claim, a forged SHA, and malformed or missing SHA. The check is an **evidence-accounting safeguard**, not proof of any untested protocol state or OSPF reconvergence.


## Exact identities for all 81 native experiment cases (2026-12-08)

The global pinned-engine coverage contract now declares an explicit `allCaseIds` array for **every** suite, not merely selected positive and negative controls. The 17 suites collectively require **81 immutable native case identities**. A full-size but substituted or renamed case list is rejected during the same-commit evidence audit even when the reported cases have plausible raw manifest SHA-256 values, valid assertions and independently replayed originals. The audit accepts case ordering differences but no missing, extra, duplicate or unrecognized identities. The static registration gate also checks exact list length, uniqueness, safe ID syntax, and that positive/negative control sets are disjoint subsets of the declared suite identities. Observation-only cases must also be declared.

This works together with the prior 1:1 original-run inventory guard: the inventory proves every archived original run is accounted for; `allCaseIds` proves that every **expected native scenario** is represented, not a substituted one. Existing runner scripts and INET physics remain unchanged. The source-only adversarial test covers all 17 suites and explicitly falsifies missing, forged, duplicated and reassigned case IDs and control roles. New head must still pass the real pinned engine audit; **source tests alone are not native protocol proof**.
