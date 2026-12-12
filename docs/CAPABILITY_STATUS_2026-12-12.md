# Sim PR #3 – capability status and merge readiness

**Review date:** 2026-12-12  
**PR:** `Northsw-spec/Sim` #3, `feature/protocol-neutral-domain-v3` → `main`  
**Disposition:** Keep as Draft; do not merge until the owner approves.

This document states what the product and its evidence demonstrate. A schema,
adapter, discovered INET type or passing source test alone does not establish
network behavior. Engine evidence and CI results belong to the exact source
commit shown by the PR checks; results from an earlier commit do not transfer.

## Architecture and product boundary

The canonical document is `NetworkDocument v3`, lowered through typed
`EngineIR` and versioned bindings to one native OMNeT++ 6.4.0 / INET 4.7.0
runtime. The legacy v1/v2 editor remains a compatibility surface. V3's
authenticated browser workbench is `/advanced`. Python and JavaScript do not
emulate packet behavior. A generic INET model is not a Cisco, Juniper or
Fortinet device, and a source-valid fact is not necessarily executable.

## Acceptance evidence and status meanings

The required native acceptance contract is **16 suites and 97 cases**, with
17 executable fact kinds covered by positive native assertions. The accepted
run classifies **90 cases as `CUSTOM_ASSERTIONS_PASSED`** and **7 as
`ENGINE_TESTED`**. `ENGINE_TESTED` means the pinned engine ran and raw output
was replayed, but the case has no behavior rubric; it proves construction or
an observation only, never packet delivery. Do not report all 97 as behavior
proof.

| Native suite | Cases | Scope note |
|---|---:|---|
| Compound topology | 12 | Explicit compound/NED composition cases |
| DHCPv4 product | 7 | DORA, timing and negative controls, last usable /24 address, T1, one bounded T2 rebind after server-link outage, and separate two-client T1 renewals |
| Directed links | 4 | Directed gate connection cases |
| Engine baseline | 9 | Typed IPv4, static-route and ICMP integration cases |
| Link fault | 15 | Timed link-down/up and restored-control cases |
| General model | 13 | Three directed/channel cases, four native PingApp cases with assertions, and six construction-only `ENGINE_TESTED` cases |
| Mixed traffic | 6 | ICMP, UDP and TCP on the native event timeline |
| Multi-application | 5 | Multiple native applications and controls |
| OSPFv2 | 3 | Bounded OSPFv2 positive and negative cases |
| PPP | 4 | Physical PPP links and native execution |
| RSTP | 1 | One ring case |
| Scale | 10 | Native scale and traffic profiles; one idle case is construction/observation-only |
| TCP | 2 | Positive and VLAN-negative traffic cases |
| UDP | 2 | Positive and OSPF-area-negative traffic cases |
| VLAN | 2 | Positive and bad-tag cases |
| Wireless | 2 | Stationary `AdhocHost`, explicit `wlan0`, near/far ICMP cases |

The raw-evidence artifact contains 97 manifests plus original `.sca`, `.vec`,
`.vci`, input and log files. The verifier checks the source commit, pinned engine
hashes, source inputs, native outputs and declared assertions. This integrity
check is not a third-party digital signature. CI artifacts are retained for 30
days, so preserve the artifact and run link with the review record if longer
retention is needed.

## Capability matrix

| Capability | Current evidence | Accepted limit |
|---|---|---|
| IPv4, static routes and ICMP | Native assertions across direct, switched, fault and scale scenarios | The tested configurations only; no claim of general router/vendor fidelity |
| OSPFv2 | Three native cases | Does not establish broad multi-area/ABR, redistribution or convergence behavior |
| RSTP | Native ring case | One topology and its tested controls |
| VLAN | Native positive and bad-tag cases | Tested INET VLAN policy and paths only |
| TCP/UDP | Native echo and mixed-traffic cases | Tested application profiles; not a general application stack |
| DHCPv4 | Seven native product cases including T1 and one bounded T2 recovery after server-link outage | No general lease expiry, relay, multi-server, full RFC 2131 lifecycle or DHCPv6 claim |
| Wireless | Two native near/far cases | Stationary ad-hoc profile only; no AP association, WPA, multi-radio or dynamic mobility claim |
| PPP, directed links and compound NED | Native cases with replayed evidence | The tested link and hierarchy configurations only |
| Native root construction | Six general-model cases plus one idle scale case | `ENGINE_TESTED`; no behavioral assertion or implied packet delivery |
| Reference scenario catalogue | Existing entries still marked `ENGINE_REVALIDATION_REQUIRED` | The 97 acceptance cases do not automatically revalidate different catalogue fixtures |
| Vendor behavior | Vendor profiles are non-executable documentation | No IOS, NX-OS, Junos or FortiOS command/control-plane emulation |

Other families still requiring adapters and acceptance include IPv6/ICMPv6,
DNS, NTP, BGP, OSPFv3, RIP, EIGRP vendor semantics, IS-IS, MPLS, VXLAN/EVPN,
802.1X, NAT/PAT, stateful firewalls, ACLs, VPN/IPsec, QoS, VRF, LLDP/CDP,
EtherChannel/LACP, SNMP/syslog and vendor CLI.

## Scope of merge versus release

A green, SHA-matched technical merge candidate is not a production or
commercial release authorization. Merge still requires independent code
review, the owner's explicit approval, and preservation of the raw evidence.
The workflows now pin Node 24-based GitHub Actions by commit SHA, validate all first-party
browser JavaScript syntax and retain CI artifacts for 30 days. This retention
is still finite and must not be confused with a permanent evidence archive.
Commercial/public distribution remains gated by licensing, threat modeling,
dependency provenance and upstream binary authenticity. Until those decisions
are recorded, the PR must remain Draft.

The v3 browser graph now initially renders at most 256 authored node/group
objects and 512 drawable relations, with an explicit button to show more. The underlying source and
native-engine input remain complete; browser smoke checks the 300-node
progressive view and its full expansion. This is a DOM scalability control,
not a performance guarantee for every valid 4,096-device source.

## Merge gates

1. **CI:** Static source/browser checks, the Linux archive build/smoke and the
   pinned native engine workflow must all pass on the current PR head. Confirm
   each check's tested SHA equals the PR head SHA.
2. **P0/P1 review:** No release-blocking correctness issue was found in the
   reviewed compiler/adapter, runner, evidence, UI and packaging boundaries.
   This is the author's scoped review, not an independent external review.
3. **Native engine:** All 97 mandatory cases must pass on the same clean head
   and pinned binaries; retain the 90/7 evidence distinction above.
4. **Product UI/package:** The packaged application must launch, serve the
   v3 workbench and execute real native code. A browser without an available
   engine is a source/UI check only. Browser presentation of
   `ENGINE_TESTED` must remain construction-only.
5. **Diff and merge plan:** At the start of this review, the PR contained 446
   changed files and about 453k net added lines, including a roughly 231 MB
   pinned engine bundle. The review commit adds this status document and
   corrects stale capability descriptions. Changes were classified and
   critical execution/evidence paths inspected; this does not replace a
   second human review. Keep Draft while review is outstanding. The branch
   carried 1004 commits before this review commit, so a squash merge is the
   cleaner history if approved. Record the verified PR-head SHA separately
   from the resulting squash SHA; rerun proof after merge if evidence for the
   exact `main` commit is required. Do not rewrite or force-push the branch.

## Release and operational limits

- The Linux PR artifact is a reproducible test package, not a published,
  signed upstream release. PR workflow conditions skip the release attestation
  step; attestations apply to the authorized branch build path.
- CI artifacts have 30-day retention. Their hashes provide integrity
  within the verification process, not proof of an independent runner.
- The checked-in OMNeT++ Academic Public License 1.1 is non-commercial absent
  separate permission; INET is LGPL-3.0. Public or commercial redistribution
  needs an upstream license review and any required permission.
- Main has no required branch-protection checks configured. PR check success
  does not replace the owner's merge policy or an independent review.
