# G2/G3 direct-v3 scenario inventory

> Historical evidence only. These workflow runs and soak results do not define
> active tests or CI gates. Soak acceptance files and jobs have been removed.
> Current status and exact-HEAD requirements are maintained in
> `docs/CURRENT_PHASE.md` and the live PR checks.

## Scope and evidence boundary

The ten reference scenarios now point directly at `NetworkDocument v3` in
`tests/fixtures/v3/scenarios/g2/` and `g3/`. The old raw scenario documents
were `schemaVersion: 1` compiler inputs and have been removed from the current
tree. The `.expected.json` files remain: their independent `schemaVersion: 1`
is the assertion-rubric format, not a network document or compiler input.
`tests/test_v3_scenario_provenance.py` checks this distinction and validates
all catalogue and repair sources through the v3 validator.

The v3 sources spell out device bindings, physical interface IDs and gate
indices, physical links, protocol facts, application traffic and simulation
seed/time. Existing INET model types are retained; RSTP still uses the
version-bound `sim.observers.StpResultRecorder`. No Python packet or protocol
simulation supplies an observation. Repairs use explicit v3 facts and a
structural allowlist; the native matrix requires an independently replayed
scalar behavior delta for each repair.

Historical source hashes below were computed from the raw files at
`785cb05f151db10cf89b013b47a2af0ae7276a61`, immediately before this internal
v1/v2 code retirement. The direct-v3 matrix passed against real OMNeT++
6.4.0 / INET 4.7.0 at that SHA: 10/10 catalog cases and 5/5 repairs, each
with `verify_evidence.py` replay. Its raw runs are retained in the local
workspace at `work/evidence/native-g2g3-785cb05/`; this is **historical** and
does not verify later compiler/semantic changes. Exact-head native and CI
results for the final commit must be taken from Draft PR #6.

At the historical checkpoint described here, catalogue entries used
`ENGINE_REVALIDATION_REQUIRED` as a per-commit baseline. The current catalogue
uses `REFERENCE_SCENARIO` to identify a reference fixture. A run manifest still
records `SCENARIO_VERIFIED` or `REPAIR_OUTCOME_PASSED` for its specific commit.

## Scenario-to-v3 comparison

| Scenario | Historical v1 topology | Direct v3 topology and explicit facts | Seed / limit | Preserved native oracle and repair |
|---|---|---|---|---|
| `direct-hosts` | 2 `StandardHost`, 1 `Ipv4NetworkConfigurator`, one Ethernet link | Same devices and link; two explicit `ethg[0]` interfaces; addresses `10.0.0.1/24` and `10.0.0.2/24`; typed ICMP from host-a to host-b | 1 / 2s | Five ICMP, loss, receive, no-route and ARP assertions; no repair |
| `switched-hosts` | 2 `StandardHost`, one `EthernetSwitch`, one configurator; 2 access links | Same switch path with four explicit ports, two links and two IPv4 facts; ICMP still traverses the actual switch | 7 / 2s | Five ICMP, loss, receive, no-route and ARP assertions; no repair |
| `missing-route` | 2 `StandardHost`, configurator; one shared Ethernet link | Same topology; `10.30.0.1/24` to `10.40.0.2/24`; typed ICMP, no static-route facts | 1 / 2s | Four negative scalars require sent traffic, 100% loss, zero receive and positive no-route drops. Repair adds exactly two typed `/32` routes; same topology/traffic; repaired oracle requires delivery and a real scalar delta. |
| `vlan-two-switch` | 2 hosts, 2 `EthernetSwitch`, configurator; 3 links | Same two-switch path; six explicit ports; IPv4 facts, VLAN 42 mapper/filter facts, TCP echo service and 1 MiB session | 11 / 1s | `bytesSent` and `bytesRcvd` each require at least 1 MiB; no repair |
| `vlan-two-switch-bad-tag` | Same VLAN topology and traffic as positive case | Same three links and six ports; host-b maps tag `-1` to VLAN 81 and rejects VLAN 81 egress, while the switch path still requires VLAN 42 | 12 / 1s | Negative receive bound plus switch-b ingress drop counter. Repair changes only the two allowlisted fields in `vlan-policy-host-b` to VLAN 42; repaired 1 MiB receive is required. |
| `ospfv2-path` | 2 hosts, 2 `OspfRouter`, configurator; access/core/access links | Same three-link path; six explicit ports and six IPv4 addresses; typed OSPF area/instance/interface facts, explicit host default routes, UDP echo | 17 / 50s | Three packet/echo scalars require at least five packets; no repair |
| `ospfv2-area-mismatch` | Same OSPF topology and traffic | Same topology and static host routes; router-b core OSPF interface is in area `0.0.0.1`; area-1 fact and versioned router-b instance preserve the mismatch | 19 / 50s | Four negative scalars require transmit, zero receive/echo and a positive no-route drop. Repair removes `ospf-area-1`, changes router-b instance version/area and the core-interface area only; OSPF remains the route protocol. |
| `rstp-ring` | 3 `EthernetSwitch`, `L2NetworkConfigurator`, `StpResultRecorder`; 3-link ring | Same three-switch ring, six explicit ports, three physical links and three typed RSTP instance facts | 13 / 12s | Seven native observer assertions cover complete observation, node count, discarding ports, forwarding links, loop freedom, connectivity and tree state; no repair |
| `rstp-disabled-loop-control` | Same three-switch ring and observer | Same ring and observer but no RSTP instance facts; the negative control stays explicit and executable | 13 / 10s | Three assertions require three observed switches, zero STP ports and incomplete observation. Repair adds exactly the three RSTP instance facts and must satisfy the seven ring assertions. |
| `rstp-mixed-interface` | Three-switch STP ring plus a separate switch/host edge; observer | The same three-switch ring and separate non-STP edge are preserved in the negative source; eight explicit ports and four links | 13 / 12s | Negative observer requires `stpObservationComplete = 0`. The declared repair removes only the separate non-STP switch, host, their two ports and their link; it retains the entire three-switch ring and requires all seven ring assertions. |

The direct-v3 repairs are separately pinned by catalogue policy:

- `missing-route`: add only `route-source-destination` and `route-destination-source`.
- `vlan-two-switch-bad-tag`: change only
  `/data/outboundFilter/eth0` and `/data/outboundMapper/eth0/-1` on
  `vlan-policy-host-b`.
- `ospfv2-area-mismatch`: remove `ospf-area-1`; change only the declared
  area/version fields on router-b and its core interface.
- `rstp-disabled-loop-control`: add only `stp-bridge-a`, `stp-bridge-b`,
  and `stp-bridge-c`.
- `rstp-mixed-interface`: remove only the separate non-STP edge branch; the
  triangle ring remains.

## Source and oracle digests

`old raw SHA-256` hashes refer to the schema-v1 source files in the
historical commit above. `direct v3 SHA-256` and `oracle SHA-256` are the
current committed fixture and original assertion-rubric bytes. Oracle files
were not converted into network sources.

| Scenario | Old raw SHA-256 | Direct v3 SHA-256 | Oracle path | Oracle SHA-256 |
|---|---|---|---|---|
| `direct-hosts` | `1c8caa6230e0796fb3c618609e4f9a7c465ba7323edf3004f40aa98fab6eb00c` | `9b10667d8dc3e60270a23fe1a64b2b1c30bffac17ce0cd32a7910f3c9856ff1a` | `tests/fixtures/g2/direct-hosts.expected.json` | `ed12c75766ff15bb296e40bcc0d05f34cd176faeac607ecabd582bb1fe3a1e87` |
| `switched-hosts` | `6140a7271f5015deecb8826e44531e46eb48b5eaf26fd116dd929466b3a60dc8` | `cb47f56a27915a52912bb68f34f63df093bcb441161bbddb3c32bac89de8fd51` | `tests/fixtures/g2/switched-hosts.expected.json` | `58ce716b57ef5166a70ed20e8b13652783ecd3fc5a3ef3a30560109fc712aaf6` |
| `missing-route` | `05453ac274fdd37b620d30b0dcd4c3d7446053335981b10ce8b6db3d36578e14` | `69e6d7a170b266843fa858fe6c902384296f30112201a8c8ac8b89393357b887` | `tests/fixtures/g2/missing-route.expected.json` | `747f75ea4316ed5ed26ab7a6fa72a8b3dcd0ba855037ffe91ddf9aea8fb057a2` |
| `vlan-two-switch` | `3b88e9c52cd457ccc83b72ee9dcf63970827313a5255f41b2c5c87ff829333eb` | `5eaccbec8379a328aa14abc5a42fd6893657e6f8b674460afebbc58d4c5affba` | `tests/fixtures/g3/vlan-two-switch.expected.json` | `bcfff34343b8617589a4e79419c7bb5805744d8020a06b631e3a30d7e6ff8327` |
| `vlan-two-switch-bad-tag` | `b7fe9c73e8f7f3919473b87112f768da6e8b3cfd1c72525d04ffccf17cf0dbfe` | `673c21eeceee0cce8984f834547a25ddf84f8be51b82a03183f71017f0ccbb50` | `tests/fixtures/g3/vlan-two-switch-bad-tag.expected.json` | `559e44c0b2f824a1343c68e18ac84ead976236daffa743c0ab76c6eb6164e3ae` |
| `ospfv2-path` | `b41156e269569d892822ef4949bd50efb97a90184fe1f8ce140a39dac57437a4` | `18190c78c3aaaed9f4f3a5a03c256436192911fe3fea44a6417b127bed4267b5` | `tests/fixtures/g3/ospfv2-path.expected.json` | `279f6931374b82d573f2741db7d7cee1ae5c391a6b66e58825b487008fa6ce84` |
| `ospfv2-area-mismatch` | `fea4fd3fb04feebff04542d550aa2eb6e0649f82385833f2e1153d6ef254ae5c` | `21c74075f6e9806cbcab7a395d1592517f256823f4d3a87795191af6e0351167` | `tests/fixtures/g3/ospfv2-area-mismatch.expected.json` | `7b278ac02677e59fd3d5ebc7ade8f236134f6ec6471bac3b48b785615f2e5687` |
| `rstp-ring` | `0abc080832cf9d0f51819cc4e7ba1f4dee68e6847ec5a9ba1c392d40ccdde640` | `ec80cbdcdb73b3f4228c835e724a16c18dad7e270c70de311290a8f4c1edcf70` | `tests/fixtures/g3/rstp-ring.expected.json` | `2752b27026b1c094cb2fefb4a08461ca1a00f37701f70fc077be1988ba1e41bd` |
| `rstp-disabled-loop-control` | `d1922ae08526c33c459dfe953b06013959c3608f879428206f652bc3622fa722` | `9c27c8347b5d524153d3156b47d129263eca6b9041ee9478eff4b8a2abe15446` | `tests/fixtures/g3/rstp-disabled-loop-control.expected.json` | `dd9e4ec8612604d7c97b8e83aab7c8fee7dbde0d61e683ad0ec06156eb8ec125` |
| `rstp-mixed-interface` | `e3e6f4ac95be81a943a5b4a7dc05ae3d7a051cba6f6c293e2136e1ab945f7f12` | `14af4756afeff8670a595563e39c12b8cb02e75facbe81ba015fce34396e2aca` | `tests/fixtures/g3/rstp-mixed-interface.expected.json` | `835dbb6a527f1ef403df492d79a99c15098e48015f28c1bc6681865cb924cc63` |

Repair source and repair-oracle digests:

| Scenario | Direct-v3 repair SHA-256 | Repair oracle path and SHA-256 |
|---|---|---|
| `missing-route` | `f46a39d5c650a7812442c9ce2c93ce1f58d958f275dc71f0146ccbf7e820eaf0` | `tests/fixtures/g2/missing-route.repaired.expected.json` — `18a4dc332ebe974a7d4a8f3942fb4413d099baf9e2933b63e6c11edf33a45dcc` |
| `vlan-two-switch-bad-tag` | `003fbdee4ae920cfacc6b9b8d70ab95faf164c6a0811b9d8136993c12a69183b` | `tests/fixtures/g3/vlan-two-switch.expected.json` — `bcfff34343b8617589a4e79419c7bb5805744d8020a06b631e3a30d7e6ff8327` |
| `ospfv2-area-mismatch` | `d6b0fb51cf844c48928a2bf014ca961f42c65ffbdd7d5bef19713182066cbe3d` | `tests/fixtures/g3/ospfv2-path.expected.json` — `279f6931374b82d573f2741db7d7cee1ae5c391a6b66e58825b487008fa6ce84` |
| `rstp-disabled-loop-control` | `f403e3ae9f4510149069369c009499ee669ea6d01aafdcf40202f38208a8bb0e` | `tests/fixtures/g3/rstp-ring.expected.json` — `2752b27026b1c094cb2fefb4a08461ca1a00f37701f70fc077be1988ba1e41bd` |
| `rstp-mixed-interface` | `9ff0f6b0328ae73f7d29eb0716d6f001757ed1347e3b427573166c59b3a98b5f` | `tests/fixtures/g3/rstp-ring.expected.json` — `2752b27026b1c094cb2fefb4a08461ca1a00f37701f70fc077be1988ba1e41bd` |

These hashes identify source/oracle bytes, not a claim about every later
commit. The direct-v3 matrix and repairs passed on exact source SHA
`4a0030731da0a135d54d72c5bed9dca92e60c5a5` with pinned OMNeT++ 6.4.0 /
INET 4.7.0: run `49382199427`, job `151983589807`, full native workflow PASS.
That workflow ran all ten catalogue cases and five repairs through the
product runner, independently replayed raw observations, and uploaded artifact
`16806196248` (`v3-pinned-raw-evidence-49382199427-attempt-1`), 52,357,457
bytes, artifact digest
`sha256:4c7446d67f7c8ddab36ae219ef9c5811f258160efda313ba73b7a8dc9d83e6b3`.
The artifact and its replay belong to `4a00307`; later PR-head commits must be
checked in [live PR Actions](https://github.com/Northsw-spec/Sim/pull/6/checks)
and do not inherit that evidence automatically.

## Historical exact-HEAD revalidation before resolver retirement

On `79c84c3adc6c48044c31c336d0897c38392a40f9`, attempt 1 of the required PR
workflows passed: [Static CI run `49404746488`](https://github.com/Northsw-spec/Sim/actions/runs/49404746488),
[Linux package run `49404746547`](https://github.com/Northsw-spec/Sim/actions/runs/49404746547),
and [pinned native run `49404746537`](https://github.com/Northsw-spec/Sim/actions/runs/49404746537).
The native job ran all ten catalogue scenarios and five repairs through the
product runner on pinned OMNeT++ 6.4.0 / INET 4.7.0. Each generated manifest
records the same commit SHA; all 15 outcomes passed and the raw evidence replay
step passed. The native raw artifact is `16816401277`
(`v3-pinned-raw-evidence-49404746537-attempt-1`), 52,434,862 bytes,
`sha256:eaa2bded632b76577afbf514ac5cd8ae299370c778d8ecba0937fb358e75a6f7`.
The downloaded ZIP digest matched GitHub's artifact metadata and the ZIP CRC
check passed. Its single tarball was enumerated (4,735 members, 3,398 regular
files); no absolute or parent-traversal paths were present, and the six hard
links resolved within the archive.

The same SHA's Linux distribution artifact is `16815613461`,
241,209,289 bytes, artifact digest
`sha256:1ea737e610ab5946e1df04136fc1139d1d798e217f09fc4bb163c293dc270683`;
the inner full-app tarball digest is
`2344c30f42d6f1eaf3f8d0f770273a4d2ff82e6aedbda4db2bacd885b97e991c`.
Static CI ran 1,158 Python tests and its supported Chromium smoke. The Linux
job exercised the extracted distribution in Chromium with the real engine and
independently replayed its evidence. These results prove the stated commit only.

Manual workflow-dispatch run `49404771020` started on the same SHA (attempt 1).
Its normal native matrix passed, but the Extended soak job was still running at
the time of this update; no A/B/D result is claimed from that run. Subsequent
PR-head commits require fresh checks through the live [PR Actions list](https://github.com/Northsw-spec/Sim/pull/6/checks).

## Resolver retirement follow-up

A final source search found that `sim/model_binding.py` still had internal
`schemaVersion == 1` and `schemaVersion == 2` branches for selecting NED types.
Although normal product compilation already rejected those documents, the
resolver itself could still read the old `modules` or `devices.binding` shapes.
Those branches are removed: the resolver now rejects any non-integer or
non-v3 document with `UNSUPPORTED_SCHEMA` before looking up model bindings.
`tests/test_networkdocument_schema.py` supplies both former accepted shapes to
both the model and extension resolvers, so this regression fails against the
old implementation. Focused local verification passed 38 tests across
`tests.test_networkdocument_schema`, `tests.test_executable_dhcp_product`,
`tests.test_v3_scenario_provenance`, and `tests.test_scenario_provenance`.
The resolver is also included in `EVIDENCE_SOURCE_FILES`; the provenance
regression asserts that native source hashes pin the code that selects product
NED extensions. The exact-head CI/native workflows must still pass on the
commit containing these follow-ups; the run IDs above predate them.
