# Sim — NetworkDocument v3 + approved YadiLab topology UI

Sim is a local non-commercial network lab for Linux x86_64. The approved
YadiLab graphical topology design is the **sole public workbench** at
`http://127.0.0.1:8765/`; there is no separate Classic or form-only v3 editor.

## Architectural contract

- Only **NetworkDocument v3** is the supported source model for product
  Save/Open, imports and simulator runs. Legacy v1/v2 product formats and
  migrations are deliberately rejected. Independently versioned assertion
  rubrics are not legacy NetworkDocuments.
- The one YadiLab workspace provides a topology canvas, inspector, inventory,
  explicit link editing, layout and evidence-facing tools. Some features still
  require full v3 integration and independent evidence.
- CSV/XLSX/ODS source import retains original cell provenance and requires
  explicit approval. The named six-sheet `Nodes/Interfaces/Links/Zones/Layout/
  Metadata` profile produces a **documentation-only v3 graph**; its links do
  not become invented physical INET cables or verified packet delivery.
- A source document, editable visual graph, EngineIR construction and real
  network behavior are distinct claims. Only verified compiled native
  OMNeT++/INET runs with independently replayable original evidence can
  support a simulation behavior claim.

## VXLAN lab

Configure two directly connected StandardHosts with IPv4 addresses and the
IPv4 configurator. In each host inspector, select the other VTEP, set a VNI
and assign distinct tenant IPv4 addresses on a separate /24. Enable ARP
initiation on one endpoint and run for at least four seconds.

SimVxlan sends Ethernet ARP frames inside VXLAN over INET UDP port 4789.
The receiver filters by peer and VNI before answering for its simulated tenant.
The model covers static unicast peers and ARP retries. EVPN, dynamic flooding
and general bridging of transit traffic are outside this profile.

## Run locally

```bash
python3 tools/run_local.py
```

With a compatible pinned engine configured via `SIM_ENGINE_ROOT`, open the
localhost URL printed in your terminal and enter the local access key.
For downloaded Linux bundles, read `packaging/linux/README-LINUX.txt`.
The official Debian 13 build launches with `./Sim`; for interface-only
inspection use `./Sim --editor-only`.

## Training scope

The scenario catalogue includes a versioned learning path through its current
fifty-six scenarios, with objectives and recommended prerequisites. The exercises
cover local IPv4, cables, Wi-Fi, DHCP, routing in both directions, DNS errors
including misspelled queries, VLAN tags and trunk allowlists, ACLs, NAT, RSTP,
and OSPF neighbor configuration. Each scenario includes three optional hints in
a collapsed panel so students can choose how much guidance to use. Fifty-one
scenarios include an explicitly constrained repair task. The routing exercises
cover router-interface addressing, route prefixes, next-hops, egress interfaces,
and longest-prefix route selection. Additional exercises isolate client-port ingress,
trunk egress, missing router return and default routes, and a static routing loop.
Further labs cover wrong destination networks, return next hops, transit addresses,
and link failures at the client, switch trunk and router transit link. The catalogue
also includes bounded RIPv2 interface troubleshooting, DHCPv6 address offers,
lease renewal and DNS information, plus an NTP server that receives requests but
does not reply.
The MRP editor configures a single Ethernet ring with a fixed manager and
clients. Native checks compare ring and port states during a cable break and
restoration with an intact-ring control. See [MRP binding](docs/TYPED_MRP_BINDING.md).
The AODV editor configures native INET AODV on an ad hoc IPv4 interface.
Its bounded proof covers direct route discovery and a disabled-destination
control. See [AODV binding](docs/TYPED_AODV_BINDING.md).
The protocol editor also configures bounded IPv4 PIM-DM and PIM-SM interfaces.
Their current native proof covers Hello packet headers with one-router controls,
not multicast data-plane forwarding.
The SCTP editor configures a native IPv4 client/server pair, including whether
the server echoes received messages. Native proof compares a responding server
with an otherwise identical silent-server control.
IPv6 labs cover missing forward and return routes and incorrect prefixes.
Additional IPv4 labs cover a missing client gateway, a wrong default next hop,
and a stale specific route overriding the default.
The ACL case is limited to one UDP destination-port rule, and the NAT case does not
claim general NAT/PAT coverage. The path does not gate scenario access or save
learner progress.
A passing INET assertion establishes only the named scenario outcome. It does
not prove that a learner can diagnose the fault independently or operate a
vendor CLI, so Sim is a practice supplement rather than a complete qualification
path for network-consultant work.

## Verification and governance

```bash
python3 -m unittest discover -s tests -v
python3 tools/browser_smoke.py --browser auto
```

The current phase, verified commit checkpoints and exit gates are maintained in
[CURRENT_PHASE](docs/CURRENT_PHASE.md). The [P1 integrated acceptance record](docs/P1_INTEGRATED_ACCEPTANCE.md)
includes historical architecture findings. GitHub is authoritative for the live
implementation branch, open pull request and checks. This README deliberately
does not embed a changing active PR number.

P0 is DONE. The governance rule is that only `main` is permanent. Its last independently verified protected-main governance baseline
is `a52bed225581fbc9bc2712317bcf1b1961e5aba5`. The permanent branch is
`main`; development uses at most one temporary feature branch and one
implementation PR. No merge without explicit owner approval.

The ad hoc routing inspector also configures native INET GPSR and a bounded
DSDV profile. INET's DSDV implementation is partial. See the
[MANET binding](docs/TYPED_MANET_BINDING.md) for proof scope and limitations.
