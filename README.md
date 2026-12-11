# Sim

Sim is an in-progress, local network lab built around a coordinate-free network document and real OMNeT++/INET runs. Draft PR #3 introduces a v3 canonical graph and a typed EngineIR compiler boundary. The original browser editor still handles v1/v2; the separate authenticated `/v3` workbench edits the canonical v3 graph directly. It is **not a complete network simulator**. The project includes an API-level, losslessly migratable `NetworkDocument v2` schema with typed interfaces, IPv4 addressing, VLANs, routes and OSPF metadata. The browser now supports both v1 and native v2 projects. The v2 editor preserves typed facts and raw legacy INET overrides, and distinguishes document-valid facts from features that are actually bound to the engine. Unbound v2 features are explicitly document-only and cannot silently run in INET. Current PR #2 engine/architecture results and replay instructions are in [the 2026-12-05 verification report](docs/ENGINE_VERIFICATION_2026-12-05.md); its [10-scenario raw evidence bundle](docs/evidence/pr2-engine-evidence-d602b14ad47c25a3053f469dc2def872a78b3f96.tar.xz) is bound to code commit `d602b14ad47c25a3053f469dc2def872a78b3f96`. The earlier [9-scenario evidence bundle](docs/evidence/pr2-engine-evidence-aae49cde33d04d8d73c60e27c55f407f2546bcaf.tar.xz) is historical. [docs/verification.md](docs/verification.md) preserves historical PR #1 observations. [Renovation status](docs/RENOVATION_STATUS_2026-12-05.md) and [architecture decisions](docs/ARCHITECTURE_DECISIONS.md) distinguish code-tested changes from unverified protocol behavior.

For changes **after** the historical R0 10/10 evidence, see [R1+ architecture renovation and remaining blockers](docs/ARCHITECTURE_RENOVATION_POST_R0.md). The historical 10/10 engine result must not be presented as a verified result on the current source revision. Source-only and browser CI do not run OMNeT++/INET.

## PR #3: canonical v3 workbench and protocol acceptance

The v3-native browser workbench is available at `http://127.0.0.1:8765/v3`.
It provides direct versioned graph/fact CRUD, save/open, explicit v1/v2-to-v3
migration, JSON project export/import, and CSV/XLSX/ODS source inspection,
explicit graph-column mapping and atomic preview/apply. The legacy v1/v2
workbench remains available at `/` for backwards compatibility.

Strict engine adapters are registered for IPv4/static routing,
`network.traffic.icmp@2` PingApp stimulus, typed OSPFv2
area/router/interface configuration, typed RSTP switch configuration, and
INET-specific `network.layer2.vlan.policy@1` per-port policy. Unsupported
facts and variants remain preservable but never executable. A versioned
adapter and source-only tests do **not** establish working engine behavior.
Current engine acceptance, unresolved risks and the explicit merge gates are
in [the 2026-12-06 architecture audit](docs/ARCHITECTURE_AUDIT_2026-12-06.md)
and [security and release assessment](docs/SECURITY_AND_RELEASE_ACCEPTANCE_2026-12-06.md).
This candidate is **not** a complete substitute for Cisco Packet Tracer.

## Run locally

This checkout uses the existing OMNeT++ 6.4.0 / INET 4.7.0 installation at `/workspace/Sim-engine`. Sim does not install or rebuild that engine. The same headless runtime is also stored as ordinary Git blobs in [`third_party/sim_engine_linux_x86_64/`](third_party/sim_engine_linux_x86_64/); its restore and platform limits are documented there.

```bash
cd /workspace/Sim
python3 tools/run_local.py --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765` in Google Chrome, Chromium or Mozilla Firefox. The server prints a temporary access key to its terminal; enter it in the local page. The key stays in the current browser tab's `sessionStorage` and is not included in projects. Stop Sim with `Ctrl+C`.

The server binds only to loopback. Projects, run outputs and product extensions are stored under `work/app-data/` in this checkout. Set `SIM_ENGINE_ROOT` or pass `--engine-root` if the existing engine is elsewhere; set `SIM_DATA_DIR` or pass `--data-dir` to choose another writable data directory.

No package installation is needed for the app. It uses Python's standard library. The real engine is required to run simulations; without it, Sim reports that it is unavailable. The app does not open a browser automatically.

## Restore the repository engine bundle

On Linux x86_64, restore the pinned headless runtime into a new directory (the restore tool refuses to overwrite an existing destination):

```bash
python3 third_party/sim_engine_linux_x86_64/restore_engine.py \
  --destination /workspace/Sim-engine-restored
source /workspace/Sim-engine-restored/activate.sh
python3 tools/run_engine_matrix.py --engine-root /workspace/Sim-engine-restored \
  --output work/independent-engine-matrix --allow-extension-build
```

The engine package, checksums, license/source notices and direct GitHub download instructions are in [`third_party/sim_engine_linux_x86_64/README.md`](third_party/sim_engine_linux_x86_64/README.md). It contains a compiled OMNeT++ 6.4.0 / INET 4.7.0 copy plus their source trees; it does not install system libraries. Use the manifest's Debian/glibc ABI requirements on another host.

OMNeT++ requires its commands to run inside an `opp_env` shell. Sourcing
`activate.sh` prepares the root's runtime paths; use Sim's runner or the
documented `opp_env run ... -c 'opp_run -v'` command. A raw `opp_run -v`
outside that shell is rejected by OMNeT++.

## Use the current app

1. Add a StandardHost, EthernetSwitch or OspfRouter profile, or use expert mode to select a discovered NED type.
2. Select two devices and explicit gate indexes to create a physical link. Layout and proximity never create links.
3. Use the inspector for NED parameters and typed INI settings. Unsupported global loader/output settings are rejected.
4. Save locally, or import/export the `.sim` JSON project format.
5. Select one of ten defined reference fixtures. The catalog displays `ENGINE_REVALIDATION_REQUIRED` because historical engine evidence does **not** establish correctness at this checkout. Only a fresh run with independently replayable `.sca/.vec/.vci`, input bytes bound to the committed scenario catalogue, and packet-vector activity when the rubric asserts traffic can return `SCENARIO_VERIFIED`. Passing or failing custom assertions without a catalogue binding returns `CUSTOM_ASSERTIONS_PASSED` or `CUSTOM_ASSERTIONS_FAILED`; a failed reference catalogue rubric returns `SCENARIO_REJECTED`. A student repair returns `REPAIR_OUTCOME_PASSED` or `REPAIR_OUTCOME_FAILED` after verification of the committed repair rubric; this is **not** a causal-diagnosis certification. A run without assertions returns `ENGINE_TESTED`.
6. Use **Importera CSV / XLSX / ODS** for network documentation. Inspect each workbook, explicitly map source columns, review each candidate row and source cell, then Apply. V1 supports devices/links; v2 additionally supports IPv4 addresses, VLAN memberships, static routes and OSPF instances.
7. Use **Migrera till v2** to retain existing network facts and legacy INET overrides while enabling stable interface IDs and typed configuration in the browser. The typed editor supports service/traffic/fault metadata but these fields are document-only until verified INET bindings exist.
8. Use **Körarkiv** to inspect retained local run results and **Hämta råbevis** to download a bounded, authenticated tar.gz containing the exact run files. Terminal engine evidence is never auto-deleted; explicit deletion requires confirmation. A downloadable archive may contain a failed or incomplete run and is not proof of protocol correctness. Its manifest and raw results must still be independently replayed before any claim of verification. Export important raw evidence before deleting it.

V1 project data contains explicit modules, links and settings. V2 stores explicit devices, stable interfaces, physical links and typed IP/VLAN/route/OSPF/services/traffic/fault facts. Import provenance and source cell references are preserved. The separate `viewLayout` stores screen coordinates. Free-form text never creates inferred cables, addresses or routes.

## Verify the code

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile sim/*.py tools/*.py
node --check webapp/app.js && node --check webapp/typed-editor.js
```

Run one fixture through the real engine:

```bash
python3 tools/run_scenario.py \
  tests/fixtures/g2/direct-hosts.json \
  tests/fixtures/g2/direct-hosts.expected.json \
  --engine-root /workspace/Sim-engine \
  --inventory capabilities/inet-4.7.0.json \
  --output work/manual-runs
```

Each run gets a new directory and an atomically published manifest. Stdout carries only a bounded runner-control response with its directory identifier and manifest SHA-256; large observations stay on disk. The runner uses `opp_env ... --no-build`, records versions and hashes, and checks scalars written by OMNeT++/INET. It does not emulate network behavior in Python.

## Independent migration and evidence

Use `POST /api/projects/migrate` with `{ "document": <v1 document> }` to obtain a lossless v2 representation, or migrate directly from the browser toolbar. Native v2 editing and save/open work in the browser. `POST /api/projects/validate` returns `engineCompilable` and `engineBlocker` separately from schema validity. `compile_document` accepts v2 only for individually supported INET bindings and rejects unbound semantics with `NOT_SEMANTICALLY_BOUND`. v2 structured imports are transactional and preserve file hashes plus per-cell receipts.

The source-only CI includes real local HTTP/API integration tests, fail-closed semantic/import tests, storage quotas and secure evidence-deletion tests; a separate supported-browser job runs an available Chrome, Chromium or Firefox and saves screenshots, including v2 migration, typed VLAN, v2 spreadsheet import, real port selection and a missing-engine negative case. Neither job runs the OMNeT++/INET engine. Incident report exports keep student notes separate from engine evidence and include run manifest references. A verified scenario requires real scalar assertions and replayable raw evidence. A repaired training scenario runs the student workspace rather than the original fixture.

## Browser test policy

Sim targets Chrome, Chromium and Firefox on Linux. For the common local UI/E2E
gate, a real passing test in **any one** available supported browser is
sufficient; a pass in one does not prove that the others work. Run
`python tools/browser_smoke.py --browser auto` to select an installed
browser automatically, or use `--browser chrome|chromium|firefox` to
test one explicitly. Missing Google Chrome must not prevent use of Chromium or
Firefox. Browser smoke deliberately uses a missing engine and never certifies
network protocol execution.

## Real engine gate

From a clean checkout with the restored engine, run `python3 tools/run_engine_matrix.py --engine-root /workspace/Sim-engine-restored --output work/independent-engine-matrix --allow-extension-build`. This attempts all ten real OMNeT++/INET scenarios and independently replays raw evidence. The tool fails when any case is missing, unverified or run on another source revision. Passing source-only and browser tests **must not** be interpreted as passing this engine gate. The G2 shortcut `python3 tools/verify_g2_engine.py --engine-root /workspace/Sim-engine-restored` invokes exactly the same runner, freshness checks and independent verifier for the three G2 fixtures; it does not confer any weaker definition of passing.

The archived raw-evidence download is a tar.gz containing a `sim-evidence/<run-id>/` directory. It includes the exact source document and expectation bytes as well as their normalized compiled forms. Extract only in a dedicated directory, locate `manifest.json` under its `engine-evidence/scenario-.../` subtree, and run `python3 tools/verify_evidence.py <path-to-manifest> --engine-root /workspace/Sim-engine`. You need the **same clean source commit** recorded in the manifest and the pinned engine binaries. SHA-256 checks ensure archive consistency with its manifest but do not constitute a digital attestation that the engine produced those bytes.

## Offline source archive

Run `python3 tools/package_offline.py --output work/releases/Sim-source.tar.gz` from a clean checkout. This creates a deterministic, SHA-256-indexed tarball containing the local app, UI, scenarios and validation tools. It **does not** include OMNeT++/INET or install a simulation engine. Extract on Linux and run `python3 tools/run_local.py`; set `SIM_ENGINE_ROOT` to a separately installed, pinned compatible engine for actual simulation.

## Current legal and support limits

The public engine bundle preserves OMNeT++ 6.4.0's Academic Public License 1.1, its corresponding source tree, INET 4.7.0's LGPL-3.0 source and notices, and the licenses for included opp_env/Python dependencies. OMNeT++'s license is non-commercial absent separate permission. Read the exact license texts in the package before any redistribution or commercial use; the package does not change those upstream terms.

The pinned YadiLab Legacy repository revision `aac82926ced3dbf4cac09242530762ac3da1fe80` has no root license file or package license metadata. Sim recreates the dark three-panel/SVG design independently; it does not copy Legacy source, assets or its network engine. See the limitations and UI verification in [docs/verification.md](docs/verification.md).

## DHCP-PCAP-inspektion – körbar funktion i appen

Den avancerade v3-arbetsytan (`/advanced`) har en **DHCP · analysera
verklig PCAP**-panel. Välj en riktig klassisk Ethernet-PCAP (högst
8 MiB), eventuellt en förväntad poolstart och poolslut, och klicka
`Analysera DHCP-paket`. Appen visar klienternas MAC-identiteter,
DORA-pakethistorik, erhållna DHCPACK och annonserad lease-tid,
T1-unicast och T2-broadcast, avvikande DHCP-xid, erbjudanden/ACK utanför
angiven pool och flera olika klienter som får överlappande ACK för
samma IPv4. Inget resultat byggs från påhittad nätverkstrafik.

Samma funktion kan anropas från ett klientprogram på den lokala,
autentiserade HTTP-endpointen `POST /api/tools/dhcp-pcap/analyze`
med JSON `{"pcapBase64":"...","expectedPool":{"start":"192.0.2.100","end":"192.0.2.199"}}`.
`expectedPool` är valfritt, men måste vara ett giltigt komplett par
om det anges. Den vanliga lokala åtkomstnyckeln, CSRF-token och
same-origin-kontrollen gäller. Ingen inmatad filväg tillåts.

Kommandoradsversionen analyserar en verklig PCAP direkt:

```bash
python3 tools/analyze_dhcp_pcap.py ./dhcp.pcap \
  --pool-start 192.0.2.100 --pool-end 192.0.2.199
```

Datan är **observerade paketsändningar**, inte en simulering av
DHCP-serverns interna leasetabell och inte bevis för att en viss klient
installerade en adress. Produktens v3 DHCP-protokollbindning är ännu
`NOT_SEMANTICALLY_BOUND`. En komplett PCAP med noll DHCP-paket
returnerar noll observationer, inte en uppfunnen lease.

### Native checked DHCP engine – executable, separately gated

The C++ `sim.observers.CheckedDhcpServer` is an actual OMNeT++/INET
`DhcpServer` subclass, not a Python lease emulator. It combines source
checks for pool membership, refusal of currently occupied address
claims and renewal by a different MAC, and retirement/reuse of expired
leases, while deferring real DHCPOFFER/DHCPACK and socket/kernel network
execution to the pinned INET server. The strict dedicated native runner
is invoked with the already installed pinned engine:

```bash
python3 tools/run_native_checked_dhcp.py \
  --engine-root /path/to/sim-engine \
  --output /tmp/checked-dhcp-$(date +%s) \
  --timeout 55
```

It compiles the C++ implementation and runs six real INET scenarios
(three original server controls versus three checked server cases):
two independent StandardHosts deliberately claiming a collision,
two independently legitimately claiming free pool slots, and a
nonrenewing owner followed by a second physical host reclaiming an
expired one-slot lease. The required independent offline raw replay
opens all 18 original Ethernet PCAP files and 6 native IPv4 scalar
files, re-derives the exact source NED/INI and re-verifies the results.
The CI gates must complete successfully on the exact current commit
before this code may be asserted to work on the pinned engine.

**This is a constrained native DHCP server component**, not product
v3 GraphBindingContract registration, DNS/relay, spoof-resistant DHCP,
complete RFC 2131 or production network protection. Existing
`NOT_SEMANTICALLY_BOUND` product status remains.
