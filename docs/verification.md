# Verifieringsrapport

Datum: 2026-12-05. Workspace-branch: `codex/network-simulator-foundation`. OMNeT++: 6.4.0, build `260506-2cf25223fe`. INET: source metadata `inet-4.7.0-dfe270b21f`, upstream commit `dfe270b21f38856874e3ba50ef964bd557e4bb99`. Bibliotek: `/workspace/Sim-engine/inet-4.7.0/src/libINET.so`, SHA-256 `89dc037f8cce599ac74d0e84b1f7ce5a212fd87e1de7278fc8906b82caf45096`.

The installed engine was reused with `--no-build`; no installation or engine rebuild was run. The INET source tree has three platform-macro compatibility edits and 24 upstream placeholder files absent. The library hash matches the local inventory, but the source tree is therefore not described as an untouched upstream checkout.

## Verified behavior

| Area | Observed result | Evidence/status |
|---|---|---|
| Reuse check | `activate.sh`, executable `opp_run`, `libINET.so` and `opp_env` present; upstream ARPTest exits 0 and loads the existing INET library | `work/reuse-check-20261205T035301Z`; engine reused |
| Ethernet / IPv4 | Direct and switched paths: 2 pings sent, 2 received, 0% loss; missing route: 2 sent, 0 received, 2 no-route drops | `work/g2-engine-20261205T035001Z/manifest.json`; all three `SCENARIO_VERIFIED` |
| VLAN / TCP | Valid VLAN path transfers 1,048,576 bytes; bad VLAN tag receives 0 and increments drop counter | `work/scenario-g3-vlan-two-switch-20261205T040041Z/manifest.json`; `...vlan-two-switch-bad-tag-20261205T040138Z/manifest.json`; `SCENARIO_VERIFIED` |
| OSPFv2 | Valid path: 10 requests and 10 replies; area-mismatch negative path: 10 sent, 0 replies, 10 no-route drops | `work/scenario-g3-ospfv2-path-20261205T041305Z/manifest.json`; `...ospfv2-area-mismatch-20261205T041259Z/manifest.json`; `SCENARIO_VERIFIED` |
| RSTP | Ring: 3 nodes, 1 discarding port, 2 forwarding links, connected loop-free tree. Disabled-loop-control control: 3 forwarding links and loop present | `work/scenario-g3-rstp-ring-20261205T043232Z/manifest.json`; `...rstp-disabled-loop-control-20261205T043232Z/manifest.json`; `SCENARIO_VERIFIED` |
| Local app run | Two UI-created hosts and an explicit cable were saved, reopened and run; 168 OMNeT++ scalars observed; no scenario assertions were claimed | `work/e2e-app-data-20261205/runs/9020b9aac8c647c09ec16d1b2c04616b/engine-evidence/scenario-network-27s7dn6-20261205T050639Z/manifest.json`; `ENGINE_TESTED` |
| Scenario in UI | The first scenario was launched from the browser and passed its actual scalar assertions | `work/e2e-app-data-20261205/runs/1549cb02d0a44f549ae9c7c41c38aa7d/engine-evidence/scenario-g2-direct-hosts-20261205T050641Z/manifest.json`; `SCENARIO_VERIFIED` |

Raw `.sca`, `.vec`, `.vci`, logs and manifests are preserved in ignored `work/` run directories in this workspace. They are intentionally not committed as large binary result bundles.

## Browser and import checks

Real Playwright E2E used `/usr/bin/chromium`, Chromium `156.0.8078.79`. Google Chrome was not installed in this environment, so Chrome itself has not been tested.

The browser flow created two hosts and an explicit link, saved and reopened revision 1, ran the custom document (`ENGINE_TESTED`), ran the verified direct-host exercise (`SCENARIO_VERIFIED`), inspected a CSV device table, cancelled once without changing the two-device project, and applied it once to add the third device. The preview showed `Devices.csv:R2C1`. A global `load-libs` setting was rejected before entering the document. No page JavaScript exceptions occurred. The observed 422 was the expected rejection for that unsafe setting.

Layout was checked at 1440×900, 1920×1080 and 800×800 in Chromium. Each size had no horizontal document overflow. A topbar overlap found at 800×800 was corrected and rechecked; the responsive topbar is 80px tall and the project crumb sits above the status bar.

## Unit and syntax checks

`python3 -m unittest discover -s tests -v`: 23 tests passed. Coverage includes strict coordinate-free document validation, deterministic compilation, unsupported models and gate references, unsafe global INI settings, CSV/XLSX/ODS inspection, formula non-execution, source cells, XML entity rejection, ZIP traversal and compression-ratio limits, stale project revision rejection and atomic import provenance.

`python3 -m py_compile sim/app.py sim/domain.py sim/importers.py tools/run_local.py tools/run_scenario.py` and `node --check webapp/app.js` passed.

## Capability matrix

| Capability | Current truthful status | Limit |
|---|---|---|
| INET declaration inventory | `DISCOVERED_UPSTREAM` for 1,274 declarations | Discovery does not imply compile or runtime support |
| Generic document compiler | `MODEL_COMPILES` for the tested fixtures | Limited to explicit module types, gates, links and typed scalar/map/list/XML settings |
| StandardHost, EthernetSwitch, OspfRouter profiles | `SCENARIO_VERIFIED` in the listed scenarios | Not a full interface/IP/routing editor |
| CSV/XLSX/ODS read-only inspection | `ENGINE_TESTED` by importer unit tests | No full strict workbook schema, ValueMaps or general transformation language |
| Device/link import with explicit mapping | `BINDING_IMPLEMENTED`; one CSV Apply/Cancel flow passed in browser E2E | No imported interfaces/IP/VLAN/route objects; no conflict-resolution UI |
| RSTP observer | `SCENARIO_VERIFIED` for one ring and one disabled control | Narrow read-only product module; no generic event timeline |
| Local save/open | Browser E2E passed for one project revision; custom document subsequently `ENGINE_TESTED` | Revision conflict checks exist; revision history/undo is not implemented |
| BGP, RIPv2, DHCP, IPv6/ND, Wi-Fi, MPLS, PPP, multicast/QoS | `DISCOVERED_UPSTREAM` or `NOT_IMPLEMENTED` | No verified product scenarios or editor bindings |
| Training library | 9 `SCENARIO_VERIFIED` files | Below the requested 20 distinct exercises; no student diagnosis/rubric/report workflow |
| Browser engine flow | `ENGINE_TESTED` in Chromium | Google Chrome and incident-report export not tested/implemented |
| Pause/step/live edits | `UNSUPPORTED` | No native interactive runtime bridge |

The nine scenario files are three Ethernet/IPv4, two VLAN/TCP, two OSPFv2 and two RSTP/control cases. They are not claimed as a complete curriculum.

## UI reference and license

The visual reference is pinned to YadiLab Legacy commit `aac82926ced3dbf4cac09242530762ac3da1fe80`. Its root has no `LICENSE`, `COPYING`, `NOTICE` or package license declaration. This implementation therefore recreates the dark three-panel layout, topbar, SVG canvas, inspector and modal visual language independently. It has not copied Legacy code or assets and has not performed a pixel-diff against a running Legacy build.

The INET checkout reports LGPL-3.0 in `LICENSE.md`; the OMNeT++ distribution reports Academic Public License 1.1. This matters for commercial use and distribution.

## Material gaps

- The requested first release target of at least 20 useful exercises is not met.
- The current topology model is not a full neutral network schema: interface state, IP/IPv6 addressing, VLAN membership, routes and services are mostly represented through model-specific INI/XML parameters rather than typed domain entities.
- Import supports explicit device/link mapping only; no coordinate input is required, but interfaces, addresses, routes, conflict decisions, ValueMaps and transformations are not implemented.
- No BGP/RIP/DHCP/IPv6/ND/wireless scenarios, protocol tables, packet timeline, incident diagnosis or before/after report workflow is implemented.
- Expert NED/INI use is inventory-checked and constrained; this is not yet a broad, typed safe binding layer for arbitrary INET models.
- The UI is an independent visual recreation, not reused Legacy code, and only Chromium has been tested.
- No full installation/package flow is provided. Runtime assumes the existing engine paths or an explicitly configured compatible installation.

**PRODUKTEN ÄR INTE KOMPLETT.**
