# Sim

Sim is an in-progress, local network lab built around a coordinate-free network document and real OMNeT++/INET runs. It is **not a complete network simulator**. The project includes an API-level, losslessly migratable `NetworkDocument v2` schema with typed interfaces, IPv4 addressing, VLANs, routes and OSPF metadata. The current browser editor still uses v1. Unbound v2 features are explicitly document-only and cannot silently run in INET. The verified scope and its limits are in [docs/verification.md](docs/verification.md).

## Run locally

This checkout uses the existing OMNeT++ 6.4.0 / INET 4.7.0 installation at `/workspace/Sim-engine`. Sim does not install or rebuild that engine.

```bash
cd /workspace/Sim
python3 tools/run_local.py --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765` in Google Chrome. The server prints a temporary access key to its terminal; enter it in the local page. The key stays in the current browser tab's `sessionStorage` and is not included in projects. Stop Sim with `Ctrl+C`.

The server binds only to loopback. Projects, run outputs and product extensions are stored under `work/app-data/` in this checkout. Set `SIM_ENGINE_ROOT` or pass `--engine-root` if the existing engine is elsewhere; set `SIM_DATA_DIR` or pass `--data-dir` to choose another writable data directory.

No package installation is needed for the app. It uses Python's standard library. The real engine is required to run simulations; without it, Sim reports that it is unavailable. The app does not open a browser automatically.

## Use the current app

1. Add a StandardHost, EthernetSwitch or OspfRouter profile, or use expert mode to select a discovered NED type.
2. Select two devices and explicit gate indexes to create a physical link. Layout and proximity never create links.
3. Use the inspector for NED parameters and typed INI settings. Unsupported global loader/output settings are rejected.
4. Save locally, or import/export the `.sim` JSON project format.
5. Select one of the nine current engine-verified scenario files, or run the current document. A custom document without assertions is labeled `ENGINE_TESTED`, not `SCENARIO_VERIFIED`.
6. Use **Importera CSV / XLSX / ODS** for network documentation. Inspect the workbook, map each table to devices or links, review the candidate rows and source cells, then explicitly Apply. Cancel leaves the project unchanged.

Project data contains explicit modules, links, settings and import provenance. The separate `viewLayout` stores screen coordinates. Current import does not create IP/interface/route entities or infer them from free-form text.

## Verify the code

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile sim/app.py sim/domain.py sim/importers.py tools/run_local.py tools/run_scenario.py
node --check webapp/app.js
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

Each run gets a new directory and manifest. The runner uses `opp_env ... --no-build`, records versions and hashes, and checks scalars written by OMNeT++/INET. It does not emulate network behavior in Python.

## Independent migration and evidence

Use `POST /api/projects/migrate` with `{ "document": <v1 document> }` to obtain a lossless v2 representation. It can be validated or saved through the local API, but the browser editor refuses to open it until an editable v2 UI is ready. `compile_document` accepts v2 only for individually supported INET bindings and rejects unbound semantics with `NOT_SEMANTICALLY_BOUND`.

The source-only CI includes real local HTTP/API integration tests; a separate Chrome job runs actual Google Chrome and saves screenshots. Neither job runs the OMNeT++/INET engine. Incident report exports keep student notes separate from engine evidence and include run manifest references. A verified scenario requires real scalar assertions and replayable raw evidence. A repaired training scenario runs the student workspace rather than the original fixture.

## Offline source archive

Run `python3 tools/package_offline.py --output work/releases/Sim-source.tar.gz` from a clean checkout. This creates a deterministic, SHA-256-indexed tarball containing the local app, UI, scenarios and validation tools. It **does not** include OMNeT++/INET or install a simulation engine. Extract on Linux and run `python3 tools/run_local.py`; set `SIM_ENGINE_ROOT` to a separately installed, pinned compatible engine for actual simulation.

## Current legal and support limits

OMNeT++ 6.4.0 in the provided installation carries the Academic Public License 1.1, which restricts use to noncommercial settings unless separately licensed. INET 4.7.0 carries LGPL-3.0. Review those licenses for the intended use before distributing or using Sim commercially.

The pinned YadiLab Legacy repository revision `aac82926ced3dbf4cac09242530762ac3da1fe80` has no root license file or package license metadata. Sim recreates the dark three-panel/SVG design independently; it does not copy Legacy source, assets or its network engine. See the limitations and UI verification in [docs/verification.md](docs/verification.md).
