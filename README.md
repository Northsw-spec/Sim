# Sim — NetworkDocument v3 + approved YadiLab topology UI

Sim is a local non-commercial network lab for Linux x86_64. The approved
YadiLab graphical topology design is the **sole public workbench** at
`http://127.0.0.1:8765/`; there is no separate Classic or form-only v3 editor.

## Architectural contract

- Only **NetworkDocument v3** is the supported source model for product
  Save/Open, imports and simulator runs. Legacy v1/v2 product formats and
  migrations are deliberately rejected. The historical v1/v2 NetworkDocument fixtures have been replaced by direct-v3 sources; independently versioned assertion rubrics are not legacy NetworkDocuments.
- The one YadiLab workspace provides a topology canvas, inspector,
  inventory, explicit link editing, layout and evidence-facing tools.
  Some features still require full v3 integration and independent evidence.
- CSV/XLSX/ODS source import retains original cell provenance and requires
  explicit approval. The named six-sheet `Nodes/Interfaces/Links/Zones/Layout/
  Metadata` profile produces a **documentation-only v3 graph**; its links
  do not become invented physical INET cables or verified packet delivery.
- A source document, an editable visual graph, an EngineIR construction, and
  real network behavior are distinct claims. Only verified compiled native
  OMNeT++/INET runs with independently replayable original evidence can
  support a simulation behavior claim.

## Run locally

```bash
python3 tools/run_local.py
```

With a compatible pinned engine configured via `SIM_ENGINE_ROOT`, open the
localhost URL printed in your terminal and enter the local access key.
For downloaded Linux bundles, read `packaging/linux/README-LINUX.txt`.
The official Debian 13 build launches with `./Sim`; for interface-only
inspection use `./Sim --editor-only`.

## Verification and governance

```bash
python3 -m unittest discover -s tests -v
python3 tools/browser_smoke.py --browser auto
```

All changes remain in the existing [Draft PR #7](https://github.com/Northsw-spec/Sim/pull/7)
on `fix/main-release-artifact-layout`. No merge without explicit user
approval. See [CURRENT_PHASE](docs/CURRENT_PHASE.md) and
[P1 integrated acceptance](docs/P1_INTEGRATED_ACCEPTANCE.md). P1 is
`IN_PROGRESS`, §6.1 remains `PARTIAL` until exact-head acceptance passes.

## P0 governance baseline and branch lifecycle

P0 is DONE. The last independently verified P0 protected-main governance
baseline is `a52bed225581fbc9bc2712317bcf1b1961e5aba5`.
The permanent-branch rule is that only `main` is permanent between phases. At most one temporary feature branch and one Draft PR are permitted during development. This repository's current implementation PR is Draft #7.
No merge until the owner explicitly approves it. The exact current
phase and current CI are recorded in `docs/CURRENT_PHASE.md` and GitHub.
