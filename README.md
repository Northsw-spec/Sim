# Sim — canonical v3 network lab

Sim is a local, non-commercial Linux network simulation application with an authenticated
**single NetworkDocument v3 workbench** at `http://127.0.0.1:8765/`.

The application uses a real version-pinned OMNeT++ 6.4.0 / INET 4.7.0 runtime.
A valid graph or compiled NED/INI file is not proof of correct packet behavior.

## One user interface, no legacy project migration

From 2026-12-14, the YadiLab Legacy and Classic v1/v2 browser editors are
retired. The only supported user interface is the canonical v3 editor at `/`.
Routes `/legacy`, `/classic`, `/advanced` and the old `/v3` alias are retired.

The v3 editor imports and exports v3 projects only. No silent v1/v2 migration
is performed. Existing file compatibility is not a product requirement.

**Current v3 source import remains:** explicit CSV/XLSX/ODS inspection,
column mapping, exclusion decisions and preserved source provenance. Import
must never invent ports, links, addresses, configuration or packet results.

## Launch and testing

Run `python3 tools/run_local.py`. Set `SIM_ENGINE_ROOT` to an actually verified,
compatible pinned OMNeT++/INET installation; the terminal prints the local
URL and temporary access key.

```bash
python3 tools/package_offline.py --output work/releases/Sim-source.tar.gz
python3 -m unittest discover -s tests -v
```

Source-only validation is not native engine verification.

## Project status

Current phase: [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md).
Requirements: [MASTERPROMPT.md](MASTERPROMPT.md) and [STYRDOKUMENT.md](STYRDOKUMENT.md).
Native acceptance: [docs/P1_INTEGRATED_ACCEPTANCE.md](docs/P1_INTEGRATED_ACCEPTANCE.md).
Development remains in [Draft PR #6](https://github.com/Northsw-spec/Sim/pull/6);
do not merge without explicit repository-owner approval.

P0 is DONE; P1-INTEGRATED-ACCEPTANCE is IN_PROGRESS (not approved for merge).
Main governance baseline `a52bed225581fbc9bc2712317bcf1b1961e5aba5`.
Under the branch policy, only `main` is permanent; at most one temporary
implementation branch and Draft PR may be open. Owner approval is always
required before merge. Current base: `15f470e85670546fb59a8fb57d0e173a073410f1`.
