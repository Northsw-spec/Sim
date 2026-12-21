# Canonical v3 tabular import – explicit schema, source receipts

The v3 import endpoint accepts CSV/XLSX/ODS through the existing bounded
inspector and formula-safe decoder. A caller must explicitly map source columns
to one of three canonical v3 arrays:

- `elements`: `id,kind,properties` plus optional `parentId,sourceIdentity`
- `relations`: `id,kind,sourceId,targetId,properties` plus optional `sourceIdentity`
- `facts`: `id,kind,kindVersion,data,references` plus optional `ownerId,sourceIdentity`

Properties, data, references and sourceIdentity require strict JSON literal cells.
No device types, gates, port IDs, cabling, addresses, routes or VLAN memberships
are inferred. All source rows are assembled into an isolated copy before
`validate_document` and `engine_binding_readiness` run. Rejected imports do
not mutate the document; successful candidates include source-file SHA-256,
row/cell receipts and explicitly count additions.

This is also exposed in the v3 workbench: select CSV/XLSX/ODS source files,
inspect each table, choose the v3 target array and explicitly map columns.
The candidate preview reports source cells and readiness without mutating
the project. A separate confirmation atomically applies the validated graph.
A browser smoke test exercises the complete CSV mapping/preview/apply flow.
A `.sim` project import remains available independently.

Each inspection or apply operation shares its expansion budget across all
uploaded files and worksheets: at most 50,000 expanded rows and 250,000
combined source-cell expansions and output cell slots, in addition to the
existing per-file archive, worksheet, row and column limits. ODS repeated-row
and repeated-column counts are checked against those budgets before repeated
cells or rows are allocated.

## Source import module ownership

`sim/importers.py` inspects source files and decodes uploads.
`sim/import_contract.py` owns the shared error type, limits and expansion
budget. `sim/import_coverage.py` validates mapping shapes and records
explicit table and column exclusions. Existing imports from
`sim/importers.py` remain available to callers.
