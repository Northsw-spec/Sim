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

This is a low-level, lossless API. The browser's v3 table-import editor must
still expose source-table inspection, column mapping and previews; otherwise
its absence remains a separate UI acceptance gap. A `.sim` project import is
already supported in the v3 browser.
