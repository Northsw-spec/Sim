# v3 source-faithful visual graph projection (PR #3, 2026-12-07)

## Boundary

The visual workspace is **not a packet simulator**. It renders the validated,
canonical `NetworkDocument v3` directly; protocol or vendor behavior
cannot be inferred from proximity, labels or line colors.

A source record is represented by its **original ID** in an SVG
`data-node-id`, `data-port-id` or `data-relation-id`, not by a generated
visual surrogate. Every `network.group`, `network.device` and
`network.module` receives its own node/box. Each authored
`network.interface` or `network.gate` receives an individual SVG port
marker and an exact source-binding tooltip. Every relation whose
source/target have a visible owner is drawn, with directed connections
distinct from bidirectional physical cables. A summary explicitly counts
resources that cannot yet be rendered and relations with invisible owners;
the UI never silently claims they are represented.

Generated compound group nesting follows `parentId` and uses a purely
deterministic view layout. No executable grouping or link ownership is
created by the renderer. Flat legacy device-only layout positions are
preserved. User-authored IP facts are displayed on their owning physical
device; missing addresses stay missing and no IP is invented.

The browser test in `tools/browser_smoke.py` imports two **validated v3
source fixtures**, checks exact SVG source-ID equality for all expected
nodes, ports, and relations, and stores Chromium screenshots:
- Directed functional modules crossing two generated group boundaries.
- Mixed Ethernet and PPP hosts/router and their real physical interfaces
  nested in compound groups.

The current improvement is a **read-only, deterministic projection**.
Manual drag placement of groups/modules, per-packet runtime animation,
VLAN status overlays, geographic map coordinates, packet inspection, and
discovery of protocol states are separate future capabilities with their
own explicit source/evidence contracts.

Related documentation:
- https://doc.omnetpp.org/manual/ch-ned-lang
- `docs/COMPOUND_HIERARCHY_BINDING.md`
