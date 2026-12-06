# Generated NED compound-module hierarchy (2026-12-06)

Same Draft PR #3. This is **production architecture code**, not a
documentation or presentation hierarchy. Independent network/INET runs
are required to call the implementation ENGINE_TESTED.

## New canonical graph and EngineIR representation

- Source identity `network.group` with `properties: {}` is an explicit
  generated NED compound *container*, not an existing INET network device.
  Nested groups use `parentId` pointing to another `network.group`.
- Functional `network.module` and physical `network.device` resources may
  reference a generated group with `parentId`, provided that each actual
  connection stays inside its direct owning group. `EngineNode.parent_group` and
  `EngineIR.groups` retain the hierarchy; legacy/v1/v2 and all ungrouped
  v3 models preserve their existing NED hash and root structure.
- The NED renderer emits **actual separately declared `module SimGroup_…`**
  compound types, with child compound instances and real INET functional
  submodules. Each `connections:` block contains only connections whose
  two endpoint modules are direct children of that compound, or one endpoint
  is an explicit gate of the owning group (inside) / a direct child compound
  instance (outside). Both sides are separately validated.
- `EngineIR.resolved_ned_names()` supplies **one shared, full dotted
  nested path** to the NED compiler and protocol adapters, including
  `Ipv4NodeConfigurator.networkConfiguratorModule`. This avoids the
  incorrect short-name reference to a configurator inside a pod.
  A source `site→west-pod→source`
  is compiled as a true `g_site.g_west.m_source` hierarchy rather than
  emitted as a root module.
- Source graph ownership and link topology participate in canonical naming,
  while generation is deterministic under permutation of input collections.
- No new packet engine, no virtual machine, no newly invented protocol state.

## Strict scope and prohibited shortcuts

Executable bindings now include **functional modules with verified directed
INET gates** and **physical network devices with version-bound Ethernet/PPP
interfaces and channels**. A physical cable between two devices directly
owned by the same generated compound is a normal local NED `<-->`
connection. Direct cross-group links without explicit source-declared
boundary gates **still fail** with `HIERARCHY_BOUNDARY`.

The new `network.gate` on a generated `network.group` declares a
*scalar*, NED `input`, `output` or physically-typed `inout`
**compound boundary** port.
Every directed `network.directed-connection` touching a group gate must
declare `properties.scopeGroupId` (group ID, or null for root).
Exactly one inside and one outside arc must connect each boundary port.
The inside direction is the inverse of the exterior direction, according
to OMNeT++ NED semantics. A group gate can **never** silently become an
Ethernet/PPP port, have an index, synthesize a channel or skip an owning
compound level. Both source schema and post-adapter EngineIR enforce this.

Generated physical `inout` boundary gates carry exactly one
`properties.binding.mediaKind` from the pinned physical port family
registry (`network.ppp` or `network.ethernet`); they cannot be used as
functional input/output gates. Each same-media physical segment owns its
own explicit channel and parameters. This is **not** a synthetic cable
through hierarchy: the three source-authored local cables are present in
the NED at the west, site and east levels respectively. Missing or
duplicate gate-side connections, unverified media and cross-level
shortcuts are rejected. Only physical ports actually exercised in
same-SHA motor evidence may be called ENGINE_TESTED. Timed fault events
on generated physical boundary cables stay fail-closed until ScenarioManager
is independently verified for this port shape. Nested placement inside
arbitrary existing INET device types remains blocked.

Group parent/ownership cycles, invalid owners, fabricated INET types in
group metadata and modifications of hierarchy by protocol adapters are
blocked. This is not a claim that arbitrary INET compound internals can
be extended.

## Same-SHA pinned engine test

`tools/run_v3_compound_integration.py` executes two source-driven
real OMNeT++ 6.4.0/INET 4.7.0 cases (nine after physical inout increment):

- `compound-two-pods-positive`: a generated site compound containing
  nested *west* and *east* compound modules. Both contain an independently
  bound real `ActivePacketSource.out --> PassivePacketSink.in`.
- `compound-east-slow-control`: same source graph and seed, except east
  source is explicitly slowed from 0.7 seconds to 5 seconds.
- `compound-ppp-direct-positive`: two INET hosts and a typed IPv4 configurator
  nested beneath site/physical-pod; a real PPP Cable and ICMP ping.
- `compound-ethernet-ppp-positive`: nested INET hosts/router with explicit
  IPv4 routes, Ethernet and PPP cables, plus actual end-to-end ICMP.
- `compound-cross-pod-positive`: a real INET ActivePacketSource feeds an
  east-pod PassivePacketSink via west output and east input boundary gates,
  each source-declared connection scoped at its correct NED compound.
- `compound-cross-pod-slow-control`: same source topology with an explicitly
  slower west source; independent packet observations must change.
- `compound-cross-ppp-positive`: cross-group real INET PPP host-to-host ping,
  via three separately authored `Cable` channels at exactly their owning NED scopes.
- `compound-cross-mixed-positive`: real INET Ethernet-router-PPP ping, with
  the routed PPP leg passing through two generated inout group boundaries.
- `compound-cross-mixed-missing-route`: identical explicit mixed-media
  hierarchy but an absent static route; negative L3 observations must fail
  rather than silently autoconfigure connectivity.

All cases must have independent raw replay, positive scalar assertions against
the full nested module paths, identical engine binaries and clean SHA.
They enter the same evidence release gate as the other registered proofs.
A source-only PASS does not count as engine verification.

Sources: [OMNeT++ NED language – modules and connections](https://doc.omnetpp.org/manual/ch-ned-lang),
[OMNeT++ NED appendix – connection hierarchy](https://doc.omnetpp.org/manual/appendix-ned-ref),
[INET 4.7 queueing modules](https://inet.omnetpp.org/docs/4.7/users-guide/ch-queueing.html).
