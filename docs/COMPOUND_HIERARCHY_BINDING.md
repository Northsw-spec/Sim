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
  two endpoint modules are direct children of that compound.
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
connection. Links that attempt to jump from one nested compound to another
or from the root to a nested internal module still fail with
`HIERARCHY_BOUNDARY`. Such links require separately implemented explicit
compound boundary gates, not implicit tunnels or parent flattening.
Nested placement inside an arbitrary existing INET device remains blocked.

Group parent/ownership cycles, invalid owners, fabricated INET types in
group metadata and modifications of hierarchy by protocol adapters are
blocked. This is not a claim that arbitrary INET compound internals can
be extended.

## Same-SHA pinned engine test

`tools/run_v3_compound_integration.py` executes two source-driven
real OMNeT++ 6.4.0/INET 4.7.0 cases (four after the physical increment):

- `compound-two-pods-positive`: a generated site compound containing
  nested *west* and *east* compound modules. Both contain an independently
  bound real `ActivePacketSource.out --> PassivePacketSink.in`.
- `compound-east-slow-control`: same source graph and seed, except east
  source is explicitly slowed from 0.7 seconds to 5 seconds.
- `compound-ppp-direct-positive`: two INET hosts and a typed IPv4 configurator
  nested beneath site/physical-pod; a real PPP Cable and ICMP ping.
- `compound-ethernet-ppp-positive`: nested INET hosts/router with explicit
  IPv4 routes, Ethernet and PPP cables, plus actual end-to-end ICMP.

All cases must have independent raw replay, positive scalar assertions against
the full nested module paths, identical engine binaries and clean SHA.
They enter the same evidence release gate as the other registered proofs.
A source-only PASS does not count as engine verification.

Sources: [OMNeT++ NED language – modules and connections](https://doc.omnetpp.org/manual/ch-ned-lang),
[OMNeT++ NED appendix – connection hierarchy](https://doc.omnetpp.org/manual/appendix-ned-ref),
[INET 4.7 queueing modules](https://inet.omnetpp.org/docs/4.7/users-guide/ch-queueing.html).
