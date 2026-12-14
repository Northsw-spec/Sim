# Pinned OSPFv2 same-state carrier acceptance

Use the verified Sim build of OMNeT++ 6.4.0 / INET 4.7.0 (INET source
dfe270b21f38856874e3ba50ef964bd557e4bb99). The INET release library SHA-256
is f8f85c034f92573bb11b16035348009459ab866030cc021c975a589ed5da31a7 and includes
the existing tools/inet-4.7.0-ospfv2-carrier.patch. The product binary is used
as installed. A separate, test-only ELF library interposes and delegates to
native INET symbols. It is built with the pinned headers and release ABI
(NDEBUG enabled; ModuleRefByPar layout depends on it). The build JSON archives
the compiler, full command, binary and source hashes and patch identity.

Run from a clean checkout:

    python3 tests/ospf_carrier_acceptance.py --engine-root "$ENGINE" --output "$RESULTS"
    python3 tests/ospf_carrier_acceptance.py --replay --engine-root "$ENGINE" --output "$RESULTS"

The existing scenario runner builds the same source document and rubric in
all three runs. Only the test process decorates its native launch. The
ordinary run uses no extra library. The setter control and injection run
use identical probe timers on Transit. The setter control repeats the current
value through setCarrier(), which must produce zero deliveries. The injection
uses the real InterfaceTable as signal source and emits interfaceStateChanged
with a NetworkInterfaceChangeDetails object for F_CARRIER and the registered
eth1 interface. The probe verifies the exact subscribed OSPF instance and
records the receipt only after calling the pinned native receiveSignal body.
No interface is disconnected or reconfigured by the extra signal itself.

There are eleven probe events (six UP and five DOWN) starting before the
first physical cut and continuing after both reconnects. Physical cycles
occur at 45/90 and 110/125 seconds. The paired runs share topology, seed,
script, traffic and timer schedule. Replay binds each receipt to the native
registration and kernel event, checks synchronous OSPF state, neighbor and
IPv4 route snapshots, requires real SPF and Router-LSA activity in the
controls, and checks that probes add no SPF, Router-/Network-LSA origination
or INTERFACE_UP dispatches. Native logs and PingApp scalar assertions check
the two Full re-establishments, route reinstalls and traffic recovery.
The existing three-router test separately covers intact, permanently cut,
once-recovered and twice-recovered product runs.

## Observed limitation

A forced, otherwise valid interface signal reaches every subscriber. In the
pinned build, Ipv4RoutingTable rebuilds connected netmask routes on the carrier
signal, and Ipv4NodeConfigurator also refreshes IPv4 configuration on UP.
This causes real remove/add operations during the probe event even though the
IPv4 snapshots before and after are equal. Replay preserves and reports these
operations separately. It checks that they balance, rejects any OSPF-route
change or unrelated change in route history, and reports whole-signal IPv4
idempotence as PARTIAL when the churn exists. OSPF-specific assertions can
pass with this finding. The regular setter filters duplicate carrier values
before broadcasting, including on the unchanged product build.

The pinned workflow retains the OSPF probe library, build metadata, .sca,
.vec, .vci, .rt, .elog, launch logs and run manifests. Replay uses the existing
whole-archive verifier and recomputes the OSPF assertions. Negative samples
modify receipt identity, signal, time, counters, state, routes, or manifest
bindings and must be rejected.

## Idempotent IPv4 route candidate (test-only)

The native suite additionally compiles `tests/native/Ipv4NetmaskIdempotent.cc` as a
separate candidate interposer against exactly the pinned 4.7.0 headers and
`libINET.so`. Its `Ipv4RoutingTable::updateNetmaskRoutes()` computes desired
`IFACENETMASK` routes and retains existing objects if source, destination,
netmask, gateway, interface, metric and administrative distance are unchanged.
Only stale routes are deleted and only missing routes added. The candidate
uses the same carrier signal injection, OSPF tests and raw route recorder as
the unchanged product binary. Replay requires **zero +/- route operations**
for directly connected routes at the eleven delivered same-state events;
`*I` interface observations are still permitted. The ordinary and unchanged
injection controls continue to run on the original verified product binary.

This is an isolated **candidate**: the shipping pinned libINET.so and installed
engine manifest are not changed. The candidate must not be presented as a
production fix until packaging/engine provenance, other media and lifecycle
regressions have been independently verified and adopted.

The source-to-binary promotion path is recorded in
`tools/inet-4.7.0-ipv4-netmask-idempotence.patch` and
`tools/relink_inet_ipv4_netmask.py`. The latter requires the original full
release-object tree: the shipped smaller engine bundle omits these objects.
The relink tool requires its original objects and inputs to reproduce the
shipping OSPF build byte for byte before replacing the IPv4 object. The
installation remains pinned to the original library. Exact native validation is required
before claiming the candidate passed, and complete re-attestation is needed
before shipping a changed engine.

## Connected routes with equal priority

The carrier acceptance also runs a separate two-port native fixture. The
ports share a prefix and metric. Loss and restoration of carrier on the
first port must preserve the second port's route and reselect the first port
when both return to equal priority. The previous delta update appended the
returning route behind its peer and failed at carrier restoration. The
fixture also tests separate administrative and carrier state, /32 exclusion,
metric changes, a forced same-state signal and the priority of a manual
route tied with the connected routes. The original library remains a
control and emits 13 removals of the unaffected route. The corrected
candidate must emit zero and retain its object. Replay checks the native
observations, route-history removals and hashes of the recorded files.
