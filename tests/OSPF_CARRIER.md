# Pinned OSPFv2 and IPv4 route-idempotence acceptance

The product engine is OMNeT++ 6.4.0 / INET 4.7.0, with INET source commit
`dfe270b21f38856874e3ba50ef964bd557e4bb99` and OMNeT++ source commit
`2cf25223fee7c2386f4c610f6fcb12d9585497ab`. Current product `libINET.so`
SHA-256 is `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`
(size 221,040,064 bytes). It contains the existing OSPF carrier correction,
the IPv4 connected-route delta update and the IPv4 configurator duplicate-UP
guard. The original shipped OSPF-only library (`f8f85c…`) is retained only as
a negative control.

## Build and package provenance

`tools/relink_inet_ipv4_netmask.py` requires the original full Debian 13 release
build, including the complete pinned INET release object tree. It first runs
`tools/relink_inet_ospfv2.py` and refuses to continue unless that control
reproduces the prior product `libINET.so` byte-for-byte. The corrected library
then relinks the same 1,684-object release list, replacing only
`Ospfv2.o`, `Ipv4RoutingTable.o` and `Ipv4NetworkConfigurator.o`. The selected
compiler is GCC/G++ 14.2.0. Both IPv4 source patches apply with `--fuzz=0` after
exact upstream source hash checks; the build manifest records each release and
linked object hash, all compile/link commands, patched source hashes, toolchain
and binary hash.

The library is inside the six-part ordinary-Git-blob package described by
`third_party/sim_engine_linux_x86_64/manifest.json`, not an overlay, loader shim
or runtime fallback. Acceptance restores the complete archive to a new isolated
engine root and verifies the restored tree, runtime identity and loaded INET
hash. The test probe can deliver/observe carrier notifications through native
INET/OSPF event paths, but it does not replace `Ipv4RoutingTable` or its
route-change methods.

## Same-state OSPF signal proof

Run from a clean checkout and a restored product engine:

```bash
python3 tests/ospf_carrier_acceptance.py --engine-root "$ENGINE" --output "$RESULTS"
python3 tests/ospf_carrier_acceptance.py --replay --engine-root "$ENGINE" --output "$RESULTS"
```

The paired ordinary, setter-control and injected-signal runs share one source
document, seed, traffic profile and schedule. Eleven signal events (six UP,
five DOWN) are scheduled across real link cycles. The setter-control repeats
the existing value through `setCarrier()` and must suppress all eleven
redundant calls. The injection emits `interfaceStateChanged` through the real
`InterfaceTable` for the subscribed `eth1` and `F_CARRIER`; native kernel event
logs bind each delivery to the intended OSPF receiver. Replay verifies the
synchronous OSPF state, neighbors, routes, SPF/LSA activity, packet assertions
and raw route history across all three runs.

For the product library, the eleven delivered same-state events produce no
unnecessary `+R`/`-R` operations for unchanged connected routes. Remaining
`*I` interface rows are classified separately. OSPF neighbor recovery, learned
routes and ICMP behavior match the paired controls. This OSPF proof does not by
itself cover the configurator, so the two-port test below independently checks
its multicast route effects.

## Connected-route identity, priority and legitimate changes

The native two-interface fixture checks equal-prefix/equal-metric selection;
actual carrier DOWN/UP; administrative DOWN/UP separately from carrier; UP
without carrier; `/32` exclusion; prefix changes; metric increase and return to
equal metric; and an explicit manual route tied with connected routes. At equal
connected-route priority, the returning route must regain the same selection
as the original INET ordering. The unaffected connected route must remain the
same route object. The product test observed zero unrelated connected-route
removals and no same-state route churn.

A configured IPv4 multicast route is also observed around a same-state UP
notification. The product configurator must emit zero multicast-route add and
remove events and preserve route count. The current native result was `0 0`.

## Negative controls and raw evidence

The old `f8f85c…` library was tested in a separate clean engine root. It failed
the same-state UP configurator assertion with the expected
`same-state UP reconfigured the multicast route table` error. This confirms
the test distinguishes the old product binary from the corrected library.

The replay rejects wrong interface/owner/signal/time, altered OSPF state or SPF
count, wrong neighbor, missing route snapshot or recipient, duplicate receipt,
missing native scheduler evidence, tampered route operation, wrong pinned
library, wrong document identity and wrong raw-route digest (15 rejected
mutations). The raw run archive retains `.sca`, `.vec`, `.vci`, `.rt`, `.elog`,
launch/build logs, probe source/library, manifests and hash lists. On the
restored-package run at Sim commit
`979e9f01b497740037fe65acafc697cc5e007821`, its local archive was 1,835,752
bytes with SHA-256
`13c6bcfddd7def38c24b9a84e34bcd27ad5f2e36b9ff3a0ba099d41121fd0669`.

The separate old-library negative-control archive has SHA-256
`a43bfed8b0b24021488248ee445f9703fef715401793a727410aaa54cc4ef1e4`. The
full native matrix, G5, packaged browser/Linux E2E and same-final-HEAD CI are
separate P1 gates. A focused pass does not mark the entire product acceptance
or phase complete; P1 remains `IN_PROGRESS` and §6.1 remains `PARTIAL` until
all applicable exit conditions pass.
