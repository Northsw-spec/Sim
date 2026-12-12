# Manual IPv4 execution policy and proof chain (PR #3, 2026-12-07)

## P1: Source-faithful IPv4 is mandatory for troubleshooting

The native NetworkDocument v3 typed IPv4 binding uses a **MANUAL_ONLY**
execution policy. The INET 4.7.0 Ipv4NetworkConfigurator defaults to
`addStaticRoutes=true` and `assignAddresses=true`. These defaults are
unsafe if a missing route or IP address is an intentional fault under test.

- With **any typed IPv4 facts, including zero static routes**, emit the
  configurator-scoped `addStaticRoutes=false`. Do not allow competing
  raw/module, wildcard or global overrides to turn it on.
- Retain `assignAddresses=true` **only to apply the exact, fully specified
  source-authoritative XML `<interface address="..." netmask="...">` records**.
  Turning `assignAddresses` off also prevents those source-declared
  addresses from being installed. No `x` placeholders are generated.
- Before any native v3 typed IPv4 execution, ensure that **each active
  Ethernet/PPP port on a supported IPv4 host/router has a source IPv4
  address fact**. A partially specified document can be preserved and
  edited, but fails closed at execution. The ordinary loopback 127.0.0.1
  is intrinsic to the INET stack and not inferred for a physical port.
- Explicit static-route XML remains independent of automatic route
  computation. Directly connected/on-link route behavior is the network
  stack's responsibility; positive same-SHA packet tests MUST pass
  with automatic shortest-path generation disabled.
- A future user-authorized automatic address/routing mode requires a
  **separately versioned, source-expressed policy**, independent tests
  and explicit display in the UI. No policy is inferred from omitted facts.

Motor tests include a route-free Ethernet/router/PPP network with exact
explicit addresses. It must not reach a remote destination merely because
INET could synthesize a route. Positive direct and manually routed cases
must still work, and route-negative controls must retain identical
source network IDs, seed, topology and traffic facts.

INET 4.7.0 references:
- https://inet.omnetpp.org/docs/4.7/api/files/src-inet-networklayer-configurator-ipv4-Ipv4NetworkConfigurator.ned.html
- https://inet.omnetpp.org/docs/4.7/users-guide/ch-network-autoconfig.html

## Linux release source identity

For `pull_request`, GitHub's `github.sha` is the synthetic merge SHA;
it is **not** the PR branch HEAD verified by the engine proof.
The Linux archive job now derives `VERIFIED_HEAD_SHA` from
`github.event.pull_request.head.sha || github.sha` for checkout,
clean-tree validation, archive naming, embedded `build-info.json`
and artifacts, and the package verifier compares it with the embedded
source manifest. The same semantics work for a branch push.

This corrects the identity mismatch, but source-commit agreement is NOT
itself proof that every compiled package workflow runs full end-to-end
simulation or establishes upstream binary supply-chain provenance.
Those are separate release acceptance requirements.

GitHub reference:
- https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows
