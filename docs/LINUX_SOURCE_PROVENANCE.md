# Linux bundle engine and evidence provenance (2026-12-07)

## The bug addressed

The original scenario runner and independent replay assumed that every
execution lives in a clean Git checkout. An actual extracted Linux release
has no `.git` and was consequently downgraded to `NOT_OBSERVABLE`,
even if the genuine pinned OMNeT++/INET binary produced valid scalars.
A passing Linux **HTTP startup** was not a simulation acceptance test.

## Two explicit source identities

The source-state gate in `sim/source_provenance.py` now distinguishes:

1. `GIT_CHECKOUT`: source root equals the Git worktree root, HEAD has a
   40-character SHA, and `git status --porcelain` is empty.
   `workingTreeClean=true`; `sourceStateVerified=true`.
2. `VERIFIED_LINUX_BUNDLE`: no root Git worktree. The
   `package-manifest.json` source SHA and `build-info.json` SHA agree;
   the package source allowlist is identical to
   `tools/source_only_manifest.json`; every listed file is present,
   non-symlinked and matches its SHA-256; critical runner,
   verification and provenance code is mandatory.
   `workingTreeClean=false` (there is no Git worktree);
   `sourceStateVerified=true`; `sourceManifestSha256`
   identifies the embedded package source manifest.

A dirty Git root is **never** silently treated as a verified release bundle.
Missing, contradictory or modified bundle files fail closed and the engine
result remains `NOT_OBSERVABLE`. The independent
`tools/verify_evidence.py` rechecks the same source identity plus every
raw observation, compiled NED/INI and pinned engine binary SHA-256. A
verified installation does not confer Packet Tracer parity or RFC/vendor
accuracy.

**Security boundary:** The embedded SHA-256 allowlist verifies local
integrity, not authenticity from OpenAI, the source maintainer, OMNeT++
upstream or a trusted signing key. An attacker who can rewrite the bundle
*and all its manifests* can forge a self-consistent set of digests. A future
signed release policy must independently authenticate the expected commit
and digest and review the upstream binary supply chain. Do not equate
`VERIFIED_LINUX_BUNDLE` with a signed, vendor-attested distribution.

## Release-blocking real engine acceptance

`.github/workflows/build-linux-app.yml` creates the archive from the
exact PR HEAD that passes pinned motor proof, extracts it, restores the
pinned compiled engine, and now runs TWO real INET cases directly from the
extracted source tree:

- PPP positive: two real INET hosts and a genuine PPP Cable, requiring
  actual ICMP receipt and loss rate 0%.
- Mixed Ethernet/router/PPP with **zero** explicit static routes, requiring
  failure to reach the remote destination and a positive no-route drop
  counter. This prevents a false pass through auto-routing defaults.

Both execute the distributed `tools/run_scenario.py` and the distributed
`tools/verify_evidence.py`. Each must finish
`CUSTOM_ASSERTIONS_PASSED`, match the package HEAD and yield a positive
raw packet sample count. Raw files and replay results are retained as a CI
artifact.

No mock packets and no substitution of repository-source Python for
package-source Python are permitted. These two examples do not prove
every scenario, protocol or release environment works.

## Bytecode and unlisted-code quarantine

One more release gap was found: the old packaging job ran
`compileall` and **shipped generated `.pyc` files** even though only
`.py` sources were present in its hash allowlist. CPython can execute
cache bytecode instead of the corresponding `.py` when metadata matches.
A verified source hash was therefore not sufficient to prove the bytes
actually executed by the installed Python interpreter.

The release job now removes `__pycache__` after the syntax pass.
The Linux launcher exports `PYTHONDONTWRITEBYTECODE=1`; the extracted
engine proof also sets it for direct Python subprocesses. Both package
verification and runtime provenance reject ANY bytecode cache,
`.pyc`/`.pyo` file, unexpected Python extension executable,
unmanifested executable source or symlink under the code tree. Unit tests
inject these specific artifacts and require fail-closed verification.

This restricts the supported release execution environment: a user who
intentionally runs Python without the launcher and generates bytecode
under the installation must remove that cache and reverify the source
before it can again claim `VERIFIED_LINUX_BUNDLE`. No signed supply-chain
attestation is implied.

## Git checkout execution

`git status --porcelain` does not report ignored bytecode. Checkout
provenance therefore also inventories tracked and ignored `__pycache__`,
`.pyc`, and `.pyo` paths. If any are present, `workingTreeClean` and
`sourceStateVerified` are false even when Git reports an otherwise clean
worktree. The supported local launcher, scenario runner and evidence verifier
set `sys.pycache_prefix` to `/dev/null` before importing product modules, so
Python reads those modules from source instead of consulting workspace
`__pycache__` files. They also set `PYTHONDONTWRITEBYTECODE=1` to avoid new
caches; CI Python jobs set the same no-write option.

This verifies the checked-out files and the absence of Git-hidden Python
bytecode at the time of the check. It does not authenticate the Python
interpreter, operating system, host, installed dependencies, native loader,
or code that ran before the verifier was imported; a local actor able to
change the process or files after the check is also outside this guarantee.
Release authenticity still requires a separately trusted external
attestation.
