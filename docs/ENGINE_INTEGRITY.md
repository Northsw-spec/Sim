# OMNeT++ and INET engine integrity

Reviewed on 2026-12-20 for the Linux x86_64 engine bundle used by Sim.

## Pinned upstream identities

CI resolves each release tag through the official GitHub API and requires the
resolved commit and release-asset digest below. A tag that moves, a missing
asset digest, or a draft/prerelease fails the check.

| Component | Official tag | Required source commit | Official release asset | Asset SHA-256 |
| --- | --- | --- | --- | --- |
| OMNeT++ | `omnetpp-6.4.0` | `2cf25223fee7c2386f4c610f6fcb12d9585497ab` | `omnetpp-6.4.0-linux-x86_64.tgz` | `2dd2cfbd388e50e843f5713716f065e878df7bb104b69f3435f740b37b21d459` |
| INET | `v4.7.0` | `dfe270b21f38856874e3ba50ef964bd557e4bb99` | `inet-4.7.0-src.tgz` | `0de338f8de6acafa054627ed879efb49137973316cddbc161f60968faa8e4878` |

The upstream references are available at [OMNeT++ 6.4.0](https://github.com/omnetpp/omnetpp/releases/tag/omnetpp-6.4.0)
and [INET 4.7.0](https://github.com/inet-framework/inet/releases/tag/v4.7.0).

## Sim engine artifact pins

The six compressed engine chunks are checked against
[`SHA256SUMS`](../third_party/sim_engine_linux_x86_64/SHA256SUMS), then joined
and checked against the archive and complete file inventory in `manifest.json`.
The combined archive is 233,607,808 bytes and has SHA-256
`caf2461099ea4d635221ab91a55e66b35cc5d62a0fdf57c119811567439d061b`.
The engine manifest is byte-identical to the version on `main` at review time.
Its SHA-256 is `08f402aec1f00a576ac71988062e193694ff746227f6d739663ebd22bf99f5ef`
and its Git blob identifier is `b844d7773fc90803d41fba04272ceacd161d10f3`.
CI checks both identities before trusting its per-file hashes. This confirms
the engine pins were already present on `main` and were not introduced by this
PR.

| Installed file | Required SHA-256 | Meaning |
| --- | --- | --- |
| `omnetpp-6.4.0/bin/opp_run` | `ec6682b0d26f3756d4cc1a173bf972547f0822d03e2a56aca5754e764c731913` | Pinned OMNeT++ Linux runtime executable |
| `inet-4.7.0/src/libINET.so` | `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0` | Sim's patched, product-specific INET shared library |
| `inet-4.7.0/ipv4-product-build-manifest.json` | `7892afa182253f427620ee4db056071540e9a7a00fea90ace1d24f45761f0082` | Pinned record of the custom INET link and its object hashes |

The OMNeT++ release asset is a prebuilt Linux archive. The INET release asset
is an upstream source archive. Neither upstream asset digest is expected to
equal Sim's combined engine archive or its custom `libINET.so`. Sim applies
three reviewed INET patches, so an upstream binary hash would be the wrong
identity check for that library.

The custom INET build record names compiler `g++ (Debian 14.2.0-19) 14.2.0`,
records 1,684 release and linked objects, and pins the candidate library hash
above. Exactly three linked object hashes differ from their upstream release
object hashes. They correspond to the reviewed IPv4 route/configurator and
OSPF carrier patches. The remaining 1,681 object hashes match their recorded
release-object hashes. CI rejects an unlisted difference.

## Checks run by CI

Both Linux packaging and native engine CI run
`tools/audit_engine_provenance.py --verify-upstream`. It checks official tag
resolution, official release-asset digests, the six chunk hashes, archive
inventory, critical binary hashes, custom build-record hash, and patch hashes.
After native integration scenarios and extension builds, the native workflow
also runs the audit with the installed engine directory. That rechecks every
installed path and file digest, shared-library dependencies, and runtime load.
The existing native workflow then requires its actual OMNeT++/INET product
scenarios and evidence to pass for the exact PR head.

## What this proves

For a checked commit, these checks establish that CI used the exact engine
bytes named by the reviewed Sim pins, that the upstream source tags resolve to
the stated commits, that the documented local patches and custom build record
match their pinned bytes, and that the installed engine loads and passes the
native product checks.

The custom engine archive and custom `libINET.so` are pinned by Sim's own
reviewed repository commit. Their hashes establish byte identity with those
pins. The build record is not a third-party signed build attestation, and CI
does not perform a full clean, reproducible rebuild of all INET objects.
Therefore this process detects accidental changes and mismatches against the
reviewed commit, and provides source/runtime evidence. It does not claim to
prove who originally produced the custom binary or to protect against a
compromised repository review, source commit, or CI runner. Release-artifact
attestation is a separate post-merge main-branch operation and is not asserted
for a pull request run.
