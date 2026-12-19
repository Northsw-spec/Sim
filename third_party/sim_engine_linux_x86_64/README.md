# Repository OMNeT++/INET runtime bundle

This directory stores the existing compiled, headless OMNeT++ 6.4.0 / INET
4.7.0 runtime used by Sim. The archive parts are ordinary Git blobs in this
repository, not Git LFS pointers or external release assets. `manifest.json`
contains the build provenance, every archived path and hash, archive/part
sizes, runtime dependency data and verification results. `SHA256SUMS` lists
the individual archive part digests. Read [`licenses/LICENSE-NOTICE.md`](licenses/LICENSE-NOTICE.md)
and the four exact top-level license copies before redistribution.

## Get the package from GitHub

Repository: <https://github.com/Northsw-spec/Sim>

Branch: `feature/p1-integrated-acceptance`

PR: <https://github.com/Northsw-spec/Sim/pull/6> (keep Draft)

The earlier real-engine verification at commit
`16cb94fa11d404cec6ea9ac8e2063447eedc351d` is a historical package baseline.
The current PR branch contains the updated product package and manifest; its
IPv4-specific build/test provenance is recorded below and in `manifest.json`.
It contains
the package at
[`third_party/sim_engine_linux_x86_64/`](https://github.com/Northsw-spec/Sim/tree/feature/p1-integrated-acceptance/third_party/sim_engine_linux_x86_64/)
and its current [manifest](https://github.com/Northsw-spec/Sim/blob/feature/p1-integrated-acceptance/third_party/sim_engine_linux_x86_64/manifest.json).
The paragraph above describes the historical `16cb94f` package only. The
current package includes a changed INET library and must be identified from the
current manifest, not from that historical snapshot.

A clean branch checkout downloads all six archive parts as ordinary Git blobs:

```bash
git clone --branch feature/p1-integrated-acceptance --depth 1 \
  https://github.com/Northsw-spec/Sim.git
cd Sim
git lfs ls-files
( cd third_party/sim_engine_linux_x86_64 && sha256sum --check SHA256SUMS )
```

The direct raw GitHub links below are pinned to the tested commit and return
the part's binary bytes (not a Git LFS pointer or HTML page). The `part004`
link was downloaded and its SHA-256 checked during verification. All six files
were also checked from the clean Git clone.

| Part | Git path | Raw download |
| --- | --- | --- |
| `part000` | `chunks/engine.tar.xz.part000` | [part000](chunks/engine.tar.xz.part000) |
| `part001` | `chunks/engine.tar.xz.part001` | [part001](chunks/engine.tar.xz.part001) |
| `part002` | `chunks/engine.tar.xz.part002` | [part002](chunks/engine.tar.xz.part002) |
| `part003` | `chunks/engine.tar.xz.part003` | [part003](chunks/engine.tar.xz.part003) |
| `part004` | `chunks/engine.tar.xz.part004` | [part004](chunks/engine.tar.xz.part004) |
| `part005` | `chunks/engine.tar.xz.part005` | [part005](chunks/engine.tar.xz.part005) |

`manifest.json` records each exact size and SHA-256. `restore_engine.py`
checks each downloaded Git file and the joined archive before extracting.

## Restore without replacing an existing engine

The destination must be new; the restore tool refuses to overwrite any file or
directory. Choose a path distinct from the original `/workspace/Sim-engine`:

```bash
python3 third_party/sim_engine_linux_x86_64/restore_engine.py \
  --destination /workspace/Sim-engine-restored
source /workspace/Sim-engine-restored/activate.sh
ENGINE_ROOT=/workspace/Sim-engine-restored
"$ENGINE_ROOT/opp-env-venv/bin/opp_env" run -w "$ENGINE_ROOT" --init \
  --nixless-workspace --no-isolated inet-4.7.0 omnetpp-6.4.0 --no-build \
  -c 'opp_run -v'
```

The tool checks all part sizes and SHA-256 values, the assembled archive hash,
safe tar paths and symlinks, and every extracted file. It then applies only the
declared `@ENGINE_ROOT@` relocations, checks `ldd`, and runs the included
`opp_env`/`opp_run` and INET library load checks. It does not download or build
another engine. A failed attempt removes only the new destination created by
that invocation.

The exact tested source commit `16cb94fa11d404cec6ea9ac8e2063447eedc351d`
passed clean-clone restoration (35,437 inventory entries), the 10-case
reference matrix, 8-case typed-v2 matrix, 11-case scale matrix, two concurrent
real runs with independent evidence replay, rebuilt-source RSTP positive and
negative controls, the bundled observer's RSTP-ring run, and 206 Python tests.
The same `direct-hosts` reference also passed against the untouched original
`/workspace/Sim-engine`. Exact results and tests not yet run are in
`manifest.json`.

## Run Sim's real scenarios

From a clean Sim checkout at the same source commit as the evidence:

```bash
python3 tools/run_engine_matrix.py \
  --engine-root /workspace/Sim-engine-restored \
  --output work/independent-engine-matrix \
  --allow-extension-build
```

`--allow-extension-build` rebuilds the Sim-owned RSTP observer from the
checked-out source against this restored engine. The engine itself is not
rebuilt. The restored `sim-extension/manifest.json` can be passed to `tools/run_scenario.py --extensions` to use the bundled observer directly. For bounded v3 scale verification, run `tools/run_v3_scale_integration.py` from a matching Sim source checkout. The retired v1/v2 and duplicate historical scale runners are not part of the current product workflow.

## Scope and platform

This is the current **headless** build: Qtenv and the optional OMNeT++ IDE were
not built/included in the original runtime. OMNeT++ and INET source trees,
command-line tools, the compiled `opp_run`, the compiled `libINET.so`, required
runtime resources, Python runtime/venvs, `opp_env`, and the current Sim C++
observer source/library are included. Generated object/output caches and the
host's `/workspace/Sim-engine/host-deps` system-package payload are omitted;
the actual tests and `ldd` report in the manifest identify what remains a host
system dependency. The archive preserves original binaries and runtime source,
while its activation/config files make the copied root relocatable.

The binaries were built on Debian GNU/Linux 13 x86_64 with GCC 14.2.0 and
glibc 2.41. See `manifest.json` for their exact GLIBC, GLIBCXX and CXXABI
version requirements and the resolved shared library set. A host must provide
compatible glibc/libstdc++ and system shared libraries. The package is not a
container and does not claim compatibility with other CPU architectures or
older Linux distributions. The original ELF `DT_RUNPATH` entries retain the
build-root path as a fallback; `activate.sh` puts the restored engine paths
first, and the restore checks plus scenario runs assert that OMNeT++, INET,
Python and the observer load from the restored root. Run through the documented
activation/`opp_env` commands rather than launching raw binaries without their
runtime environment.

The extra license copies under `licenses/` are byte-for-byte copies of the
upstream files in the preserved runtime source trees. OMNeT++ APL 1.1 permits
non-commercial use and distribution on its terms; the corresponding source
and license are included. INET and `opp_env` LGPL source and notices are also
included. Public redistribution still carries those license obligations,
regardless of the user's private intended use.

## INET 4.7.0 product IPv4 route idempotence (2026-12-15)

The active Draft PR #6 package includes the corrected product `libINET.so`:
SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`,
221,040,064 bytes. The engine archive is 233,607,808 bytes with SHA-256 `caf2461099ea4d635221ab91a55e66b35cc5d62a0fdf57c119811567439d061b`. It was linked from the pinned full release objects after a
byte-identical rebuild of the previous OSPF-corrected library. The package
manifest records the source/patch hashes and the per-object build provenance.
The focused acceptance restored the six-part package in isolation and passed
same-state route, configurator, OSPF, route-priority and replay checks on Sim
commit `979e9f01b497740037fe65acafc697cc5e007821`. Raw evidence SHA-256:
`13c6bcfddd7def38c24b9a84e34bcd27ad5f2e36b9ff3a0ba099d41121fd0669`.
This focused proof is not the full P1 exit: the final PR HEAD still needs the
full native matrix, exact-head Static/Linux CI and applicable A/B/D acceptance.

## INET 4.7.0 carrier-reconnect correction

The historical OSPF-only package retained OMNeT++ 6.4.0 and INET upstream commit
`dfe270b21f38856874e3ba50ef964bd557e4bb99` as its source base. The
OSPF correction modifies `src/inet/routing/ospfv2/Ospfv2.cc`; the current
product package also includes the two IPv4 source corrections documented above.
[The source correction](../../tools/inet-4.7.0-ospfv2-carrier.patch)
uses the upstream interface state machine.

To reproduce the source correction, check out the upstream commit in
the original Debian 13 / OMNeT++ 6.4.0 build environment, retain the pinned
feature configuration, and apply the patch with
`patch --fuzz=0 -p1 < /path/to/Sim/tools/inet-4.7.0-ospfv2-carrier.patch`
from the INET source root. Source and build release objects for the
same checkout are sufficient. Recompile `Ospfv2.cc` with GCC in C++17
release mode (`-O3 -DNDEBUG=1 -g1 -ffp-contract=off -fPIC
-fno-omit-frame-pointer -DOMNETPPLIBS_IMPORT -DINET_EXPORT`, including
INET `src` and OMNeT++ `include`). Relink using the generated INET
`src/Makefile` release object order and the same OMNeT++, FFmpeg, Z3,
Python and OpenMP libraries. The refreshed payload replaces the source
and library entries in the original PAX tar inventory. It is
compressed with `xz -T2 -6` and split into 40 MiB chunks. For the
original build with cached release objects, the [relink tool](../../tools/relink_inet_ospfv2.py)
runs the same compilation and linking steps and prints the resulting
source and binary SHA-256. The manifest
records the new hashes, sizes and unchanged upstream source identity.
The runtime installer verifies both the archive and each restored file.
