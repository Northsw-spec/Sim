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

Branch: `review/architecture-renovation-2026-12-05`

PR: <https://github.com/Northsw-spec/Sim/pull/2> (keep Draft)

The tested package commit is recorded in this README and `manifest.json` once
the PR commit is published. A clean branch checkout downloads the complete
ordinary Git blobs:

```bash
git clone --branch review/architecture-renovation-2026-12-05 --depth 1 \
  https://github.com/Northsw-spec/Sim.git
cd Sim
git lfs ls-files
sha256sum --check third_party/sim_engine_linux_x86_64/SHA256SUMS
```

Direct binary retrieval is also available at
`https://raw.githubusercontent.com/Northsw-spec/Sim/<commit>/third_party/sim_engine_linux_x86_64/chunks/engine.tar.xz.partNNN`.
Use the exact commit and part paths/digests in `manifest.json`. The URLs serve
the raw Git blob bytes; do not use the GitHub HTML `blob/` page as a download.

## Restore without replacing an existing engine

The destination must be new; the restore tool refuses to overwrite any file or
directory. Choose a path distinct from the original `/workspace/Sim-engine`:

```bash
python3 third_party/sim_engine_linux_x86_64/restore_engine.py \
  --destination /workspace/Sim-engine-restored
source /workspace/Sim-engine-restored/activate.sh
```

The tool checks all part sizes and SHA-256 values, the assembled archive hash,
safe tar paths and symlinks, and every extracted file. It then applies only the
declared `@ENGINE_ROOT@` relocations, checks `ldd`, and runs the included
`opp_env`/`opp_run` and INET library load checks. It does not download or build
another engine. A failed attempt removes only the new destination created by
that invocation.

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
rebuilt. The restored `sim-extension/manifest.json` can be passed to `tools/run_scenario.py --extensions` to use the bundled current observer directly. The same root can also be passed to `tools/run_typed_v2_integration.py` and `tools/run_engine_scale_matrix.py`.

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
