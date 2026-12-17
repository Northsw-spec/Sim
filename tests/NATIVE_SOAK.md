# Native soak acceptance

`native_soak_acceptance.py` exercises the product run API with the repository's exact pinned OMNeT++ 6.4.0 / INET 4.7.0 installation. It is a bounded acceptance run. It does not claim unbounded stability or prove the absence of memory leaks.

## Profiles

| Profile | Batch runs | Live sessions | Concurrent groups | Native runs in groups | Long scenario |
|---|---:|---:|---:|---:|---:|
| `ci` | 30 | 15 | 10 | 20 | 300 simulated seconds |
| `extended` | 120 | 60 | 30 | 60 | 600 simulated seconds |

The `ci` profile is a required step in `.github/workflows/pinned-v3-engine.yml`. The extended profile is the manual `extended-native-soak` job in that workflow. It checks out and validates the exact selected commit, then restores the pinned engine before execution. The standalone `.github/workflows/native-soak.yml` is not sufficient evidence when GitHub does not expose it for dispatch from the default branch.

Both profiles launch real product runs, not an emulator. Fixtures include supported PPP, Ethernet/PPP, and EthernetHub profiles. Native control uses the pinned Cmdenv engine. Each run has a distinct run ID and evidence record; successful native evidence is independently replayed and checked against the run identity. Interactive cases cover pause, step, inspection, resume, and stop at event boundaries. Concurrent cases validate actual native process groups and run isolation.

## Extended soak and memory controls

The history-retaining run is dispatched from the registered `pinned-v3-engine.yml` workflow on the selected PR ref. It runs `--profile extended --idle-seconds 60 --trace-memory`. The idle period follows batch, live, concurrent, and negative/recovery phases. The same manual workflow then runs matched cleanup and fresh-process controls in separate application processes. It retains all three output directories as one 30-day artifact. Reports must be read with their `commitSha`, `sourceTreeClean`, pinned engine identity, and `evidence-hashes.sha256`; an artifact from another revision is not evidence for the selected head.

The `extended` workload's long scenario remains exactly 600 simulated seconds, and all requested profile counts above remain unchanged. The concurrent stop-isolation fixture sets both `simTimeLimit` and every executable typed ICMP fact's `stopTime` to 3,600 seconds. Raising only `simTimeLimit` does not keep the native event queue active after `PingApp` reaches its own `stopTime`; the short PPP fixtures otherwise finish naturally at 5 simulated seconds. This fixture limit is not the long-scenario duration and does not increase the required 600-second workload. A regression test checks both horizons and rejects a fixture without an executable typed ICMP probe.

The report includes the full JSON sample series and a hash-indexed `resource-samples.csv`. Two-second samples track application and native RSS/FDs, high-water RSS, threads and request threads, run history/statuses, run workers, operation locks, extension cache, active native groups/processes, CPU, and retained evidence/extension bytes. Detailed samples also measure `/proc/<pid>/smaps_rollup`, GC generation counters, tracemalloc current/peak bytes, and approximate deep sizes for the product run map and the soak harness's own per-run report list. Python GC object census columns remain null: traversing `gc.get_objects()` temporarily retains objects, and a concurrent walk can observe an in-progress tuple while `dataclasses.fields()` is building it, causing CPython's tuple-resize guard to fail. The census perturbed the verifier and is not required for the resource acceptance contract. The report groups changes by workload phase and ten-run windows; idle RSS slope is descriptive and has no arbitrary leak threshold.

Run the matched deletion control as a separate clean process with `--control cleanup --idle-seconds 60 --trace-memory`. It runs the same first 30 batch fixtures and independently replays each native result before deleting the completed record and evidence directory through the product's authenticated `/api/runs/{id}/delete` endpoint. It must leave the product run map and evidence directory empty. Do not edit `AppState` or remove evidence files directly. The cleanup report retains run IDs, manifest hashes, replay results, delete outcomes, and resource samples while distinguishing test-harness report growth from product history/evidence growth.

Run the repeated-process control as another new process with `--profile ci --idle-seconds 60 --trace-memory`. Compare startup, phase, idle, and teardown samples with the extended run and cleanup control. A new process resets process-local state; it does not prove that retained product data is reclaimable. Keep every profile's output in a separate directory and preserve its hash index.

## Negative and recovery cases

The soak checks active and paused stop, a client disconnect after accepted stop, storage quota rejection, truncated-manifest rejection and restoration, killing the native engine process, live timeout, loss of the live control channel, and application termination/restart. The restart case must record the prior run as `INTERRUPTED`, reap its run-owned native process group, and permit a subsequent successful native run. A final resource sample must show no active run workers or run-owned native process groups/processes.

The quota case must withhold the native manifest from the public observation endpoint after the app rejects publication. A corrupt or incomplete manifest must not replay as valid. Negative runs are not counted as successful observations; the report records their outcome and the corresponding HTTP/run status. These checks do not infer installed network state from input documents.

## Evidence and measurements

The JSON report includes schema version, source commit, cleanliness, pinned engine identity, start/end timestamps, wall-clock duration, requested and actual profile counts, run IDs and outcomes, native event counts, simulated time, replay result, negative/recovery checks, resource summary, and every two-second resource sample. Native run evidence and report files are retained by CI artifacts even when the workflow fails.

Wall-clock time and simulation time are separate. A 300-second simulated scenario is not a five-minute wall-clock soak. The sampler reports process RSS and high-water RSS, open file descriptors, active native processes/process groups, native RSS/FDs, CPU use, and retained evidence/output bytes. It reports observed start, end, peak, deltas, and sample trends; it does not apply arbitrary thresholds.

An increasing RSS line is evidence of observed process memory growth during that bounded run. It does not establish a leak, but it also does not demonstrate a plateau. Retained run metadata, caches, or extension allocations may contribute. Likewise, low final process-group counts describe processes owned by the tested runs, not the global host PID table.

For acceptance, the selected workflow must actually execute the pinned profile on the exact PR head, exit successfully, verify all expected run/replay/negative assertions, and upload the raw report and native evidence. Mock, source-only, build-only, or stale-head results do not satisfy native soak acceptance. The `extended` profile remains an additional manual stability run and is not required for this bounded CI gate.
