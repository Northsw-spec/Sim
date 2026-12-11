# Pinned native INET network roots (NetworkDocument v3)

An optional `simulation.nativeRoot` selects an existing INET `network`
declaration directly as the OMNeT++ simulation root. It does **not** create
a wrapper or change the native module's internal NED topology. The normal
source-authored graph continues to use the generated `sim.generated` root.

```json
{
  "schemaVersion": 3,
  "id": "native-inet-network-root",
  "revision": 0,
  "elements": [],
  "relations": [],
  "facts": [],
  "simulation": {
    "seed": 17,
    "simTimeLimit": "1s",
    "nativeRoot": {
      "nedType": "inet.networks.ethernet.LinearNetwork",
      "modelContract": "inet-ast-4.7.0",
      "parameters": {},
      "moduleParameters": {
        "client": {"numApps": 0},
        "client.interfaceTable": {"displayAddresses": true},
        "server": {"numApps": 0}
      }
    }
  },
  "inetOverrides": {"status": "NO_OVERRIDES", "settings": []}
}
```

The root is validated against the pinned model source and effective
parameter schema. A root must be a NED `network` declaration, not a
`simple` module, ordinary compound device, channel or interface.
The source-lineage digest participates in the EngineIR fingerprint.

Only typed direct root parameters are supported as `parameters`. The
`moduleParameters` object accepts one to four source-verified scalar NED
submodule slots per path, for example `client.interfaceTable`. INI rendering
emits exact `*.client.interfaceTable.displayAddresses` assignments. Every
step is checked against pinned inherited NED declarations, including
literal-default dynamic types with an unambiguous compatible interface.
Vectors, conditional children, wildcard selectors and nonliteral dynamic
types remain blocked. No network topology is synthesized.

Each bound child has an exact model source-lineage SHA-256 in the canonical
EngineIR fingerprint. Nested paths additionally bind each intermediate
slot/type/source hash; drift and wrong parameter types fail before INI rendering. Unrestricted overrides, run-recorder parameters and source-authored
graph elements cannot be combined with a native root. Native-root PCAP capture
planning, conditional/vector descendants, dynamic nonliteral children and
user-selected substitutions for native `like` interfaces are not yet
supported; they need separate source-reviewed contracts and native tests.

The v3 editor exposes both configuration objects as JSON. These inputs are
validated by the normal product API and the same compiler/runner; updating
seed or simulation duration preserves them.

The renderer still writes its deterministic generated NED artifact to
preserve the existing run/evidence archive layout, but the
`[General] network` setting and exported `GeneratedModel.network_type`
select the **native** INET network. No generated network is executed.

The immutable NEDXML classification artifact is deliberately unchanged.
`load_classification()` projects the newly implemented product context
`simulation_root` at runtime while leaving the source-only byte-parity
regeneration check intact. This is a declared, temporary capability overlay,
not proof of native behavior.

Actual pinned native integration cases check
`inet.networks.ethernet.LinearNetwork` both as a root and with explicit
`client`/`server` parameters. Each runs the shared product compiler and
OMNeT++/INET runner, with an empty behavior rubric and status `ENGINE_TESTED`.
It must not be reported as packet delivery or universal behavior verification.

The nested `client.interfaceTable` case is included in the pinned native
integration suite. Successful `ENGINE_TESTED` confirms only native
construction, not packet delivery.
