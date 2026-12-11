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
      "parameters": {}
    }
  },
  "inetOverrides": {"status": "NO_OVERRIDES", "settings": []}
}
```

The root is validated against the pinned model source and effective
parameter schema. A root must be a NED `network` declaration, not a
`simple` module, ordinary compound device, channel or interface.
The source-lineage digest participates in the EngineIR fingerprint.

Only typed direct root parameters are supported initially. They are emitted
as `*.parameter` INI entries with native OMNeT++ evaluation. Unrestricted
overrides, run-recorder parameter control and source-authored graph elements
cannot be combined with a native root. Native-root PCAP capture planning is
not yet supported. Native child-parameter configuration is separate work.

The renderer still writes its deterministic generated NED artifact to
preserve the existing run/evidence archive layout, but the
`[General] network` setting and exported `GeneratedModel.network_type`
select the **native** INET network. No generated network is executed.

The immutable NEDXML classification artifact is deliberately unchanged.
`load_classification()` projects the newly implemented product context
`simulation_root` at runtime while leaving the source-only byte-parity
regeneration check intact. This is a declared, temporary capability overlay,
not proof of native behavior.

An actual pinned native integration case checks
`inet.networks.ethernet.LinearNetwork` as a root, with an empty behavior
rubric and status `ENGINE_TESTED`. It must not be reported as packet
delivery or universal behavior verification.
