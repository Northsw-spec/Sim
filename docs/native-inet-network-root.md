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
        "client": {"numApps": 0, "hasStatus": true},
        "client.interfaceTable": {"displayAddresses": true},
        "client.status": {"initialStatus": "UP"},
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
Vectors, wildcard selectors and nonliteral dynamic types remain blocked.
Conditional scalar children are allowed only for a condition consisting of a
single declared, overridable NED bool parameter explicitly set to `true`
on the parent module. For example, `client.hasStatus=true` permits configuring
`client.status.initialStatus`. The resolver refuses complex expressions,
implicit defaults, missing parent assignments and fixed NED child-body
parameter overrides. No network topology is synthesized.

Each bound child has an exact model source-lineage SHA-256 in the canonical
EngineIR fingerprint. Nested paths additionally bind each intermediate
slot/type/source hash; drift and wrong parameter types fail before INI rendering. Unrestricted overrides, run-recorder parameters and source-authored
graph elements cannot be combined with a native root. Native-root PCAP capture
planning, conditional expressions other than explicit true boolean names,
all vectors, dynamic nonliteral children and user-selected substitutions for
native `like` interfaces remain unsupported; they need source-reviewed
contracts and native tests.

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

An additional pinned native integration case exercises `client.hasStatus=true`
and `client.status.initialStatus="UP"`. It uses construction-only evidence;
passing it does not prove traffic behavior or all optional INET modules.

## Regression and validation scaling

The negative-regression fixture explicitly preserves unrelated parent conditions
when checking invalid leaf parameters, so it cannot mask an invalid type with
an earlier unrelated conditional-slot failure. An IPv4-disabled scenario is
used when testing that a conditional IPv4 child is blocked. In generic model
validation, a single per-owner gate index replaces repeated whole-document
scans. These are source-schema validations; no additional packet-delivery
capability is inferred.

## Pinned catalogue lookup and inventory drift

Generic NED preflight and final EngineIR validation now build their own
invocation-scoped map of inventory declarations once per validation pass.
The pinned immutable classification uses a type index, while every caller's
inventory and complete source lineage are still hash-checked. No inventory
cache crosses compilations. Regression tests count full inventory traversals
and mutate an inherited source hash to ensure rejection remains fail-closed.
This removes a repeated linear inventory scan for each opt-in node; it does
not imply a measured overall speedup of OMNeT++ simulation time.

## Native-root ICMP-beteendebevis

För pinnad `inet.networks.ethernet.LinearNetwork` kan `simulation.nativeRoot.icmpProbe` innehålla `{"source":"client","destination":"server","count":3}` (även omvänd riktning, 1–16 paket). Den källverifierade INET 4.7.0-strukturen har `StandardHost.app[numApps]` som `IApp`, och `PingApp` implementerar samma gränssnitt. Kompilatorn genererar därför endast en strikt granskad `PingApp` med `numApps=1`, en angiven mottagare, `startTime=1s` och `sendInterval=0.25s`. Den användarstyrda strukturen kan inte lägga in fria INI-sökvägar eller konkurrerande `source.numApps`.

Det obligatoriska real-engine-fallet `general-linear-native-icmp-positive` kräver i samma native-körning `pingTxSeq:count >= 2` och `pingRxSeq:count >= 2` på exakt `client.app[0]`, verifierat mot verkliga råa INET-observationer med oberoende replay och på samma commit. Detta gäller enbart det konfigurerade ICMP-fallet; övriga native-root/compound-konstruktionsfall utan trafikassertioner är fortfarande `ENGINE_TESTED`.

## Utökad verklig nätverksverifiering

De obligatoriska proven omfattar nu även `server → client` och en källbunden `client → server`-konfiguration med nästlad `client.interfaceTable` och en uttryckligt aktiverad `client.status` med `initialStatus=UP`. För båda krävs samma verkliga `pingTxSeq:count >= 2` och `pingRxSeq:count >= 2` från den faktiskt konfigurerade INET `PingApp`, verifierat mot det pinnade råmaterialet. De separata konstruktionsfallen påstår fortfarande inte paketleverans.

## Samtidiga ICMP-källor i native-root

`simulation.nativeRoot.icmpProbes` accepterar en källverifierad lista med en eller två separata `PingApp`, en per värd: `[{"source":"client","destination":"server","count":3},{"source":"server","destination":"client","count":3}]`. Detta använder samma verkliga INET `LinearNetwork` och dess gemensamma OMNeT++-tidlinje. Det äldre `icmpProbe`-formatet stöds oförändrat men får aldrig kombineras med `icmpProbes`. Dubbla källor, konkurrerande `numApps`, okända endpoints och fler än två källor avvisas innan kompilering. Beteendeverifieringen måste genomgå ett nytt obligatoriskt native-fall och oberoende kontroll av rådata.
