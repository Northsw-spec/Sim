# Körnings- och evidensarkitektur – tjänstegränser i PR #3

Datum: 2026-12-11. Beslutet avser **existerande produktkörningar**
i samma kanoniska OMNeT++/INET-motor.

## Tre ansvar, ett existerande AppState-API

```text
Authenticated SimRequestHandler / app_routes
                     |
                     v
                   AppState
                     |
    +----------------+------------------+
    |                |                  |
RunLifecycleMixin RunEvidenceStoreMixin ProjectStoreMixin
    |                |                  |
Journal/limits     Raw file archive   Project persistence
Recovery/process   Delete/list runs   Optimistic revisions
    |                |                  |
    +----------------+------------------+
                     |
       Existing real OMNeT++/INET runner
                     |
           Independent evidence replay
```

- `sim/run_lifecycle.py` lagrar körningstillstånd atomiskt via
  temporär fil, synkroniserad skrivning och `os.replace`, med
  samma journalkrav. Vid omstart markeras pågående körningar
  som avbrutna, och endast identifierade egna processgrupper
  får termineras. Avslutssignaler och per-run-lås finns här.
- `sim/run_evidence_store.py` listar säkra metadata,
  arkiverar exakt originalinnehåll från avslutade körningar
  samt genomför uttrycklig radering. Allt sker under det
  återinträdesbara per-run-låset som förhindrar att en export
  och radering kan ske samtidigt.
- `sim/projects.py` fortsätter ensam äga projektrevisioner,
  file-descriptor-baserade skrivningar och layoutrevisioner.
- `sim/app.py` tillhandahåller samma `AppState`-metodgränssnitt
  genom att ärva de tre komponenterna, och ansvarar för verklig
  simulering, källbunden sammanställning, verifierade
  observations-API:er och den säkrade lokala HTTP-servern.
- `sim/app_routes.py` får endast dispatcha efter transportens
  befintliga Host-, Origin-, access key- och CSRF-kontroller.

## Invarianter som inte får urholkas

1. **Ett run-ID – en journal.** Den persistenta katalogen och
   run-ID:t måste överensstämma; hemliga processobjekt får inte
   serialiseras till `run.json`. När tjänsten startar om får
   en tidigare pågående körning aldrig behandlas som verifierad.
2. **Begränsade resurser.** Antalet samtidiga och totala körningar,
   kvoter för evidensfiler, arkivgränser och process-RLIMIT
   får inte kringgås genom att kalla tjänstelagren direkt.
3. **Råevidens förblir rå.** Exporten är inte ett bevis för att
   motorn lyckades. Körningsstatus kan bara verifieras genom den
   oberoende SHA- och råfilbaserade verifieraren.
4. **Inga farliga länkar.** Run-roten och arkivobjekt
   får inte följa symlänkar. Arkivets källfiler öppnas med
   `O_NOFOLLOW` och fstat-kontroller där sådana finns.
5. **Explicit borttagning.** Ingen automatisk städning av
   originala körningar vid utrymmesbrist; terminal status
   krävs och körningen får inte ha en aktiv worker.
6. **Ingen importcykel.** Varken livscykel- eller
   evidenslagret får importera applikationens HTTP-klass
   eller en protokollspecifik adapter.

## Acceptans

`tests/test_run_service_boundaries.py` kontrollerar att ägarskapet
ärvt korrekt, att en terminal journal överlever restart och
kan arkiveras som exakt originalbyteinnehåll, att uttrycklig
radering tar bort rätt katalog samt att per-run-lås återställs
efter undantag.

Befintliga `tests/test_app_service.py` och
`tests/test_http_api.py` verifierar dessutom
projektconcurrency, lås, motorprocesser, autentisering,
CSRF och källa-förankrad körningshantering. Native
OMNeT++/INET-beviskraven ändras inte av denna refaktorering.
