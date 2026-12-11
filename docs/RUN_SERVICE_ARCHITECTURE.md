# Körnings- och evidensarkitektur – tjänstegränser i PR #3

Datum: 2026-12-11. Beslutet avser **existerande produktkörningar**
i samma kanoniska OMNeT++/INET-motor.

## Fyra ansvar, ett existerande AppState-API

```text
Authenticated SimRequestHandler / app_routes
                     |
                     v
                   AppState
                     |
  +------------------+-----------------+-----------------+
  |                  |                 |                 |
RunLifecycle     RunEvidence       RunObservations   ProjectStore
  |                  |                 |                 |
Journal/process   Archive/delete   Verified raw read  Save/revisions
  |                  |                 |                 |
  +------------------+-----------------+-----------------+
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
- `sim/run_observations.py` äger verifierade read-only API:er
  för ICMP/ARP, native PCAP, kernel-kabelhopp och råa vektorer.
  Endast SHA-matchande originalfiler från avslutade, oberoende
  verifierade körningar kan ge observationssvar. Samma per-run-lås
  skyddar läsning från samtidig radering.
- `sim/projects.py` fortsätter ensam äga projektrevisioner,
  file-descriptor-baserade skrivningar och layoutrevisioner.
- `sim/app.py` tillhandahåller samma `AppState`-metodgränssnitt
  genom att ärva de fyra komponenterna, och ansvarar för verklig
  simulering, källbunden sammanställning och den säkrade
  lokala HTTP-servern.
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
6. **Verifikation utan genväg.** Ingen tjänsteuppdelning får försvaga
   runstatus, proveniens eller kontroll av SHA-bundna originalbytes.
7. **Ingen importcykel.** Varken livscykel- eller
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

## Återstart med korrupta eller ofullständiga journalar

Vid omstart använder tjänsten samma 128 KiB-gräns som journalskrivaren
och öppnar `run.json` som reguljär fil utan att följa symlänkar.
Trasig JSON, dubbla nycklar, överskriden gräns, saknad journal,
okänd status och avvikande run-ID/katalog får aldrig försvinna ur
runhistoriken eller bevara ett påstått verifierat resultat. Katalogen
registreras i stället som `INTERRUPTED`, med originala evidensfiler
kvar och uttryckligt arkiverings-/raderingsflöde tillgängligt.
Endast en intakt journal med **aktiv** körningsstatus ger behörighet
att terminera en identifierad Sim-processgrupp vid återstart.
Ett korrupt eller avslutat historiskt run kan ha ett gammalt
processgrupps-ID som senare återanvänts: det får aldrig användas
för automatisk terminering. Om journalen inte kan återställas
kräver eventuell okänd kvarvarande process separat utredning.
En processgruppsfil är aldrig ensam tillräcklig ägarskapsauktoritet.
Samma begränsade 64-byte, `O_NOFOLLOW`-baserade avläsning och
verifiering av Sim-ägarskap används av omstartsrecovery, worker-timeout
och tjänstens shutdown. En bortfallen, symlänkad eller felaktig fil
ger ingen godtycklig signal till ett processgrupps-ID.
Därutöver måste själva /proc-processen ha både ett känt
Sim-exekveringskommando och samma run-specifika
`SIM_PROCESS_OWNER_RUN_ROOT` i sin processmiljö. En grupp som
tillhör en annan Sim-körning får inte termineras även om
operativsystemet återanvänt det gamla gruppnumret.
Miljötokenn är en skyddsåtgärd mot felaktig intern korrelation,
inte ett skydd mot en illvillig process under samma Linux-konto.

Detta är återställning av lokal körningshistorik, **inte** ett native
protokollbevis; arkivering gör inte en avbruten körning godkänd.

## Kvotkontroll utan upprepad fullständig filstatistik

Både appens körningstjänst och `tools/run_scenario.py` använder nu
`sim/storage_quota.py` för iterativ filräkning med Linux
`os.fwalk` och `stat(follow_symlinks=False)`. Därmed räknas
normala filer utan att följa symboliska länkar och färre
fullständiga sökvägsuppslag krävs. Vid ett angivet kvottak avbryts
kontrollen så snart mätta byte **överskrider** taket: under
eller exakt på gränsen returneras det exakta värdet.
Fel vid katalogtraversering ska inte tolkas som noll lagring.
Appens post-exit-kontroll av runner-filer ligger kvar.
Även själva native-runnern gör nu samma separata kontroll
**efter processavslut och efter persistens av `run.log`**,
innan körningens slutstatus bestäms. En motor som skriver
för mycket mellan två pollningar kan därmed endast få
`RESOURCE_LIMIT` och aldrig grön native-verifiering.
Denna kontroll är versionsbunden till de verkliga originalfilerna.
En kvotmätning är varken ett paketbevis eller en exakt
mätning av faktisk upptagen diskplats inklusive blockmetadata.

## Råfilsinventering utan länkföljning

Native-runnern härleder SHA-256 för sina originala evidensfiler via
`hash_regular_run_files()` i `sim/evidence_io.py`.
Den öppnar filer med `O_NOFOLLOW` och kontrollerar öppnad
normalfils identitet mot föregående katalogstatistik. Symlänkar och icke-reguljära filer ger `rawArtifactError`
och `NOT_OBSERVABLE`, aldrig en falsk native PASS-status.
Mer än 5 000 filer ger `NOT_OBSERVABLE` och kvotöverskridanden
kan klassificeras som `RESOURCE_LIMIT` enligt den separata
post-exit-kontrollen; inget av tillstånden kan verifieras.
Råfilernas säkerhetsinventering sker **före** tolkning av
`.sca`, vektorer eller PCAP, så osäkra länkar inte följs
av protokollparsers.
Den oberoende `verify_evidence.py` gör oförändrat sin egen
råfilskontroll och SHA-256-återspelning; råfilssamlaren
får inte ersätta oberoende verifiering.

## Diagnostisk resursövervakning

`sim/engine_memory.py` samlar passiva OS-prover av processgruppens
RSS/VMS samt cgroup v2 `memory.current`, `memory.peak` och
`memory.events` (i den mån Linux exponerar dem).
`tools/run_scenario.py` inkluderar dessa i `memoryDiagnostics` i
runmanifestet. Cgroup-data kan omfatta andra processer; varken
`memory.peak` eller eventräknardifferenser får användas för att
påstå att just simuleringen orsakat OOM. RLIMIT, processgrupps-
avslut, tidsgräns, lagringskvoter och oberoende bevisverifiering
behåller oförändrat ansvar. 0-byte data och frånvaro av observation
får aldrig upphöjas till bevis om korrekt protokollbeteende.

## Snabbt avslutad runner och begränsade kontrollbytes

En native runner kan avslutas mellan två tillsynspollningar. Därför
gäller både kontroll av utdata- och diskgränser **efter processavslut**
och läsning av kontrollsvaret via
`read_runner_control_file()` (`MAX_CONTROL_BYTES`, normalfil och
`O_NOFOLLOW`). En för stor kontrollfil klassificeras som
`RESOURCE_LIMIT` även om processen redan har avslutats. Detta
ändrar inte byteprotokollet eller vilka motorkörningar som är
oberoende bevisade. Förberedelsens extension-builder har samma
post-exit-gräns och begränsad läsning av stdout samt stderr-tail.
Felaktig UTF-8, för stora data och ofullständig builder-JSON
klassificeras som byggfel (`ENGINE_ERROR` i worker) och inte som
ett felaktigt källdokument (`INVALID_MODEL`).
Källbaserade regressioner använder en omedelbart färdig testprocess
och original `RunnerProtocol`-kontrakt utan att fabricera
native protokollbeteende.
