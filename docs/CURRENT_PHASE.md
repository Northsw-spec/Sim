# Sim – CURRENT PHASE / auktoritativt arbetsläge

## Live status — P1-arkitektur och exakt-HEAD-grindar

PR #6 är öppen som Draft på `feature/p1-integrated-acceptance` mot oförändrad `main@15f470e85670546fb59a8fb57d0e173a073410f1`. P1 förblir `IN_PROGRESS`. Denna fil beskriver den bindande granskningsmatrisen och produktgränserna; aktuellt commit-SHA, §6.1-beslut, PR-workflows, run-/job-/attempt-/artifact-ID:n och arkivdigest redovisas i live PR-beskrivningen och [PR-checkarna](https://github.com/Northsw-spec/Sim/pull/6/checks). Ett resultat från en annan SHA får inte överföras.

**De två identifierade arkitekturgapen är korrigerade i den aktiva produktkedjan.** Native-root-appar representeras som generiska typade claims; ICMP/PingApp-semantiken och dess INET-version, beroenden, tillåtna parametrar och oberoende källoracle ägs av ICMP-adaptern. Tidigare accepterade v3-fälten `icmpProbe`/`icmpProbes` normaliseras endast av det deklarerade, versionsbundna adapterkontraktet och avvisas vid saknad/dubbel ägare, versionsglapp, blandning med typade claims eller felaktiga värden. Den generella INI-renderaren ser bara typade validerade inställningar och har ingen PingApp-specialgren.

`compile_document` producerar ett deterministiskt schema-versionerat compile-manifest från validerad kompilering. `sim-json-v1` binder källidentitet/revision/hash, motormål och inventarie, adapter- och modulägare, explicit stöd/ej-stöd, gate-/interfacekarta, verkliga NED-/adapterberoenden och de emitterade NED/INI-hasharna. Modellaktivering inkluderar både `network.device` och `network.module`. Run-manifestet binder compile-manifestets digest utan att skapa cirkulära hashberoenden; oberoende replay bygger om manifestet från källan och planerar om, och uttryckligen skiljer kompilering från observerat motorbeteende.

Static regressioner täcker determinism, source-oracle, ägar-/versionskonflikter, okänd eller adapterlös app, felaktiga/runnerägda parametrar, strikt typbevarande vid adapternormalisering, manipulerat manifest och felbunden replay. Det finns 102 obligatoriska nativefall i den aktuella coverage-kontrakten; sex konstruktionstest och två route-dumpkontroller förblir `ENGINE_TESTED` utan beteendeassertioner. Endast självständigt assertad native-trafik kan räknas som beteende-PASS. Exakt-HEAD native, Linux/Chromium, G5-SIM, G5-DOC, Extended och lokalt omhashade artefakter avgörs enligt live PR-evidensen.

Den paketerade browser-körningen hittade dessutom en startup/import-race: ett fördröjt tomt initieringsprojekt kunde ersätta ett v3-projekt som användaren just importerat. UI:t väntar nu in workspace-initiering innan importen appliceras; Chromium-regressionen håller den första tomma valideringen öppen och släpper den först efter filvalet. Exakt-HEAD Linux/Chromium ska verifiera korrigeringen.

Den första exact-HEAD Linux-körningen på `74492102da23c1b1060340ad8bacf86b459526e2` (run `50061270376`, jobb `154332391726`, attempt 1 / `pull_request`) föll vid projektlisteassertionen efter reload. Bevarad `browser/launcher.log` visar att ingen andra `/api/projects/validate` eller `GET /api/projects` gjordes: testets route-interceptor fortsatte hålla tomma startupvalideringar efter den avsiktligt fördröjda första begäran. Felet reproducerades lokalt före korrigeringen. Interceptorn är nu engångsbegränsad och testet kräver att bara ett anrop hålls. Det lokala flödet passerade sedan projektlisteassertionen och nådde sin första verkliga native-körning, men stoppades före exekvering eftersom lokal `libINET.so` inte matchar det pinnade engine-artefaktet; detta är inte native-evidens. Den parade Static-körningen `50061270418` / jobb `154332393147` föll endast vid sin exakta native/Linux-gate efter Linux-felet; dess fristående browser-smoke-jobb `154332393859` passerade. Testharneskorrigeringen kräver nya exact-HEAD-workflows.

Separat Extended-dispatch `50061314057` (jobb `154332549610`, attempt 1 / `workflow_dispatch`, samma SHA) föll under history-retaining replay efter 45 godkända native-körningar och replayar. Stackspåret slutar i `sim/source_contracts.py::_strict_ir_equal` → `dataclasses.fields()` med CPython 3.13.5 `SystemError: ../Objects/tupleobject.c:911: bad argument to internal function`; cleanup- och restartprofiler kördes inte. Artefakt `17119768017` har GitHub-digest `sha256:6c19328408fc33173357e60175a103b57b5f710c0fdbca74415cff4caca01054`, och den nedladdade ZIP-filen omhashades lokalt till samma värde. Rotorsaken reproducerades med en bakgrundstråd som anropade `gc.get_objects()` medan huvudtråden byggde `tuple(fields(...))`: efter 5 226 iterationer och 128 GC-snapshots fick Python exakt samma `_PyTuple_Resize`-fel. Soak-samplern tog referenser till alla levande objekt medan replay-kompilatorn byggde tuplen. Diagnostiken är nu ändrad till icke-invasiva GC-generationräknare; objektcensuskolumnerna är uttryckligen null, medan RSS/FD/worker-, `smaps_rollup`-, tracemalloc- och retained-history-måtten behålls. En riktad regression förbjuder GC-census. Detta är en korrigering av testinstrumenteringen, inte av kompilator-/nativeproduktkoden; den nya Extended-körningen måste fortfarande slutföra history, cleanup och restart på exakt HEAD innan PASS kan hävdas.

IPv6/NDP ligger i P2. BGP, DNS, NAT/ACL, QoS, framtida INET-versioner, full vendor-fidelitet och Packet Tracer-paritet är inte P1-blockerare; okända och osupporterade kombinationer ska fortsatt avvisas fail-closed. Ruleset 29378914 ändras inte. Main-only releaseattestering är `NOT_RUN` utan legitim godkänd main-build. Ingen merge, Ready-markering, main-ändring eller automatisk fasövergång görs; efter teknisk grind krävs ägarens uttryckliga beslut om fasövergång.

## Historical status snapshot — before native-root and manifest correction

Live kontroll: Draft PR #6 är öppen, Draft och omergead på `feature/p1-integrated-acceptance`, mot oförändrad `main@15f470e85670546fb59a8fb57d0e173a073410f1`. Den tidigare fullständiga exact-HEAD-evidensbaslinjen är `a40facdfd35ec0c9886b20835ccd9d92b1f7441b`; den källkod som granskades är oförändrad från produktkodbaslinjen `25499ac`, och senare commits i den här bedömningen är dokumentationsändringar. Denna bedömning ändrar inte produktkod. Senare revisions exakta status finns i live PR-checkarna och PR-beskrivningens exact-HEAD-tabell; historiska PASS överförs inte till en ny SHA.

**§6.1 PARTIAL; P1 IN_PROGRESS.** Originalets sex punkter har bedömts var för sig i [spårbar §6.1- och G5-matris](P1_INTEGRATED_ACCEPTANCE.md). På den tidigare fullständigt verifierade dokumentations-HEAD `a40facd` är A–D, G5-SIM/G5-DOC, native replay, Static CI, Linux/Chromium, pinned native och separat Extended A/B/D **PASS** inom namngivna profiler. En bindande P1-neutralitetsbrist finns i `simulation.nativeRoot.icmpProbe(s)`: ICMP/PingApp-data ligger i `EngineIR`/generell INI-emission och går runt adapter-DAG/source-oracle. Separat saknas §4.4:s compile-manifest som uttrycklig kompilatorutdata; fasregistrets P1-exit listar det inte som ett eget villkor, men det behöver lösas eller scope-klassificeras innan full §6.1 PASS. Frånvaro av framtida protokoll, varje INET-modul, vendor-fidelitet eller full Packet Tracer-paritet är inte blockerare. IPv6/NDP ligger kvar i P2.

| Kontroll på exakt SHA `a40facd` (resultat gäller endast den revisionen) | Resultat |
|---|---|
| Static CI, run 50019136738 / jobben 154187811617, 154187812267 / attempt 1 / pull_request | **PASS**; 1 193 Python-tester samt browser smoke. |
| Linuxpaketering, run 50019136825 / jobb 154187812039 / attempt 1 / pull_request | **PASS**; paketerad Linuxapp, Chromium, verklig motor och replay. Main-attesteringens jobb 154190837518 är korrekt `SKIPPED`. |
| Pinned native, run 50019136773 / jobb 154187812016 / attempt 1 / pull_request | **PASS**; 101 fall, 17 sviter och 18 faktatyper. Två route-dumpfall förblir `ENGINE_TESTED`. |
| Extended A/B/D, run 50019160728 / jobb 154187905500 / attempt 1 / workflow_dispatch | **PASS**; OMNeT++ 6.4.0 / INET 4.7.0, 120 batch, 60 live, 30 grupper/60 native, 600 simulerade sekunder och 162 oberoende replayade runs av 251 registrerade. Separat cleanupkontroll tog bort 30/30 via produkt-API; en separat färsk process körde restart-/recovery-kontrollen. |
| G5-SIM / G5-DOC, Linux-run 50019136825 | **PASS** inom matrisen; sex format-/ordningsprofiler, 12 kausala importfall med independent replay samt paketerad Chromium för dokumenttransaktioner. |
| Ruleset 29378914 | **PASS** för aktivt strict branchskydd och fyra obligatoriska checkkontexter. Live-regeln kräver noll reviews och ingen CODEOWNERS-review; den ändrades inte. |
| Main-only releaseattestering | **NOT_RUN**, korrekt för PR-event; kräver legitim godkänd main-build och är inte ett P1-arkitekturblock. |

Fasregistrets övriga tillämpliga tekniska P1-villkor är exact-HEAD-jobb, replay av A–D och importkedjan, redovisade adapter-/runtime-begränsningar samt fastställd gratis icke-kommersiell omfattning. Dessa verifierades på `a40facd`; en annan dokumentations-HEAD kräver egna exact-HEAD-kontroller. Den bounded Extended-mätningen såg RSS växa när körningshistorik/evidens behölls; cleanupkontrollen lämnade noll körningshistorik och noll evidens men RSS var fortsatt högre än startnivån. 60-sekunders idleprover med noll aktiva workers/processgrupper visar en begränsad idleperiod, inte långtidsplatå eller frånvaro av minnesläcka. Ingen nätverksbeteendebugg reproducerades; granskningen identifierade däremot den ovan beskrivna bindande arkitekturavvikelsen i native-root-ICMP-vägen.

Ruleset-reviewkravet och main-only-attesteringen hålls isär från §6.1: det första är oförändrat administrativt skydd med noll obligatoriska godkännanden; det andra kan endast köras i legitim main-kontext. **Nästa tekniska åtgärd:** flytta native-root appdeklaration/emission under adapter/source-oracle-kontrakt och leverera §4.4 compile-manifest från validerad IR/adapterplan; bevara de fyra root-proven och deras replay. Därefter körs alla obligatoriska slutgrindar på ny HEAD. P1 förblir `IN_PROGRESS`; ägarens uttryckliga fasbeslut krävs efter godkända grindar. Ingen merge, Ready-markering, main-ändring eller automatisk fasövergång.

## Historisk statusbild före återupptagningen på 25499ac

Live verifiering 2026-12-17: enda aktiva spåret är Draft PR #6 på `feature/p1-integrated-acceptance` mot oförändrad `main@15f470e85670546fb59a8fb57d0e173a073410f1`. Produktkällans HEAD är `52a81e1b5f584c6a3ea7cf4222b702d99bb19f18`; den ligger på befintlig PR-gren. Denna uppdatering innehåller endast status och kravspårning. Efter push ska exakt dokumentations-HEAD, checks och artifactresultat hämtas från [live PR #6](https://github.com/Northsw-spec/Sim/pull/6/checks) och stå i PR-beskrivningen; tidigare SHA-resultat får inte återanvändas som exakt-HEAD-resultat.

**Fas:** P1 `IN_PROGRESS`, §6.1 `PARTIAL`. Ingen merge, main-ändring, Ready-markering eller fasövergång.

**Korrigerade produktrotfel:** (1) projekttransaktioner som misslyckades under directory `fsync` och rollback kunde lämna en ocommittad revision synlig efter restart; `sim/projects.py` har nu projektlås, versionsbunden `prepared`/`committed`-journal och fail-closed återhämtning (`0503af4`). (2) den gemensamma runtime-grinden innehöll OSPF-identitet och en snäv INET-undantagsprofil; guardens ägarskap ligger nu i OSPF-adaptern och den neutrala grinden utvärderar ett typat kontrakt (`3c02a96`). Registryt avvisar guard-/adapterversioner som skiljer sig (`52a81e1`).

**Aktuell adaptergräns:** IPv4 route-dumpens logginställning ägs av versionsbundna `inet_ipv4_binding.py`; generiska `ini_renderer.py` förblir protokollneutrala. Modellaktivering väljer endast exakt authored NED-typ och kan inte uppfylla IPv4-faktaberoenden. Route dumpen är installerad INET-route-state, inte paketvägsbevis. Se [§6.1- och G5-matrisen](P1_INTEGRATED_ACCEPTANCE.md) och [adapterkontraktet](PROTOCOL_ARCHITECTURE.md).

| Kontroll | Status för angiven revision |
|---|---|
| Python-källsvit och statiska audits på `52a81e1` | **PASS**; 1 193 tester, produkt-scope och EngineIR-källkontrakt. |
| PR Static/Linux/native på produktkod-HEAD `52a81e1` | **PASS**, attempt 1 / `pull_request`: Static run `49945072896`, Linux `49945072810`, native `49945072847`. Nya docs-HEAD måste verifieras på nytt. |
| Extended A/B/D | **IN_PROGRESS på föregående kodrevision `3c02a96`**, run `49944493307`, attempt 1 / `workflow_dispatch`; history soak har gått vidare till cleanup. Detta är inte bevis för `52a81e1` eller efterföljande docs-HEAD. Separat dispatch på slutlig exact HEAD krävs. |
| Ruleset 29378914 | **PARTIAL**; aktivt, strict och med exakt Static/browser/native/Linux-kontexter. Viewer har adminbehörighet, men ägaren har inte auktoriserat regeländring; oberoende godkännare/CODEOWNERS-reviewer kunde inte verifieras. |
| Main-only releaseattestering | **SKIPPED**; kräver en legitim main-build efter godkänd merge. |

**NEXT_ACTION:** slutför exact-HEAD PR-workflows och separat Extended A/B/D efter att denna dokumentations-HEAD har pushats; kontrollera artifact-ID, GitHub-digest och lokalt omhashade arkiv separat; uppdatera PR-beskrivningens live-status. G5-SIM och G5-DOC redovisas var för sig. Håll §6.1 `PARTIAL` och P1 `IN_PROGRESS` tills verkliga exitvillkor och uttryckligt fasbeslut finns.

Historiska snapshots nedan gäller enbart sina uttryckliga SHA:n; de är inte bevis för den nuvarande eller kommande PR-HEAD:n.


## Historisk lokal produktkod-snapshot — `19c2f72fbcbbcfab6a81c1fc654d7b2c4fb33a99` (2026-12-15; superseded by live PR baseline)

PR #6 är fortsatt Draft på `feature/p1-integrated-acceptance` mot `main@15f470e85670546fb59a8fb57d0e173a073410f1`. Före det lokala arbetet verifierades GitHub-HEAD `772495a91b9e1733ca546af5aaeb1ea96109bef4`; koden i denna snapshot är lokalt verifierad men dess GitHub-workflows har ännu inte körts. Tidigare gröna workflows på `772495a9` är endast baslinje, inte bevis för `19c2f72`. P1 förblir `IN_PROGRESS`, §6.1 `PARTIAL`.

### Produktkorrigering: behåll INET:s verkliga route snapshot

Den paketerade MappingView-importen deklarerade `Ipv4NetworkConfigurator.dumpRoutes=true`, men EngineIR/INI-renderingen lämnade Cmdenv i express mode. INET:s verkliga `EV_INFO`-route dump kom därför inte med i den hashbundna `run.log`. Testfixturens egen globala logging override maskerade felet. Renderaren lägger nu endast till global `cmdenv-express-mode=false` när den exakta IPv4-konfiguratorn uttryckligen anger booleskt `dumpRoutes=true`. Motstridigt, fel-scope:at eller tvetydigt authored läge avvisas fail-closed. `dumpRoutes=false` ger ingen automatisk ändring. Browserprofilen använder inte längre en fixtur-override.

Detta bevarar den observerade native-tabellen i `run.log`; `.rt` är fortsatt endast en lista över route-change-signaler och används inte som initial route snapshot. API-/tabellflödets befintliga `actual-config.xml`-oracle och oberoende beteendeassertions har inte ändrats.

### Lokal exakt-commit-verifiering

| Kontroll | Resultat på `19c2f72` | Bevis |
|---|---|---|
| Python och statiska kontroller | PASS | 1 176 Python-tester; `audit_product_scope.py`; EngineIR static audit: 18 fact kinds / 17 suites; first-party JavaScript `node --check`; `git diff --check`. |
| Linuxpaketering | PASS | Source archive: 373 allowlistade filer, SHA-256 `e717bf0e44533404be241c9e11ab2ed0e68cbdb5d69c364d650ff867dbebf83f`. Extraherat apparkiv SHA-256 `1612628b5476d93cd3358441ca6bf30c62ff7c9fcb8a5dffd31fe7cc172d4922`; paket- och sex engine-chunk-hashar verifierade. |
| Chromium + OMNeT++/INET | PASS lokalt | Chromium `156.0.8078.79`; paketerad/extraherad Linuxapp; OMNeT++ `6.4.0`, INET `4.7.0`; installerad motor 35 438 poster / 32 324 filer. `libINET.so` SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`. |
| G5-SIM importassertions | PASS för avgränsade profiler | API/tabell och MappingView kör CSV/XLSX/ODS tillsammans; varje positivt och kausalt negativt fall har 5/5 produktbundna assertions och oberoende replay. Se run-ID:n nedan. |
| Faktiskt installerad route | PASS för profilen | Positivt: `192.168.2.0/24` via `192.168.60.2`, `eth1`, ägd av `RRoutera`. Negativt: rutten saknas. Snapshot lästes ur hashbunden INET `dumpRoutes()`/`printRoutingTable()`-logg före simuleringshändelser; run-log hash och ägare ingår i replayresultatet. |
| G5-DOC | PARTIAL | Browserprov: Preview/Cancel utan mutering, Apply, Save/Open, 47 noder, 46 relationer och 15 zoner; alla relationer förblev `DOCUMENTATION_ONLY`. Crash/disconnect/fsync/rollback/restart-matris återstår. |
| GitHub Actions på denna commit | NOT_RUN | `19c2f72` var lokal vid denna statusuppdatering. Tidigare `49648024441`, `49648024415`, `49648024457` gäller enbart äldre `772495a9`. |
| Extended A/B/D / releaseattestering | NOT_RUN | Extended-dispatch gjordes inte. Main-only releaseattestering kördes inte. |
| Ruleset enforcement | PARTIAL | Ruleset `29378914` lämnades oförändrat; separat native/Linux-administrativ enforcement är fortsatt öppen. |

#### Native imported runs

| Flöde | Run-ID / manifest SHA-256 | Resultat |
|---|---|---|
| API/tabell, nåbar | `963f6d06472b432ebf69955bd2505e1e` / `2756b96f626a2a9003ffbf46675ad86e4202910d3f667cdfd2551f7d6cc0722e` | `CUSTOM_ASSERTIONS_PASSED`, 5/5; route installerad. |
| API/tabell, kausalt negativ | `e9e61cff83874c09a41b4b296ee5afa2` / `bdbe22f3babdca1b239acbf24d171061db38027b50dd2c3914e49e5202d0f2b5` | `CUSTOM_ASSERTIONS_PASSED`, 5/5 för väntat trafikbortfall; route saknas. |
| MappingView, nåbar | `cde817a521f84c18bd44e71f6b550249` / `4fcaf566a0fb45a4b80bd36149a7ceee6b59337c6f8046d02d152e448de427f9` | `CUSTOM_ASSERTIONS_PASSED`, 5/5; route installerad. |
| MappingView, kausalt negativ | `be33544e814e43e6ae9319e5adeb9114` / `ba3c9d8233d684b277b45aa53fc7c4a484e479b66e0858f467afad0dde9c32e0` | `CUSTOM_ASSERTIONS_PASSED`, 5/5 för väntat trafikbortfall; route saknas. |

De generiska paketerade och live-körningarna behöll `ENGINE_TESTED`, `expectationCount=0`, eftersom ingen assertion begärdes. Importflödenas positiva och negativa förväntningar är explicit användar-/testförfattade; importen genererar dem inte från observationerna. Både originalarkivens replay och en separat återspelning från kopior verifierade samtliga sex paketerade körningar på produktcommitten. Råarkiv och härledda resultat bevarades lokalt.

G5-SIM är fortfarande `PARTIAL`: denna profil kombinerar CSV/XLSX/ODS men provar inte varje format och kombination separat; bredare protokoll- och importmatris återstår. G5-DOC är `PARTIAL` tills hela fel-/återhämtningsmatrisen är körd. §6.1 är `PARTIAL`; P1 är `IN_PROGRESS`. Inga fasövergångar, merge eller `main`-ändringar.

## Historisk exact-HEAD-verifiering — `81227bf9ab38c3729d97ae06910efd2dcbbc6e73` (2026-12-15)

Produktkodens senaste ändring är `4bc7e9091350d6666bcd5ede136a728099a7cff4`; de tre senare commitsen före denna statusuppdatering ändrade endast dokumentation. De obligatoriska PR-workflows och den manuella Extended-körningen verifierades på exakt dokumentations-HEAD `81227bf9ab38c3729d97ae06910efd2dcbbc6e73`. Denna nya dokumentationsuppdatering ger en ny HEAD; live PR-checkarna ska användas för den senaste dokumentationsrevisionen.

| Kontroll | Resultat på exakt HEAD `81227bf9...` |
|---|---|
| Static CI + Chromium-smoke | **PASS**, [run 49552909425](https://github.com/Northsw-spec/Sim/actions/runs/49552909425), attempt 1; Python-jobb 152571682580 (1 172 tester), browser-jobb 152571682249. Browserartefakt [16884798166](https://github.com/Northsw-spec/Sim/actions/runs/49552909425/artifacts/16884798166), 420 520 byte, SHA-256 `54b70e922d049a44acf229c57d7c7fe73ee908538a8f762cbe706c66d51a1de7`. |
| Linuxpaketering | **PASS**, [run 49552909452](https://github.com/Northsw-spec/Sim/actions/runs/49552909452), attempt 1. App [16883679812](https://github.com/Northsw-spec/Sim/actions/runs/49552909452/artifacts/16883679812), 241 523 647 byte, SHA-256 `c0eccb4878a6536f9a8a3f65e4aea5078071a9db50e04f648ae905cf573d92a6`; motorbevis [16884269041](https://github.com/Northsw-spec/Sim/actions/runs/49552909452/artifacts/16884269041), 1 217 614 byte, SHA-256 `89ef1de203d4f538e24bc4b1d68f60016b70e8e446c4d425d852c18791cc0318`. |
| Pinned native OMNeT++/INET | **PASS**, [run 49552909438](https://github.com/Northsw-spec/Sim/actions/runs/49552909438), attempt 1; native-jobb 152571755634, samtliga 44 steg godkända. Råartefakt [16885804579](https://github.com/Northsw-spec/Sim/actions/runs/49552909438/artifacts/16885804579), 51 342 882 byte, SHA-256 `c33c603d48018e21bca8dc89706fbd4241b21b1a4d57b578a9093871eaae2341`. |
| Extended A/B/D, cleanup och separat process | **PASS**, [workflow_dispatch 49555591203](https://github.com/Northsw-spec/Sim/actions/runs/49555591203), attempt 1, exakt samma SHA. Extended-jobb 152581161026 och native-jobb 152581161449 godkändes. Råartefakt [16891942748](https://github.com/Northsw-spec/Sim/actions/runs/49555591203/artifacts/16891942748), 29 048 468 byte, SHA-256 `2155d8668943ad69d5abe9059f3394057ceeaf36c69417b8adcf13300cd51fa6`. |
| Releaseattestering | **NOT_RUN**; OIDC/Sigstore-jobbet är avsiktligt begränsat till godkänd push till `main`. |
| Ruleset-enforcement | **PARTIAL**; ruleset `29378914` kräver fortfarande bara de två Static CI-kontexterna och ändrades inte. |

### Extended A/B/D — råbevis och minnesgränser

Extended-rapporten anger OMNeT++ 6.4.0, INET 4.7.0 och laddad produkt-`libINET.so` SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`. Profilen genomförde exakt 120 batchkörningar, 60 live-sessioner, 30 samtidighetsgrupper/60 native-körningar och ett 600-simulerat-sekunders scenario. Den rapporterar 251 unika körnings-ID:n, 162 replayade körningar, 35 053 positiva paketsampel och 33 922 native-händelser. Av 749 trafikassertioner markeras 608 som passing; rapportens PASS används inte som påstående att alla 749 var passing.

A-rapport/CSV SHA-256: `157bdd0fc1cdfdab79ddc2e9730de1bed4bc60064cb861da5c08289656fe1041` / `84540d644aecc19a750ed0a883b344237fd5a7b7a36da8c4d6f7a90deec5d9a0`. B-kontrollen replayade och raderade 30 av 30 körningar via produkt-API:t; kvarvarande körningshistorik och körningsevidens var båda 0. D kördes i separat process.

A-arkivet hade godkänd ZIP-CRC och inga osäkra sökvägar eller symlänkar. Jag verifierade 249 körningsmanifest och SHA-256 för samtliga 2 732 manifestbundna råfiler (113 244 334 byte); samtliga manifest angav exakt commit `81227bf...` och produktbibliotekshashen ovan. Inga inventarie-, källrevisions- eller råhashavvikelser hittades. B-rapport/CSV: `cfc5c694a13b6329b0281112ad9a3aa9307bb87e54d6bbb3535a3fe4b21256dd` / `b01d6c47a9c4226e41b9e7cf4a8e7f512436dc6e2aa381f437eef84ce8aaa461`; D: `2dbe87bca52476c071f380e48470dcffcc05e4c1fd7f5d31bf919dafc2605604` / `b3fdd5ad5fe5e1e1ab86f0b53f236eeb3b68ef8d92b6b53f36308428b8371bd4`.

I A steg RSS från 38 817 792 till 178 982 912 byte; peak RSS var 187 469 824 byte. Tracemalloc gick från 1 320 141 till 6 519 576 byte, med 92 900 379 byte peak. Vid slutet fanns 0 native processgrupper/processer och 0 workers; avsiktligt kvarhållen soak-output var 139 247 104 byte och kvarhållen körningsevidens 615 966 byte. Ett 61,671 sekunders idleprov varierade från 179 003 392 till 178 982 912 byte, lutning −3 057,6 byte/minut. B avslutade med tom körningshistorik och tom körningsevidens men RSS var fortfarande 38 076 416 byte över sin startnivå. Dessa bounded mätningar visar RSS-tillväxt och avsiktligt behållen data; de bevisar varken minnesplatå eller frånvaro av läcka.

### P1-grindar

G5-SIM och G5-DOC är fortsatt **PARTIAL**; IPv4-idempotens och OSPF-återhämtning är verifierade endast för profilerna i råbeviset. §6.1 är **PARTIAL** eftersom bred adapter-/protokollkomposition och full import-/dokumentationsmatris återstår. P1 förblir **IN_PROGRESS**. Ingen automatisk fasövergång, Ready-markering eller merge.



## Historisk verifieringssnapshot — produktkod-HEAD 4bc7e9091350d6666bcd5ede136a728099a7cff4 (2026-12-15)

Denna snapshot gäller produktkod-HEAD `4bc7e9091350d6666bcd5ede136a728099a7cff4`; dokumentationen uppdaterades separat efter kodändringarna och kan därför ha en annan HEAD-SHA. Exakta kontroller på aktuell dokumentations-HEAD framgår av live PR-checkarna. Draft PR #6 är öppen mot `main@15f470e85670546fb59a8fb57d0e173a073410f1`, branchen är `feature/p1-integrated-acceptance`. P1 är `IN_PROGRESS`, §6.1 `PARTIAL`; ingen merge eller ändring av `main`.

### Exact-HEAD-körningar och artefakter

| Kontroll | Resultat på `4bc7e9091350d6666bcd5ede136a728099a7cff4` |
|---|---|
| Static CI | **PASS**, [run 49548317325](https://github.com/Northsw-spec/Sim/actions/runs/49548317325), attempt 1. Static-jobbet körde 1 172 Python-tester; source-only Chrome-smoken passerade. Gate-steget bekräftade native- och Linux-PASS på samma PR-HEAD. Browser-artefakt [16882324141](https://github.com/Northsw-spec/Sim/actions/runs/49548317325/artifacts/16882324141), 420 524 byte, SHA-256 `dc6d8b1130e7342699b965c8f23f18f0d7c851489544aa78d2aa654320a4b501`. |
| Linuxpaketering | **PASS**, [run 49548317169](https://github.com/Northsw-spec/Sim/actions/runs/49548317169), attempt 1. Den distribuerade Debian 13-appen startades i Chromium 156.0.8078.149 med verklig återställd INET, native-run och oberoende replay. Apparkiv [16883561114](https://github.com/Northsw-spec/Sim/actions/runs/49548317169/artifacts/16883561114), 241 523 627 byte, SHA-256 `90e39b6ed2fc063eaef894ac68f4b33865f4395f78770bdd6083210fd3212c5a`; motorbevis [16884320342](https://github.com/Northsw-spec/Sim/actions/runs/49548317169/artifacts/16884320342), 1 217 331 byte, SHA-256 `078c16ae03305b5fc1537b86000ac172212ecfc26be724daf35ab59aea6feea4`. Motorbevisets ZIP-hash och CRC validerades lokalt. |
| Pinned native OMNeT++/INET | **PASS**, [run 49548317304](https://github.com/Northsw-spec/Sim/actions/runs/49548317304), attempt 1. Native-jobbets obligatoriska steg, råbeviskontroller och bounded soak passerade; eventjobbet för Extended A/B/D hoppades över på PR-event. Råartefakt [16885500517](https://github.com/Northsw-spec/Sim/actions/runs/49548317304/artifacts/16885500517), 51 307 107 byte, SHA-256 `d09fb09661afd3f11c171e8dccdba2ee926dfc8f8cf9d6a86d946e5bdd13aac8`. ZIP-CRC, artefakthash och inre tar.gz kunde kontrolleras; tar.gz SHA-256 `d330dc54b48af9cc556fb8b988bb47ce24ee1571f0f327a0badae1458bd9e947`, 4 745 tar-poster/3 400 filer. |
| Releaseattestering | **NOT_RUN**. Main-only OIDC/Sigstore-jobbet hoppades korrekt över i PR. |
| Extended A/B/D | **NOT_RUN på denna product-code-HEAD**. PR-jobbet hoppades över enligt workflowvillkoret; bounded 30/15/10-profilen nedan är inte Extended. |

Alla tre huvudworkflows är `pull_request`, attempt 1, och har exakt `4bc7e9091350d6666bcd5ede136a728099a7cff4` som fullständig `head_sha`. Linux- och native-jobben slutfördes före Static-gaten; Static-gatens logg bekräftar båda. Inga äldre körningar räknas för denna snapshot.

### Verklig motor, IPv4 och OSPF

Native restore verifierade OMNeT++ 6.4.0 och INET 4.7.0, källmetadata `inet-4.7.0-dfe270b21f`, med den laddade produktens korrigerade `libINET.so` SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`. Samma hash förekommer i Linuxens positive/negative G5-manifest och nativeproven.

Native carrier-/routingprovet rapporterade `wholeSignalIpv4Idempotence=VERIFIED`, `productIpv4ConnectedRouteIdempotence=VERIFIED`, `productIpv4ConfiguratorIdempotence=VERIFIED` och `ospfAssertions=PASS`; oberoende replay gav samma resultat. Oförändrade connected routes roterades inte vid same-state-signaler; opåverkade route-removals var 0 och same-carrier multicast route add/remove var 0/0. Jobbet provade även verkliga tillståndsförändringar och separat tre-router OSPF-grannskaps-, route- och pakethämtning. Resultatet gäller profilerna i råarkivet, inte generell OSPF-komposition.

### G5-SIM importkedja i den paketerade applikationen

Motorbevisets ZIP-SHA verifierades mot GitHubs artifact digest. För både positiva och kausala negativa CSV/XLSX/ODS-fall matchade källfilerna sina SHA-256-kvitton, det sparade/återöppnade `NetworkDocument v3` var byte-/JSON-identiskt med körningens dokument i arkivet (revision 1), de 11 manifestbundna råfilerna hade matchande hash, och independent replay band till `4bc7e9091350d6666bcd5ede136a728099a7cff4` med fem godkända assertioner.

| Fall | Run-ID / manifest-SHA-256 | Verkliga INET-resultat |
|---|---|---|
| Nåbar | `5569fb8c73734056978a98850c667456` / `3515aababe8b434b7616811bb396652cf1e0b2c5825370934b600deac5463e6d` | 6 ping skickade, 6 mottagna, 0 % förlust, en ARP-reply; `CUSTOM_ASSERTIONS_PASSED`. |
| Ej nåbar kontroll | `c97c46abdf79484486fb0d998ea54c6b` / `65dc08cb0df6f608b70fb5d8914ee41ab7031f7a9ef1729e5ea7f6e7195b4256` | 6 ping skickade, 0 mottagna, 100 % förlust, 0 ARP-reply; `CUSTOM_ASSERTIONS_PASSED` för den förväntade negativa profilen. |

Båda replays anger samma produktbibliotekshash, 11 råfiler och fem beteendeassertioner. Detta verifierar den avgränsade end-to-end-profilen med explicit mappning, Save/Open, verklig motor och replay. G5-SIM är fortfarande **PARTIAL** eftersom den bredare importprofil-/beteendematrisen inte är täckt. G5-DOC är **PARTIAL** eftersom den samlade fel-, Apply/Cancel-, revisionskonflikt-, fsync-, rollback- och återstartsacceptansen återstår.

### Korrigeringar och fel som fångades under denna audit

- Evidensverifieraren undantog tidigare alla filer med basnamnet `manifest.json`; ett nästlat manifest kunde därmed undgå hashning. Undantaget begränsas nu till rotmanifestet. Regressionen kräver hashning av nästlade manifest.
- Native-runnern hashade alla `EVIDENCE_SOURCE_FILES`, medan offlinepaketeraren endast inkluderar `tools/source_only_manifest.json`. Fyra acceptance-harnessar saknades i allowlisten, vilket gav korrekt Linux-FAIL på run 49542417974 och Static-gate-FAIL på 49542417962. Harnessarna lades till och en regression kräver att evidenskällor ingår i source-only-paketet. Nästa körning avslöjade att listan måste vara sorterad; 49545622196/49545622171 misslyckades på den regeln. Allowlisten sorterades och exact-HEAD-kontrollerna på 4bc7e9091350d6666bcd5ede136a728099a7cff4 passerade.
- NED-valideringen accepterade tidigare `1000ms` för ett `int @unit(s)` trots att OMNeT++ 6.4.0:s `cIntParImpl::intValue()`/ `cValue::intValueInUnit()` avvisar konverteringsfaktorn 0,001. Den korrekta negativa regressionsprofilen använder INET 4.7.0:s `Tcp.msl @unit(s)`; implementationen följer pinnad OMNeT-konverteringssemantik med exakt rationell faktor, heltalskontroll och signed-64-bit-gräns. `1000ms` avvisas, `1s` godtas. Helperns positiva enhetsprov för former som `1.5m`, `1KiB` och `1kbps` gäller endast källklassificering; den fulla EngineIR/INI-valideringen är avsiktligt snävare och avvisar vissa sådana värden. Detta arbete hävdar inte generell EngineIR-konvertering för alla pinnade NED-enheter.
- Isolerade ICMP- och link-fault-prober bevarar nu ursprungligt kanoniskt dokument och typat transformkvitto; verifieraren rekonstruerar kandidaten från samma pinnade transformkälla. Proveniens krävs från journal till manifest och replay. Fyra acceptance-harnessar som ingår i evidenskällorna är pinnade i offlinepaketet.
- Importpreview och MappingView avvisar nu svar från äldre `inspectionGeneration`; dubbla kompletta dokumentationsprofiler avvisas; UI:t exponerar inte längre unsupported `sourceIdentity`; importerade dokumentationsvärden behåller källcellens blad/rad/cell-attribution. Browser-regressionen bekräftar dessa negativa fall.
- Independent read-only adversarial review hittade de två återstående rotorsakerna: integer-unit false acceptance och de fyra utelämnade source-only harnessarna. G5-reviewen identifierade och verifierade stale-response-race, tvetydiga sexbladsprofiler, otillåtet `sourceIdentity` och ofullständig cellproveniens; Chromium-smoken täcker dessa förändringar.

### Bounded soak — resultat och tolkningsgräns

Native bounded-soak på exakt `4bc7e9091350d6666bcd5ede136a728099a7cff4` tog 159,017 s: 30 batch, 15 live-sessioner, 10 samtidighetsgrupper/20 native-körningar, 76 run-records, 45 replay och 300 simulerade sekunder i långscenariot. Den rapporterade 224 trafikassertioner (178 markerade som passing), 13 492 positiva paketsampel och 12 955 native events. RSS var 35 287 040 byte vid start, 68 296 704 vid slut och 68 337 664 high-water. Vid slutet fanns 0 native processgrupper, processer och workertrådar; retained run evidence var 618 898 byte och avsiktligt kvarhållen soak-output 42 948 928 byte. Rapportens SHA-256 är `89c10eb3672f0b18c587169f4846454bbbd5c17eef5e2ba4f1b313da2c431a0d`; resource CSV `47420f92ab65af32939cb0042998ff51048181de8d52a70563b7e9343b114876`. Tracemalloc och idle-serie saknas. Ökad RSS och kvarhållen körningsevidens är observerad; detta bevisar varken minnesplatå eller en läcka.

### Öppna grindar

Ruleset `29378914` är aktivt men kräver endast Static CI-kontexterna `Python contracts and static checks (no engine claimed)` och `Real supported browser UI smoke (engine unavailable on purpose)`, båda via integration 15368. Det kräver inte native eller Linux separat, så den administrativa merge-grinden är **PARTIAL/öppen**. Rekommenderad ruleset-konfiguration är att även kräva stabila jobbnamen `Real OMNeT++/INET v3 integration (not an emulator)` och `Linux x86_64 app + pinned compiled INET (Debian 13)` från GitHub Actions (integration 15368); pending, skipped, cancelled och stale-head checks ska inte godtas. Rulesetet ändrades inte.

Post-merge main-only OIDC/Sigstore release-attestering är **NOT_RUN** tills en legitim, godkänd main-build finns; inga PR-körningar fick `id-token: write`. Full G5-DOC, bred adapter-/protokollkomposition, längre minnesstabilitet, ruleset-enforcement och main-attestering återstår; den separata Extended A/B/D-körningen på exact SHA 812 är registrerad ovan. P1 förblir `IN_PROGRESS`, §6.1 `PARTIAL`; detta dokument medför ingen fasövergång eller merge.



> **Nyast giltiga användarbeslut 2026-12-14 (ersätter tidigare felaktig UI-avveckling):**
> Den användargodkända **YadiLab Legacy-designen med fri interaktiv topologicanvas,
> inventering, inspektör, portar, länkar och ELK-layout är Sims ENDA publika UI på `/`**.
> Namnet beskriver designens härkomst; källan är enbart **NetworkDocument v3**.
> Classic v1/v2-gränssnittet och den separata lilla formulärbaserade v3-editorn
> avvecklas som parallella UI. Endast v3-projekt får öppnas, sparas och exekveras via
> publika API:er. Gamla v1/v2-projektformat eller automatisk migrering erbjuds inte.
> Den uttryckligt godkända källtrogna CSV/XLSX/ODS-importen – inklusive märkta
> sexbladiga dokumenterade topologier – behålls och skriver endast v3.
> Dokumenterade relationer är **inte** automatiskt verkliga INET-portar/kablar.
> Äldre interna native-testfixturer får avvecklas först när likvärdiga v3-bevis
> körts och verifierats; ingen native-check, attestering eller säkerhetsgrind kringgås.
> Allt arbete stannar i befintliga Draft PR #6; ingen merge. P1 IN_PROGRESS,
> §6.1 PARTIAL tills samtliga tillämpliga exitvillkor faktiskt är uppfyllda.

## Historisk auditutgångspunkt — fbf557f (ersatt av snapshot ovan)

**Baseline immediately before this audit:** fbf557f52fff0ca0377ee814901c6e8dea1bfa70. Its exact-HEAD workflows were Static CI **FAIL** ([49511254777](https://github.com/Northsw-spec/Sim/actions/runs/49511254777)) on the README permanent-branch wording assertion; the packaged browser job passed. Linux packaging **PASS** ([49511254946](https://github.com/Northsw-spec/Sim/actions/runs/49511254946)); pinned OMNeT++ 6.4.0 / INET 4.7.0 **PASS** ([49511254794](https://github.com/Northsw-spec/Sim/actions/runs/49511254794)). The native raw archive was artifact 16865251693, SHA-256 127c57f52f852d8b780be9adcb58b1e20aa726e19c21ff1515bd3ce8d5bf49aa. These results predate the code below and do not verify it.

At the earlier fbf557f baseline, the audit had begun the listed corrections; follow-on commits and their exact-HEAD validation are recorded in the current snapshot above.

This baseline paragraph is historical. Current phase and exact-head status are stated in the snapshot at the start of this file; see live [Draft PR #6 checks](https://github.com/Northsw-spec/Sim/pull/6/checks) for later runs.


## Historiska verifieringssnapshotar före 4bc7e90

Samtliga resultat i detta historikavsnitt gäller endast sina angivna äldre SHA:n. Den nyare verifieringen på produktkod-HEAD `4bc7e9091350d6666bcd5ede136a728099a7cff4` står i aktuella snapshoten ovan; använd live PR-checkarna för senare dokumentations-HEAD.

### Historisk IPv4-idempotens-snapshot — fca6c5d

**Produktkodrevision:** `cc6d7720c14a6e908b722f5133eb1a75d0ace0cf`, verifierad med fullständiga PR-körningar på `fca6c5d4feeb4575b609e8dd9d0be41f3ce94826` i `feature/p1-integrated-acceptance`. Draft PR #6 riktas mot `main@15f470e85670546fb59a8fb57d0e173a073410f1`; öppen och omömergead.

- **Senast avslutade fas:** `P0-CI-GOVERNANCE` — **DONE**.
**Aktiv produktfas** `P1-INTEGRATED-ACCEPTANCE` — **IN_PROGRESS**; arkitekturgrind §6.1 **PARTIAL**.
- **Fas:** `P1-INTEGRATED-ACCEPTANCE` `IN_PROGRESS`; arkitekturgrind §6.1 `PARTIAL`.
- **Produktmotor:** INET 4.7.0 `libINET.so` med OSPF-, IPv4-routingtabell- och IPv4-konfiguratorfixar; SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`, 221,040,064 byte. Sexdelat, hashpinnat motorarkiv: SHA-256 `caf2461099ea4d635221ab91a55e66b35cc5d62a0fdf57c119811567439d061b`, 233,607,808 byte. Linux-restore verifierade 35,438 filträdsobjekt.
- **Static CI — PASS**, [run 49497165197](https://github.com/Northsw-spec/Sim/actions/runs/49497165197), attempt 1: 1,160 Python-tester och Chromium browser smoke utan sidfel. Browserartefakt [16857719706](https://github.com/Northsw-spec/Sim/actions/runs/49497165197/artifacts/16857719706), 228,946 byte, `sha256:b2be20f1086c35d8d6b922102847d938b55f83f902bb225f9e54b1d7806efda2`.
- **Linuxpaketering — PASS**, [run 49497165148](https://github.com/Northsw-spec/Sim/actions/runs/49497165148), attempt 1: paketerad Linux-app, återställd verklig motor, Chromium 156, native-körning och oberoende replay. Apparkiv [16858476285](https://github.com/Northsw-spec/Sim/actions/runs/49497165148/artifacts/16858476285), 241,423,542 byte, `sha256:19c394352974e4503221dc669361a5b8587c5008f2c52481e903abdfa0e53d7d`; motorbevis [16859325229](https://github.com/Northsw-spec/Sim/actions/runs/49497165148/artifacts/16859325229), 1,211,918 byte, `sha256:b0d462bc1b1282cf1560db1e39050282929459639e83655dc3e7fba73a4caee8`.
- **Pinned native OMNeT++/INET — PASS**, [run 49497165155](https://github.com/Northsw-spec/Sim/actions/runs/49497165155), attempt 1: alla 99 native-/replayfall godkända på OMNeT++ 6.4.0 / INET 4.7.0; laddad produktbibliotekshash `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`. Råarkiv [16859850134](https://github.com/Northsw-spec/Sim/actions/runs/49497165155/artifacts/16859850134), 50,968,725 byte, `sha256:7187aa5414823461b77bc68239687b3a9d0f5388b4b86be105a1aeb852e9eb65`.
- **IPv4-idempotens och OSPF — PASS inom prövade profiler:** native-stegen 32 och 34 passerade. Råresultatet säger `wholeSignalIpv4Idempotence: VERIFIED`, `productIpv4ConnectedRouteIdempotence: VERIFIED` och `productIpv4ConfiguratorIdempotence: VERIFIED`; OSPF-assertioner och oberoende replay passerade. Inga onödiga connected-route `+R/-R`-operationer vid same-state-signaler; opåverkade connected-route-removals 0 och same-state multicast add/remove 0/0. Nätmask-, prefix-, carrier-, admin-, metrik- och tie-priority-förändringar prövades. Femton manipulerade evidensmutationer avvisades.
- **Bounded native soak — PASS, inte Extended A/B/D:** 30 batch, 15 live, 10 grupper/20 samtidiga native runs och 300 simulerade sekunder i långscenariot; 76 run records, 45 replay, 224 trafikassertioner, 13,490 positiva paketsampel och 12,944 native events. RSS var 35,254,272 byte vid start, 66,351,104 vid slut och high-water 66,392,064; 180 resursprov. Vid slutet fanns noll workertrådar/native processgrupper. Ingen idle-serie eller tracemalloc-mätning fanns; detta visar inte minnesplatå eller frånvaro av läcka. Rapport-SHA-256 `639753d9b839ab286fd75df7f0cf68b51d96f9e4654b4c61e4fe934f78f99599`; resurs-CSV SHA-256 `a22fc0797919d49436c47f652c31453e9be0d9fa43889e9f481957a295624039`.
- **Extended A/B/D — NOT_RUN på denna snapshot:** PR-jobbet var `skipped` och försök via `native-soak.yml` gav 404. Detta blockerar inte den registrerade vägen `.github/workflows/pinned-v3-engine.yml` (workflow-ID `443138528`), som finns på både main och PR-branchen och har `workflow_dispatch`. Kör på exakt aktuell PR-ref och verifiera `extended-native-soak` samt samtliga tre rapporter; tidigare [dispatch 49418176952](https://github.com/Northsw-spec/Sim/actions/runs/49418176952) visar att vägen fungerat på äldre SHA. Ingen merge krävs för detta försök; status för en ny dispatch är inte PASS förrän verklig verifiering avslutats.
- **Main-releaseattestering — NOT_RUN:** OIDC/Sigstore-jobbet hoppades korrekt över i PR och får endast köras efter godkänd main-build. Inget `main`-pushförsök gjordes.
- **Ruleset 29378914 — PARTIAL/öppen administrativ grind:** rulesetet kräver två Static CI-kontexter, inte separata native- och Linuxkontexter. Rulesetet ändrades inte.
- **Öppna P1-grindar:** G5-DOC och full G5-SIM-importkedja/beteendeoracle, generell §6.1-adapter-/protokollbredd, Extended A/B/D, längre minnesstabilitet, ruleset-enforcement och legitim main-attestering. Ingen fasövergång eller merge.

## Historisk statusbild före IPv4-produktintegrering — 2026-12-14

Denna snapshot beskriver läget före korrigeringen den 15 december. Den är
historisk och ersätts av den aktuella statusen överst; kontrollera alltid live
GitHub innan en äldre SHA används som bevis.

- **Föregående full verifieringssnapshot före sista resolverfixen:**
  `79c84c3adc6c48044c31c336d0897c38392a40f9` på PR #6. Alla tre obligatoriska
  PR-workflows passerade på samma commit, försök 1: [Static CI
  `49404746488`](https://github.com/Northsw-spec/Sim/actions/runs/49404746488)
  (1 158 Python-tester och Chromium browser smoke), [Linuxpaketering
  `49404746547`](https://github.com/Northsw-spec/Sim/actions/runs/49404746547)
  (distribuerad app, Chromium med riktig INET, replay och manipuleringskontroller)
  samt [pinned native `49404746537`](https://github.com/Northsw-spec/Sim/actions/runs/49404746537).
  Native-matrisen körde och replayade 10/10 G2/G3-scenarier och 5/5 reparationer
  med den verkliga pinnade OMNeT++ 6.4.0 / INET 4.7.0-motorn. Råarkiv:
  artifact `16816401277`, 52 434 862 byte,
  `sha256:eaa2bded632b76577afbf514ac5cd8ae299370c778d8ecba0937fb358e75a6f7`.
  Den manuella Extended A/B/D-körningen `49404771020` är separat, attempt 1,
  på samma SHA; dess soak-jobb pågår och räknas inte som PASS.
- **Slutlig v1/v2-källgranskning:** en sökning efter alla dokumentversions-
  dispatchar hittade kvarvarande v1/v2-grenar i `sim/model_binding.py`, som
  kunde välja NED-typer direkt från gamla dokument. De grenarna är nu borttagna;
  resolvern kräver strikt heltalsversion 3 och regressionen matar tidigare
  fungerande v1- och v2-former till både modell- och extensionsresolvern.
  `sim/model_binding.py` är även tillagd i `EVIDENCE_SOURCE_FILES`, med ett
  källprovenienskrav i regressionssviten, eftersom den väljer produktens
  exekverbara NED-utökningar.
  Riktad lokal verifiering passerade 38 tester i
  `tests.test_networkdocument_schema`, `tests.test_executable_dhcp_product`,
  `tests.test_v3_scenario_provenance` och `tests.test_scenario_provenance`.
  CI- och native-verifiering för denna sista kodkorrigering hör till nuvarande
  PR-head och ska bedömas via [live PR-checkarna](https://github.com/Northsw-spec/Sim/pull/6/checks),
  inte äldre run-ID:n.
- **Tolkning av exakt HEAD:** den listade workflow-snapshoten gäller kod-HEAD
  `79c84c3`, före resolverfixen. Nya commits måste verifieras på sin egen SHA;
  använd [live PR-checkarna](https://github.com/Northsw-spec/Sim/pull/6/checks)
  för faktisk aktuell status. Dokument- eller kodändringar ändrar inte
  evidensens proveniens och gör inte en äldre körning till test av ny kod.

- **ACTIVE_PHASE:** `P1-INTEGRATED-ACCEPTANCE`. **STATUS:** `IN_PROGRESS`;
  §6.1 **PARTIAL**. **CURRENT_PR:** [Draft #6](https://github.com/Northsw-spec/Sim/pull/6)
  på `feature/p1-integrated-acceptance` mot `main`. **Ingen merge utan
  användarens uttryckliga godkännande.** Ändra inte `main`, öppna inte ny PR
  eller parallell branch. YadiLab Legacy är det godkända enda UI:t; namnet
  `legacy` beskriver visuell härkomst, inte ett andra simulatorsystem.
- **Senast fullt verifierade P1-produktbaslinje före saneringsändringarna:**
  `ec907c0ce6515921568b6913b21d4c467d5488db`. [Static CI PASS](https://github.com/Northsw-spec/Sim/actions/runs/49310151751),
  [Linux/packaged Chromium/native PASS](https://github.com/Northsw-spec/Sim/actions/runs/49310151752)
  och [full pinned OMNeT++/INET PASS](https://github.com/Northsw-spec/Sim/actions/runs/49310151749)
  på **samma SHA**. Användaren har provat denna byggda Linux-app och
  uttryckligen godkänt att saneringen fortsätter. Dessa körningar verifierar
  **inte** senare kod-/dokumentcommitar.
- **Redan sanerat och verifierat på den baslinjen:** borttagning av
  parallellt Classic/v1-v2-UI och den separata formulär-v3-editorn; publika
  projekt/import/kör-API använder endast v3; direkt `AppState.start_run`
  för egna anpassade dokument avvisar v1/v2; native IPv4/statisk-route/ICMP-
  matris och den stora v3-typed skalningsmatrisen bygger direkt v3-fakta
  utan v1-migrering. Native bevis, negativa fall, paketerat Chromium,
  checksummor och raw replay har behållits.
- **V3-only-sanering och G2/G3:** commit `95a58a66fb0885bd9c1da5d33a3a34d27bcaaa41`
  tog bort interna NetworkDocument v1/v2 compiler-, domain-, semantic-,
  migration- och EngineIR-vägar. Inläsning, validering, kompilering, EngineIR,
  Save/Open och reparation använder enbart kanoniskt v3. Alla tio G2/G3-fall
  och fem reparationer använder direkta v3-källor. Separata `.expected.json`
  orakel, gamla källhashar och repair-delta finns i
  [`tests/G2_G3_SANITIZATION.md`](../tests/G2_G3_SANITIZATION.md).
  Negativa tester kräver avvisning av gamla dokumentformat.
- **Dokumenterad historisk körningssnapshot på SHA `4a0030731da0a135d54d72c5bed9dca92e60c5a5`**
  (den styrker endast den SHA:n; aktuell HEAD och senare resultat finns i
  [live PR-checkarna](https://github.com/Northsw-spec/Sim/pull/6/checks)):
  Static CI `49382199134` **PASS**: source-only-jobbet körde 1 158 Python-tester
  och browser-jobbet passerade. Linux `49382199077` **PASS**; fullständigt paket
  `16803358964`, SHA-256
  `d6651061de0c172e992c6b013b7fe96e54665635ee90e7dcc73f2a10b6ad6d13`.
  Pinned native `49382199427` **PASS**; G2/G3 10/10 katalogfall och 5/5
  reparationer samt resten av matrisen kördes på riktig OMNeT++ 6.4.0 / INET
  4.7.0. Raw-evidence artifact `16806196248`, 52 357 457 byte,
  `sha256:4c7446d67f7c8ddab36ae219ef9c5811f258160efda313ba73b7a8dc9d83e6b3`.
- **Extended A/B/D på samma `4a0030731da0a135d54d72c5bed9dca92e60c5a5`:**
  workflow_dispatch run `49382213308`, job `151983649356` **PASS**. Den
  history-retaining profilen (120 batch, 60 live, 30 grupper/60 native,
  600 simulerade sekunder), matchad cleanup och fresh-process-kontroll passerade.
  Extended-/kontrollrapporter: artifact `16807578520`, 28 881 418 byte,
  `sha256:ff37f7b320e86966fc17f3db555d3c82a5f5f9d33dda7aa1291efa60ac4f8c89`.
  Separata pinned native råbevis: artifact `16804913323`, 52 349 293 byte,
  `sha256:c750801f86e294a7ed23a075586347cbee9de97c3d212695e41921f67dde2fd4`.
  Mätningen är begränsad till den angivna körningen och visar ingen obegränsad
  minnesplatå eller frånvaro av minnesläckor.
- **Senaste fullständiga körningssnapshot före browser-avbrytningsfixen på SHA
  `b68fb016c80be9872a1d4d0e9c917d4004c9e92e`** (historisk; slutlig uppföljnings-HEAD
  och körningar ska läsas från [PR #6](https://github.com/Northsw-spec/Sim/pull/6)):
  Static CI `49390371138` **PASS** (1 158 Python-tester och browser-smoke-jobb);
  Linux `49390371065` **PASS**, paketartifact `16808177171`, 241 209 003 byte,
  `sha256:1b77632d745aca19272a528a9219632aae4ed7c753f3938a7379610d35f752b3`;
  pinned native `49390371071` **PASS**, råbevisartifact `16810725253`,
  52 362 535 byte, `sha256:954a9febd46b8a9f58a481ca3ec7c3aded9aea116ee4bfc787256e9d4acbf8b7`.
  Nativekörningen revaliderade 10/10 G2/G3-scenarier och 5/5 reparationer.
  Manuell Extended A/B/D-run `49390479637`, jobb `152013034458` **PASS**:
  A körde 120 batch, 60 live, 30 grupper/60 native och 600 simulerade sekunder;
  162 lyckade körningar replayades bland 251 unika run-ID:n. B replayade och
  raderade 30/30 med noll kvarvarande historik/evidens; D fresh-process-kontroll
  passerade. Rapportartifact `16812615975`, 28 888 975 byte,
  `sha256:b83c5a859091eb3b6ac9bc0566f11c41408bc2f004c5446678294ea5a0f794e9`.
  Dessa bounded mätningar bevisar varken minnesplatå eller frånvaro av läcka.
- **Verifierat rotfel i tidigare Extended-fel:** `70d926c`-körningen fick en
  legitim `409 REVISION_CONFLICT`, eftersom ICMP-PingApp nådde sin `stopTime`
  5 s trots att endast `simTimeLimit` hade höjts. Commit `4a00307` höjer båda
  tidshorisonterna för varje typad ICMP-fixture på en frikopplad kopia.
  Negativa och positiva unit-regressioner passerade lokalt; de ändrar inte
  produktens nätverkssemantik.
- **Historiskt kvarvarande grindar före produktintegreringen:** IPv4-ruttidempotens var PARTIAL vid denna äldre snapshot; den senare distribuerade korrigeringen beskrivs överst. Ruleset 29378914
  saknar separata obligatoriska native- och Linuxkontexter och förblir en öppen
  administrativ grind. PR-attestering körs inte; legitim post-merge `main`
  körning krävs. P1 är IN_PROGRESS och §6.1 PARTIAL.
- **NEXT_ACTION vid nytt arbete:** läs aktuell branch HEAD och senaste
  workflow-attempts live, uppdatera endast Draft PR #6 och verifiera integrationsrevisionen på exakt SHA. Följ den autonoma evidensdisciplinen i STYRDOKUMENT.md. Ingen fasövergång, ny branch/PR eller merge.
- **Säkerhets- och proveniensgrind:** Inga fabricerade motorkörningar,
  borttagna regressioner, CI-skips, hash-undantag, falska PASS, ändringar
  av gällande licensomfång eller merge till `main`. Varje code change
  får ny HEAD och kräver eget bevis. Fånga resultat-/artifactlänkar på
  **exakt HEAD** i PR #6.

---

## Permanent Git-policy: `main` + högst en tillfällig utvecklingsbranch

**Bindande användarbeslut 2026-12-12.** Denna regel gäller för hela den fortsatta utvecklingen av Sim, oavsett arbetsfas, ny konversation eller AI-agent. **`main` är repositoryts enda permanenta branch.** Under ett aktivt arbete får det finnas **högst en** tillfällig utvecklingsbranch utöver `main`; normalt motsvarar den exakt **en öppen implementations-PR** mot `main` (även Draft räknas). Inga parallella, staplade eller långlivade feature-/release-/sidobrancher utan ett nytt uttryckligt användarbeslut.

**Arbetscykel för varje etapp:**

1. Läs denna status och verifiera GitHub live: `main` HEAD, branchlista, alla öppna PR inklusive Draft, aktuell CI och skyddsregler. Finns redan en aktiv tillfällig branch/PR: fortsätt där för samma uppdrag; skapa inte en till.
2. Efter att föregående PR avslutats och uppdaterad `main` verifierats: skapa **en ny, kortlivad branch från aktuell `main`** för nästa avgränsade uppgift, och öppna **en** Draft-PR mot `main`. Detta arbetsflöde är ett stående användargodkännande för **en** sådan branch i taget; inte för merge eller direkta ändringar på `main`.
3. Utför alla ändringar i den temporära branchen. Verifiera exakt PR-head SHA i relevanta käll-, browser-, Linux- och riktiga OMNeT++/INET-jobb; redovisa även överhoppade/ej exekverade jobb som **ej godkända**. Gör kodgranskning och bevara källbundna råbevis.
4. **Merge kräver varje gång repoägarens uttryckliga godkännande.** Ingen direktpush till `main`, force-push, skyddsregel-bypass eller automatisk merge. `main` ska vara skyddad med PR-/review- och tillämpliga obligatoriska CI-regler; relevanta path-filtrerade jobb får inte felaktigt räknas som godkända om de saknas.
5. Efter godkänd merge: verifiera ny `main` HEAD, relevanta CI-resultat och att PR:ns ändringar verkligen finns i `main`. **Radera därefter den tillfälliga remote-branchen** och rensa eventuella lokala kopior när inga omrgade ändringar/andra beroenden finns. Bevara PR, commit-historik, råbevis och spårbara statuslänkar. Vid osäkerhet eller ändringar som saknas i `main`: radera inte.
6. Återgå till **endast `main`** mellan etapperna. Uppdatera fas och nästa enda uppgift i denna fil; starta först därefter nästa tillfälliga branch/PR. Slutläget med endast `main` upprepas så många gånger som behövs för att färdigutveckla appen.

**Tillämpning i P1:** PR #5 är mergad och dess tillfälliga branch är borttagen. Draft PR #6 är det enda aktiva utvecklingsspåret. Policyn gäller även vid kommande fasbeslut.

## P0 – avslutad CI-reparation och leveransstyrning (DONE)

**Slutbeslut 2026-12-12:** P0:s sex definierade exitvillkor har verifierats. PR #4 mergades med användarens uttryckliga godkännande genom squash-commit `a52bed225581fbc9bc2712317bcf1b1961e5aba5`. PR #4:s sista verifierade HEAD var `897b1d60ab1cdd6d9304490e143a8edb4c9661f4`. Dessa SHA:er är olika; efter merge kördes samtliga tre relevanta workflowfamiljer igen på exakt `main`-SHA:n.

**Verkliga post-merge-kontroller på `main`:**

| Grind | Resultat på `a52bed225581fbc9bc2712317bcf1b1961e5aba5` | Länk |
|---|---|---|
| Static CI, Python-kontrakt och riktig browser-smoke | **PASS** (båda jobben exekverade och godkända) | [Run 48992124746](https://github.com/Northsw-spec/Sim/actions/runs/48992124746) |
| Körbar Linux-app och paketering | **PASS** (verkligt jobb exekverat) | [Run 48992124696](https://github.com/Northsw-spec/Sim/actions/runs/48992124696) |
| Pinned OMNeT++ 6.4.0 / INET 4.7.0 | **PASS** (verkligt motorjobb exekverat) | [Run 48992124758](https://github.com/Northsw-spec/Sim/actions/runs/48992124758) |
| Motorbevis bevarade | **JA**; `v3-pinned-raw-evidence-48992124758`, ca 21,8 MB; uppgiven expiration 2027-01-11 UTC | [Artifacts – run 48992124758](https://github.com/Northsw-spec/Sim/actions/runs/48992124758) |

**Main-skydd:** [GitHub ruleset 29378914](https://github.com/Northsw-spec/Sim/rules/29378914), namn `main`, `enforcement: active`, inkluderar default-branch och ingen bypass. Reglerna blockerar radering och icke-fast-forward, kräver Pull Request, tillåter linjär historik och obligatoriska två Static CI-kontexter:
- `Python contracts and static checks (no engine claimed)`
- `Real supported browser UI smoke (engine unavailable on purpose)`

Antalet obligatoriska godkännande-reviews är **0** (ägaren kan använda samma enda-PR-flöde). Path-filtrerade Linux-/native-jobb är **inte alltid obligatoriska statuskontexter i ruleset** men måste utföras och passera för tillämpliga produkt-/motorändringar enligt styrdokumenten. Ett saknat, överhoppat eller rött relevant jobb är aldrig ett leveransbevis.

**Historisk branch-städning:** Efter PR #4 återstod enbart `main`. PR #5 använde `docs/p0-closeout-phase-sync` för statussynkronisering. Den branchen raderades efter merge.

**Evidensgräns:** Historisk PR #3 native-acceptans omfattade 97 fall: 90 beteendeassertade och 7 `ENGINE_TESTED` konstruktion-only. Den nya EthernetHub-utökningen har två ytterligare native-beteendefall men bevisar inte allmän medie- eller vendor-fidelitet. En grön post-merge-matris betyder inte att ej testade protokoll eller leverantörsbeteenden fungerar. Produkten är fortfarande inte fullständig; säkerhets- och omfattningsgrindar består. **Kommersiellt bruk är uttryckligen utanför produktens mål.**

**Övergång till P1.** PR #5 är mergad, dess tillfälliga branch är borttagen och PR #6 är det enda aktiva utvecklingsspåret. Protokollutbyggnad väntar på P1:s arkitekturgrind.

## Köordning efter P0

| Fas | Status nu | Syfte | Exit-grind |
|---|---|---|---|
| `P0-CI-GOVERNANCE` | **DONE** | CI, styrdokument och `main`-skydd verifierade på exakt commit | Slutbevis och ruleset redovisade ovan |
| `P1-INTEGRATED-ACCEPTANCE` | **IN_PROGRESS** | Appomfattande verifiering av v3-UI, `import/migrering`/Save/Open (fasregistrets äldre ordalydelse behålls här; ägarbeslutet om v3-only utesluter v1/v2-ingress och automatisk migrering, så tillämplig P1-import är v3). Verkliga OMNeT++/INET-scenarier, evidens, Linux-paketering och negativa säkerhets-/livscykelprov. | Alla tillämpliga jobb passerar på exakt slutlig PR-head; A–D och importkedjan har råreplay; adapter-/runtime-begränsningar redovisas; icke-kommersiell scope är fastställd. P1 förblir öppet tills resterande partial/blockers har beslutats och ägaren uttryckligen godkänner exit. |
| `P2-IPV6-NDP` | NOT_STARTED | Första större nya protokollfamiljen IPv6/ICMPv6/NDP genom kanonisk v3 → versionsbundna adaptrar → EngineIR → verklig native-motor | Positiva/negativa native-paket- och tillståndsassertioner, UI/API och oberoende replay; ingen fabricerad paketsemantik |
| `P3-PROTOCOL-BREADTH` | NOT_STARTED | Prioriterad utbyggnad av DNS, NAT/PAT, ACL, DHCP, BGP m.fl. efter en funktion åt gången | Varje kapabilitet källförankrad, testad och dokumenterad; unsupported förblir fail-closed |
| `P4-SCALE-RELEASE` | NOT_STARTED | Skalning, säkerhets-/försörjningskedjegranskning och robust gratis icke-kommersiell leverans | Verkliga mätningar, hotmodell, binärproveniens och tillämpliga komponentvillkor; **ingen kommersiell release ingår i planen** |

P1:s fulla arkitektur- och produktgrind kan blockera P2; prioritering är inte förhandsgodkännande av arkitektur eller protokollstöd. Importens befintliga faser A/B/C och G0–G6 i masterprompten är **separata produkt-/kvalitetsgrindar**, inte ersättare för dessa arbetsfaser. Dokumenterade krav på ingen gissning, produkt-only och en riktig OMNeT++/INET-motor gäller alltid.

## Statusprotokoll för nästa konversation

1. Läs `docs/CURRENT_PHASE.md`, `MASTERPROMPT.md`, `STYRDOKUMENT.md`, relevanta tekniska statusrapporter och aktuell PR-beskrivning; läs inte gamla PR-fastexter som ny auktoritet.
2. Verifiera live `main`-SHA, brancher, ALLA öppna PR (inklusive Draft), workflow-triggerdefinitioner, CI-utfall på *exakt* head SHA, testjobbs faktiska exekvering, råbevis och branchskydd.
3. Redovisa `ACTIVE_PHASE`, `STATUS`, `CURRENT_PR`, `BASE_SHA`, `TESTED_HEAD_SHA`, `BLOCKERS`, `NEXT_ACTION` i den aktuella PR:n och uppdatera detta dokument när något faktiskt ändras.
4. Vid varje fasbyte: uppdatera denna fil **i samma PR som flyttar fasen**, sätt föregående fas till DONE först efter exit-grind, dokumentera länkar till verkliga körningar/commit, nästa ägare och beslut. Saknas verifiering: `IN_PROGRESS` eller `BLOCKED`, aldrig påhittad DONE.
5. En aktiv implementations-PR åt gången. Merga inte utan uttryckligt användargodkännande. Skapa nästa PR först efter att föregående avslutats och uppdaterad `main` verifierats. Ingen ny funktion i ett endast CI-/styrnings-PR.
