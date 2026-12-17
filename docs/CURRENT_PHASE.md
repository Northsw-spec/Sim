# Sim – CURRENT PHASE / auktoritativt arbetsläge

## Live status — P1-arkitektur och exakt-HEAD-grindar

**Senast avslutade fas:** `P0-CI-GOVERNANCE` — **DONE**
**Aktiv produktfas** `P1-INTEGRATED-ACCEPTANCE` — **IN_PROGRESS**

PR #6 är öppen som Draft på `feature/p1-integrated-acceptance` mot oförändrad `main@15f470e85670546fb59a8fb57d0e173a073410f1`. P1 förblir `IN_PROGRESS`. Denna fil beskriver den bindande granskningsmatrisen och produktgränserna; aktuellt commit-SHA, §6.1-beslut, PR-workflows, run-/job-/attempt-/artifact-ID:n och arkivdigest redovisas i live PR-beskrivningen och [PR-checkarna](https://github.com/Northsw-spec/Sim/pull/6/checks). Ett resultat från en annan SHA får inte överföras.

**De två identifierade arkitekturgapen är korrigerade i den aktiva produktkedjan.** Native-root-appar representeras som generiska typade claims; ICMP/PingApp-semantiken och dess INET-version, beroenden, tillåtna parametrar och oberoende källoracle ägs av ICMP-adaptern. Tidigare accepterade v3-fälten `icmpProbe`/`icmpProbes` normaliseras endast av det deklarerade, versionsbundna adapterkontraktet och avvisas vid saknad/dubbel ägare, versionsglapp, blandning med typade claims eller felaktiga värden. Den generella INI-renderaren ser bara typade validerade inställningar och har ingen PingApp-specialgren.

`compile_document` producerar ett deterministiskt schema-versionerat compile-manifest från validerad kompilering. `sim-json-v1` binder källidentitet/revision/hash, motormål och inventarie, adapter- och modulägare, explicit stöd/ej-stöd, gate-/interfacekarta, verkliga NED-/adapterberoenden och de emitterade NED/INI-hasharna. Modellaktivering inkluderar både `network.device` och `network.module`. Run-manifestet binder compile-manifestets digest utan att skapa cirkulära hashberoenden; oberoende replay bygger om manifestet från källan och planerar om, och uttryckligen skiljer kompilering från observerat motorbeteende.

Static regressioner täcker determinism, source-oracle, ägar-/versionskonflikter, okänd eller adapterlös app, felaktiga/runnerägda parametrar, strikt typbevarande vid adapternormalisering, manipulerat manifest och felbunden replay. Det finns 102 obligatoriska nativefall i den aktuella coverage-kontrakten; sex konstruktionstest och två route-dumpkontroller förblir `ENGINE_TESTED` utan beteendeassertioner. Endast självständigt assertad native-trafik kan räknas som beteende-PASS. Exakt-HEAD native, Linux/Chromium, G5-SIM, G5-DOC, Extended och lokalt omhashade artefakter avgörs enligt live PR-evidensen.

Den paketerade browser-körningen hittade dessutom en startup/import-race: ett fördröjt tomt initieringsprojekt kunde ersätta ett v3-projekt som användaren just importerat. UI:t väntar nu in workspace-initiering innan importen appliceras; Chromium-regressionen håller den första tomma valideringen öppen och släpper den först efter filvalet. Exakt-HEAD Linux/Chromium ska verifiera korrigeringen.

Den första exact-HEAD Linux-körningen på `74492102da23c1b1060340ad8bacf86b459526e2` (run `50061270376`, jobb `154332391726`, attempt 1 / `pull_request`) föll vid projektlisteassertionen efter reload. Bevarad `browser/launcher.log` visar att ingen andra `/api/projects/validate` eller `GET /api/projects` gjordes: testets route-interceptor fortsatte hålla tomma startupvalideringar efter den avsiktligt fördröjda första begäran. Felet reproducerades lokalt före korrigeringen. Interceptorn är nu engångsbegränsad och testet kräver att bara ett anrop hålls. Det lokala flödet passerade sedan projektlisteassertionen och nådde sin första verkliga native-körning, men stoppades före exekvering eftersom lokal `libINET.so` inte matchar det pinnade engine-artefaktet; detta är inte native-evidens. Den parade Static-körningen `50061270418` / jobb `154332393147` föll endast vid sin exakta native/Linux-gate efter Linux-felet; dess fristående browser-smoke-jobb `154332393859` passerade. Testharneskorrigeringen kräver nya exact-HEAD-workflows.

Separat Extended-dispatch `50061314057` (jobb `154332549610`, attempt 1 / `workflow_dispatch`, samma SHA) föll under history-retaining replay efter 45 godkända native-körningar och replayar. Stackspåret slutar i `sim/source_contracts.py::_strict_ir_equal` → `dataclasses.fields()` med CPython 3.13.5 `SystemError: ../Objects/tupleobject.c:911: bad argument to internal function`; cleanup- och restartprofiler kördes inte. Artefakt `17119768017` har GitHub-digest `sha256:6c19328408fc33173357e60175a103b57b5f710c0fdbca74415cff4caca01054`, och den nedladdade ZIP-filen omhashades lokalt till samma värde. Rotorsaken reproducerades med en bakgrundstråd som anropade `gc.get_objects()` medan huvudtråden byggde `tuple(fields(...))`: efter 5 226 iterationer och 128 GC-snapshots fick Python exakt samma `_PyTuple_Resize`-fel. Soak-samplern tog referenser till alla levande objekt medan replay-kompilatorn byggde tuplen. Diagnostiken är nu ändrad till icke-invasiva GC-generationräknare; objektcensuskolumnerna är uttryckligen null, medan RSS/FD/worker-, `smaps_rollup`-, tracemalloc- och retained-history-måtten behålls. En riktad regression förbjuder GC-census. Detta är en korrigering av testinstrumenteringen, inte av kompilator-/nativeproduktkoden; den nya Extended-körningen måste fortfarande slutföra history, cleanup och restart på exakt HEAD innan PASS kan hävdas.

IPv6/NDP ligger i P2. BGP, DNS, NAT/ACL, QoS, framtida INET-versioner, full vendor-fidelitet och Packet Tracer-paritet är inte P1-blockerare; okända och osupporterade kombinationer ska fortsatt avvisas fail-closed. Ruleset 29378914 ändras inte. Main-only releaseattestering är `NOT_RUN` utan legitim godkänd main-build. Ingen merge, Ready-markering, main-ändring eller automatisk fasövergång görs; efter teknisk grind krävs ägarens uttryckliga beslut om fasövergång.

## Historisk verifiering

SHA-bunden historik över tidigare P1-granskningar, CI/native-körningar, råartefakter och begränsningar finns samlad i [P1_INTEGRATED_ACCEPTANCE.md](P1_INTEGRATED_ACCEPTANCE.md). Den historiken gäller endast angivna revisioner. Live PR-checkarna och beskrivningen avgör status för aktuell HEAD.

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
