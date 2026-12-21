# Sim – arkitekturbeslut och accepterade gränser

*Ursprunglig arkitekturhistorik: 2026-12-05–2026-12-08. PR #3 är mergad.
Nuvarande produktkontrakt: endast NetworkDocument v3 används i publika och
interna inläsnings-, validerings-, EngineIR-, compiler- och runtime-vägar.
NetworkDocument v1/v2-kompatibilitet och automatisk migration stöds inte.
Se [CURRENT_PHASE.md](CURRENT_PHASE.md) för aktuell fas och PR #6 för
commit-bundna verifieringsresultat. Äldre ADR-noteringar nedan behålls som
historik där de inte har ersatts av detta v3-only-beslut.*

## Beslut och ansvar

| ADR | Beslut | Varför | Kontrakt |
|---|---|---|---|
| A1 | **En enda diskret händelsemotor**: OMNeT++ 6.4.0 + INET 4.7.0 | Ingen duplicerad protokollsimulator i Python/JS | Endast motorkörningen avgör verkliga protokollobservationer |
| A2 | **NetworkDocument v3 är den enda stödda domängrafen** | En versionerad uppsättning resurser, relationer och fakta med global identitet kan omfatta skilda protokollfamiljer | Publika och interna flöden accepterar endast v3; okända fakta får bevaras men aldrig köras. Framtida schemaövergång kräver separat ägarbeslut och verifiering |
| A3 | **NetworkDocument v1/v2-formaten är pensionerade** | Nuvarande produkt har en enda kanonisk modell och felaktiga format får inte migreras tyst | Projekt, compiler, EngineIR och runtime avvisar v1/v2; gamla råkällor bevaras endast som hashad historik och blir inte compiler-input |
| A4 | **Schema-validitet är inte motorförmåga** | Hindrar att UI visar ett dokument som simulatorstödd protokollfunktion | `/api/projects/validate` ger `engineCompilable` och `engineBlocker`; icke-bundna fakta ger aldrig verifieringsstatus |
| A5 | **Compiler/runner och verifierare har olika ansvar** | Negativa kontrolltester av bevisens sanningshalt | Oracle använder skalärer, inte enbart loggtext; verifieraren återspelar rådata och NED/INI |
| A6 | **ViewLayout är presentation** | Drag, zoom och auto-layout får inte ändra nätverksfakta | Endast `viewLayout` får innehålla koordinater |
| A7 | **Rå INET-overrides är explicit expertläge** | Förhindra tyst överskrivning när typad modell utvecklas | Typad IPv4 + expertkonfigurator-XML får inte ha dubbel auktoritet |
| A8 | **Import är opt-in, source-faithful och atomisk** | Undvika att kalkylblad formulerar eller fabricerar nätverk | Formler körs inte, länkar/inferenser skapas inte automatiskt, SHA och källcell sparas |
| A9 | **Körbevis är förstaklassobjekt** | Möjliggöra omprövning och ansvarsfull felsökning | Komplett råartefakt behålls lokalt tills användaren uttryckligen raderar ett färdigt arkiv |
| A10 | **UI:s dokumentrevision knyts till körningen** | Ett gammalt paketresultat får inte validera ny topologi | Körningen tar snapshot; senare mutation gör aktuell visning obekräftad |
| A11 | **Offlinepaket bygger endast appkällkod** | Ingen otillåten omskeppning av motorer | Licensgranskning av OMNeT++/INET före kommersiell distribution |
| A12 | **Referensscenario är inte ett körbevis** | Hindrar falskt godkända scenarier efter källkodsändringar | Katalogposten har typen `REFERENCE_SCENARIO`; aktuellt motorutfall och råverifierat bevis redovisas separat för exakt källrevision |
| A13 | **Preflight före köplacering** | Undviker meningslösa motorförsök och vilseledande status | Källkompilering och rubrikens module-ID-kontroll måste passera före run-ID |
| A14 | **Råevidens exporterbar, men inte signerad** | Oberoende insyn i testkörningen utan att förväxla integritet med autenticitet | Avslutade körningar kan hämtas som tar.gz; verifiera mot aktuell motor och commit, inga statiska katalog-pass |
| A15 | **Verifierad status binds till katalogens indata och rubric** | En reproducerad falsk positiv tillät egenmodifierade förväntningar efter omhashning | Arkivera källfilerna; verifiera originalhashar mot den committade scenario-/repairrubriken; egna assertions blir `CUSTOM_ASSERTIONS_PASSED` eller `CUSTOM_ASSERTIONS_FAILED`; båda statusarna replayas oberoende och kan inte bli katalogverifiering |
| A16 | **Råresultat omfattar skalärer, vektorer och index** | En `.sca` ensam kunde lämna paketaktivitet och saknade `.vec/.vci` okontrollerade | Kräv exakt ett validerat `.sca/.vec/.vci`-set; återspela vektorstruktur och index; positiv paketvektor krävs när rubriken påstår trafik |
| A17 | **Save publicerar endast återöppningsbara projektbytes** | Serialize och Load hade olika gränser och kunde lämna ett sparat projekt som Load avvisade | En namngiven 4 MiB-gräns och samma schema-/referensvaliderare gäller före och efter atomisk publicering; Save misslyckas om verifierande Load misslyckas |
| A18 | **Runnerns kontrollkanal är liten; manifestet är en fil** | Fulla scalarobservationer på stdout kunde överskrida appens runner-outputbudget | Versionerad kontrollpost innehåller bara körkatalog-ID, status, exitkod och manifesthash; manifestet skrivs atomiskt och öppnas via dirfd utan symlinkföljning |
| A19 | **Okänt STP-porttillstånd är inte forwarding** | Saknad portdata tolkades som aktiv länk och kunde ge ett påhittat loopfritt träd | Observatören skiljer känd forwarding, blockerat, icke-STP och okänt; loop-/trädskalärer publiceras endast för en komplett observerad forwarding-graf |
| A20 | **En typad, protokollneutral EngineIR** | Validering, kompilering och protokollbindning ska använda samma generella IR | v3-graf → `EngineIR` → versionbundna adaptrar → NED/INI; inga document-v1/v2-portar eller formatprojektioner finns i produktflödet |
| A21 | **UI och breddbevis är oberoende acceptansgrindar** | Typad källkompilering bevisar inte användbarhet eller korrekt protokollbeteende | YadiLab Legacy UI är produktens enda UI på `/`; import och Save/Open använder v3. Browser-E2E och native-beteende har separata bevis. PR #6 förblir Draft medan P1 är öppen |

## Beslut A22 – separerat protokollkontrakt och exekveringsprojektion

- Registrerings- och effektnamn ligger i `sim/protocol_contracts.py`; koden kontrollerar även inaktiva adaptrar och förkastar felaktiga callbacktyper, oregistrerade beroenden och cykler.
- Versionsbundna `inet_*_binding.py` äger all protokollspecifik sanning och returnerar endast styrd `EngineIR`.
- `sim/protocol_projection.py` är fri från import av specifika protokoll och ansvarar endast för isolering, indataäkthet, källorakel, effektägarskap och deterministisk sammansättning.
- `sim/binding_registry.py` är en tunn, bakåtkompatibel registreringsfasad. Befintliga produkt-, API- och testanrop behålls. Endast samma kanoniska NED/INI och faktiska motorkörning ger exekveringsstatus.
- Källproveniens, offlinepaket, testsuite och CI omfattar samtliga nya förstapartslager; inga moduler får undantas för att undvika verifiering.

Se `docs/PROTOCOL_ARCHITECTURE.md` för den bindande implementationsvägen.


## Beslut A25 – bounded rendering av stora källgrafer i v3-UI

- `webapp/v3.js` får inte skapa om alla rekordkort eller hela
  SVG-scenen när endast projekttitel, osparad flagga eller annan
  oförändrad presentation uppdateras.
- Source-only-fingeravtryck av varje objektlista och av
  källgraf+positioner avgör om kort respektive SVG behöver
  byggas om. In-place-ändringar måste identifieras.
- Listor med fler än 160 poster visar en första begränsad
  batch och erbjuder en explicit `Visa fler`-knapp, så
  dokument, editor och motor fortsätter omfatta alla fakta.
  Omritad SVG byggs som ett frikopplat DOM-fragment och
  publiceras i en enda operation.
- Riktigt Chromium-smoke verifierar att oförändrade DOM-noder
  bevaras efter titelredigering och att 175 autentiskt sparade
  källgrupper kan nås i lista och i grafen.
- Detta är ingen påstådd native nätverksbelastningsgrind.
  Betydligt större grafer behöver separat GPU-/DOM-profilering
  och eventuellt viewport-rendering utan att dölja källdata.

Se `docs/UI_RENDERING.md`.

## Beslut A24 – körningslivscykel och originalbevislagring som egna tjänstelager

`AppState` är nu en sammansättning av `RunLifecycleMixin`,
`RunEvidenceStoreMixin`, `RunObservationsMixin` och `ProjectStoreMixin`. Inga nya
nätverksmotorer eller andra dokumentmodeller har tillkommit.

- `sim/run_lifecycle.py` äger runjournal, atomisk persistens,
  återstart/avbrott, quota, processgruppägarskap, uppsägningssignal,
  låshantering och start-/avslutsstatus.
- `sim/run_evidence_store.py` äger avgränsad körningshistorik,
  explicit radering och autentiserat originalbevisarkiv med samma
  per-run-lås, normalfilskrav, fd-kontroller och storleksbegränsning.
- `sim/run_observations.py` äger verifierad läsning av SHA-bundna
  ICMP/ARP-, PCAP-, kernel-kabelhopp- och vektorobservationer
  under samma per-run-lås som arkivering/radering.
- `sim/app.py` skapar instanser, förbereder/kör enbart ordinarie
  OMNeT++/INET-motor och kontrollerar den lokala HTTP-transporten. Tidigare
  `AppState`-metodnamn behålls genom mixin-komposition.
- De tre fristående tjänstelagren får aldrig importera
  HTTP-handler, protokolladaptrar eller produktens andra motor.
- `tests/test_run_service_boundaries.py` kontrollerar
  metodägarskap, journal efter omstart, exakta arkiverade
  filbytes, explicit radering och att operationlås frigörs efter fel.

Se `docs/RUN_SERVICE_ARCHITECTURE.md` för kontrakt och säkerhetsgränser.

## Beslut A23 – separerad, strikt HTTP-produktdispatch

`sim/app.py` äger enbart lokal bindning, säkerhetskontroller,
CSP/CSRF, HTTP-svar, strömmade evidensarkiv och `AppState`.
`sim/app_routes.py` äger alla JSON-API:ers GET-/POST-kontrakt,
import och projektoperationer, källmigrering och start av vanliga
produktkörningar. Modulen kan inte importera HTTP-servern eller
förbigå transportens autentisering.

Varje dynamisk endpoint matchar en **hel URI-sökväg**; okända,
delvis matchade eller extra nästlade rutter ger 404 i stället för att
förväxlas med ett run-ID eller projekt-ID. JSON-valideringen är
oförändrat strikt och enbart `/api/health` är avsiktligt publik
i den lokala appen. Den hälsokontrollen rapporterar bara att API-processen
svarar; `/api/engine/verification` gör den separata, dyrare hashkontrollen av
de pinnade motorfilerna. `/api/auth/check` kontrollerar bara lokal åtkomst.
`POST /api/runs` låter `AppState.start_run` äga samma v3-/referensvalidering
för både HTTP och direkta produktanrop. `/api/runs/<id>/evidence` är fortfarande
en separat streamingväg som inte gör om råbevis till JSON.

Den kanoniska nätverksmotorn och evidensgrindarna ändras inte av
HTTP-omstruktureringen. Produkt- och HTTP-regressioner verifierar
samma källa, behörighet, CSRF, arkiverade bytes och felfall.

## Modulgränser (historisk PR #3-arkitektur; uppdaterad för v3-only-gränsen)

```text
NetworkDocument v3 (kanonisk graf)
  ├─ sim/domain.py + sim/semantic_v3.py    generisk schemavalidering
  ├─ sim/engine_ir.py                       typad fysisk IR och säkerhetsvalidering
  ├─ sim/binding_registry.py                källkontrollerat register för v3-fakta
  ├─ sim/protocol_contracts.py              protokollneutralt ägande, metadata och beroendegraf
  ├─ sim/protocol_projection.py             isolerad IR-sammansättning och effektverifiering
  ├─ sim/host_app_composition.py            deterministisk flerprotokollskomposition
  │     └─ sim/inet_*_binding.py            versionsbundna produktadaptrar
  └─ sim/compiler.py                        en NED/INI-renderare från EngineIR
         └─ tools/run_scenario.py           verklig OMNeT++/INET-körning och evidens

Save/Open/import → NetworkDocument v3      enda stödda dokumentkontrakt
Projektsave/load → sim/projects.py           v3-validering, atomisk persistens
HTTP/runner → sim/app.py                     autentisering, snapshot, run-status
Evidens → tools/verify_evidence.py           separat verifiering av råresultat
Webbredigering → YadiLab Legacy UI på `/`    v3-graf-CRUD/import/export
```

## Invarianter som måste behållas

1. Ett `device.id` är stabilt och får inte bytas vid redigering utan en explicit relationstransaktion.
2. Varje `interface.id` refererar en existerande enhet, unik giltig NED-gate och index. Alla deklarerade gates ska matchas.
3. En fysisk port får ingå i högst en kabel. Länkar skapas aldrig av position/layout.
4. VLAN-nummer är unika; accessport får inte samtidigt vara medlem i en annan access/trunk-VLAN. Trunk får förekomma i flera VLAN.
5. OSPF-interface tillhör rätt enhet och samma ID kan inte förekomma dubbelt i en instans.
6. Råa excelceller utanför rubrikens dokumenterade bredd får inte tyst tappas bort.
7. Saknat/duplicerat råskalärvärde är `NOT_OBSERVABLE`; logg-only kontroll och enbart EXIT=0 får aldrig ge `SCENARIO_VERIFIED`.
8. Vid en asynkron kollisionssituation får UI inte skriva över senare data med tidigare spar-/valideringssvar.
9. Import, Save/Open och kompilering får endast ändra källfält via explicita v3-kontrakt; gamla NetworkDocument-format avvisas och får inte tyst migreras.
10. En källcommit utan faktisk engine-evidens är en **source-/browser-verifierad implementation**, inte en bevisat fungerande protokollsimulator.

## Slutlig acceptans och blockers

- Referensmotor: 10/10-matrisen på `d602b14` nedan är historisk. Den fräscha
  post-dokumentations-HEAD-matrisens SHA, suite-index, råfiler och replay-resultat
  anges i PR #2:s verifieringsavsnitt; den avgör aktuella A2/A3.
- Typed IPv4/static routes: 8/8 engine cases passerade på den angivna rena SHA
  och adapterfelet med global configurator-name är rättat. Denna whitelist
  innebär inte typed VLAN, OSPF, `traffic`, service eller fault-stöd.
- Minnesorsak: OMNeT++ per-vector upfront-reservation är lokaliserad och
  generisk bufferpolicy passerade till 200 hosts; detta är en uppmätt
  resursbudget, inte obegränsad skalning.
- Fortsatta grindar: typed VLAN/OSPF/observers, Chrome i Google Chrome,
  oberoende annan-host replay, bred incidentträning, installations-/licens-
  granskning och full produktberedskap.
- Gate: behåll Draft medan dessa relevanta produkt-/evidensgrindar är öppna.

## Aktuell arkitekturbedömning

**`REFINE` — behåll OMNeT++/INET, den kanoniska NetworkDocument v3-grafen och versionsbundna adaptrar; fortsätt förfina adapter-/compilergränsen innan protokollbredd växer.** Typed IPv4/static routes har nu verkliga multi-interface och två-/trerouter-bevis, negativa kontrollfall samt en same-seed route repair. Den tidigare falska positiva evidensgränsen är redan riktat reparerad; ingen konkret evidens pekar på att motor eller repo behöver ersättas. Typed VLAN facts saknar INET-policy maps/tag-protocolmodell och OSPF facts saknar AS XML interface-profiler/timers/auth-observering; de fortsätter fail-closed. 10/10-referensstatus och PR #2-outputindex är historiska; PR #6:s live-checkar och `docs/CURRENT_PHASE.md` anger aktuell evidens och öppna gränser.


## ADR A20–A24: efter historisk R0-motormatriskontroll

A20. **Processer:** en gemensam processgruppslivscykel ansvarar för
SIGTERM→grace→SIGKILL på samtliga gruppmedlemmar, inte bara Python-leadern.

A21. **Fördröjda körsvar:** ett körresultat är ett bevis för ett immutable
kör-ID/dokumentsnapshot, inte för den senast renderade topologin.

A22. **Reparationssemantik:** skilj uttryckligt verifierat trafikutfall från
bevis på en avsedd kausal reparation; strukturella invarianter kan begränsa
vilka ändringar som är tillåtna men kan inte ensamma bevisa diagnos.

A23. **Adapterregistrering:** endast versionerade, explicit ägda faktatyper får
projekteras till verklig INET-konfiguration. En insamlad NED-deklaration eller
källkodskompilering innebär aldrig automatiskt motorstöd. IPv4/static route
är en första explicit adapter, motortester saknas för den nya vägen.

A24. **Minnesdiagnostik:** logga mätbar process-VMS/RSS och systemets
commit pressure på Linux; ändra inte RLIMIT_AS eller simuleringens semantik
innan rotorsaken till 100/200-värdsfelet verifierats.

## ADR A25–A27: uppföljning efter verkliga typed-v2- och skalprov

A25. **INET 4.7.0 node configurator-binding:** typed IPv4-adaptern äger både
  global `Ipv4NetworkConfigurator.config` och varje berörd nods
  `ipv4.configurator.networkConfiguratorModule`. INET:s default
  `"configurator"` är inte tillförlitligt när neutral dokumentbindning får
  ett annat NED-namn. Adaptern binder noden till det faktiska globala namnet
  och blockerar en konkurrerande override. Verkliga two-/three-router-prover
  plus faktisk konfigurator-dump verifierar detta.

A26. **Resultatbuffertbudget:** OMNeT++ vector output reserverar buffer per
  vector vid registrering; total `output-vectors-memory-limit` begränsar den
  per-vector upfront-reservationen inte. Engine runner äger därför både
  4 KiB-per-vector och 16 MiB-totalgränsen. Överskrivning från projektets INI
  blockeras vid körkompilering. Detta rättar en bevisad allokeringsorsak; det
  är inte en host-count workaround eller en ändrad processgräns.

A27. **Historiskt arkitekturbeslut (ersatt):** den äldre planen behöll
  NetworkDocument v2 och en intern v2→v1-projektion. Den projektionsvägen är
  borttagen; nuvarande och framtida utveckling går genom den kanoniska v3-grafen. VLAN facts täcker ännu inte INET 4.7.0:s
  `Ieee8021qLayer`/`VlanPolicyLayer` ingress/egress maps och tag protocol;
  OSPF facts täcker inte INET:s AS XML router-/interface-typer, timer-, cost-,
  auth- eller observationstillstånd. Båda förblir avvisade vid engine compile
  tills separata adapters äger dessa kontrakt och passerar motorprov.

[Blockerare och aktuell arbetsgräns](ARCHITECTURE_RENOVATION_POST_R0.md).


## Project-save concurrency: document revision and view revision (2026-12-08)

`save_project_layout` intentionally changes only `layoutRevision`, leaving the network document revision unchanged. Earlier `save_project` treated `baseLayoutRevision` as optional and accepted a stale `viewLayout` when `baseRevision` still matched, silently overwriting another tab's more recent positions. For existing projects with any recorded layout revision, `save_project` now **requires an exact integer `baseLayoutRevision`**, checked under the same per-project interprocess lock as `baseRevision`. Det historiska v1/v2-UI:t är avvecklat; den aktuella v3-webbläsaren skickar denna revision. Filer utan lagrad layoutrevision har fortfarande projektfilskompatibilitet med implicit layoutrevision 0; detta är inte stöd för gamla NetworkDocument-format. Stale eller förfalskade layoutrevisioner avvisas.

The server now owns the `viewLayout.layoutRevision` counter in full document saves: it preserves the previous revision when presentation content is unchanged, increments it on any view-only change, prevents rollback/forgery, and retains existing revision-zero storage bytes when unchanged. An omitted `viewLayout` is never interpreted as an implicit wipe; it preserves and revalidates the current layout against the proposed network document. An adversarial project-storage test reproduces the stale overwrite and covers missing/mismatched/bool guards, forged view revisions, preserved positions, and monotonic revision changes. This protects project integrity but is **not** OMNeT++/INET protocol evidence.


### New-project initial layout generation and browser smoke (2026-12-08)

A new project with nonempty `viewLayout.positions`/ELK route cache, a non-default zoom, pan or stored panel/lock states **already has a persisted presentation layout**. Its server-assigned `layoutRevision` must therefore be **1**, even when the network document is initially created; an entirely default empty layout may remain revision 0 for compatibility and exact file-size tests. The browser's real 100-host save/reload smoke explicitly requires revision ≥ 1 and exposed this initialization regression. The server ignores a client-supplied initial revision such as 999 rather than treating it as authoritative. A new test covers both the empty baseline and actual initialized presentation content.


### Historiskt: Classic v2-editor och persisterad layoutrevision (2026-12-08)

Detta beskriver det pensionerade Classic-UI:t och är inte aktuell produktfunktion. Browser-smoke på `66af68f3` passerade den initiala 100-host-/ELK-layoutgrinden men upptäckte ett senare HTTP **409** vid upprepad projektsparning efter typad v2-VLAN-CSV-import. Den klassiska klienten härledde `baseLayoutRevision` från `state.viewLayout.layoutRevision`; den lokala `state.viewLayout` kan emellertid återskapas av asynkron dokumentvalidering och hade inget fristående fält för senast serverbekräftade revision. Den klassiska editorn spårar nu `state.baseLayoutRevision` separat från lokala geometrier, uppdaterar den vid Open/Save, återställer den vid nya projekt och använder den i båda fälten av den versionerade Save-begäran. Vid samtidig lokal dragning efter ett Save-svar får osparade koordinater ligga kvar men den persistenta revisionsbasen avancerar. Browser-smoke kontrollerar nu den faktiska serverrevisionen mot klientens bas **före** importens andra Save och visar klient-/servervärden samt toast vid fel.

Korrigeringen är avsedd att åtgärda en verkligt observerad Save-konflikt utan att tillåta gamla flikar skriva över nyare data. Den får inte räknas som godkänd förrän exakt nya HEAD passerar browser-E2E och projektens källtester.


### Historisk rotorsak för classic-UI:s 409 efter typad CSV-import (2026-12-08)

Den föregående klientuppdateringen `ffc29211` gjorde den serverbekräftade `state.baseLayoutRevision` separat, men **den faktiska felkällan låg tidigare i `validateCandidate()`**. Funktionen skickade endast filtrerade `positions` och `zoom` till `/api/projects/validate`, vilket tyst tappade det redan sparade `viewLayout.layoutRevision`. Vid Open blev därför `checked.viewLayout.layoutRevision` frånvarande, och klientens sparade revisionsbas blev felaktigt 0 trots att `GET /api/projects/<id>` bevisligen hade layoutrevision 1. Det nya browser-testet gav exakt jämförelse: `baseLayoutRevision:0, viewRevision:null` mot lagrad `1`. Den starka servergrinden avvisade sedan korrekt en stale Save med HTTP 409.

`validateCandidate()` vidarebefordrar nu alltid en **befintlig** layoutrevision samtidigt som ogiltiga positioner kan filtreras. Projektöppning jämför det validerade resultatet med den faktiska sparade revisionen innan state ändras, och använder den **sparade** revisionen som concurrency-token. Avvikelse är ett explicit öppningsfel, inte en tyst nollställning. För helt nya osparade projekt uppfinns ingen layoutrevision. Den redan införda verkliga browser-regressionen med v2-CSV-import, oberoende server-GET och andra Save måste passera på nya HEAD innan detta kan anses godkänt.


## Cross-tab layout/source concurrency proof (2026-12-08)

The existing two-revision save protection is now checked by a **real browser adversarial sequence**: in the native v3 workbench an already opened project accumulates two unsaved source facts, while a second authenticated browser tab performs a legitimate layout-only update using `POST /api/projects/layout` (which must leave the network document revision unchanged). The first browser then attempts `POST /api/projects/save` with its stale presentation revision. The regression demands an **HTTP 409**, an explicit visible `Sparning avvisad:` error, both locally unsaved facts still present, the original persisted source document byte-structurally unchanged, and the peer's new position plus incremented layout generation on disk. A false success, stale overwrite, or loss of local edits is a hard browser-CI failure.

The companion backend guard also rejects a boolean `baseRevision=True` masquerading as integer revision 1. This closes a Python `bool == int` coercion hole in the optimistic-concurrency type contract. These are storage/UI correctness checks only: they do not prove any additional INET protocol or OSPF-recovery behavior.


## Befintlig projektsparning får inte byta NetworkDocument-identitet (2026-12-08)

`projectId` identifierar en lokal persistensfil, medan `document.id` är den versionsstyrda nätverkskällans rotidentitet. Tidigare kontrollerade `save_project` endast `baseRevision` och `baseLayoutRevision`: en inkommande, i övrigt giltig källgraf med ett **annat `document.id`** kunde ersätta den befintliga filens källdokument under samma `projectId`. Detta gör projektets källproveniens, importerade referenser och revisionshistorik opålitliga trots att CAS-värdena ser korrekta ut.

Vid **Save** av ett befintligt projekt jämför servern nu `document.id` med **det lagrade dokumentets `id` under samma projektlås** och avvisar en identitetsväxling med ett konfliktsvar: `project source identity changed; save as a new project`. Ett nytt eller importerat källdokument kan fortfarande **Save As** genom att utelämna `projectId`; det skapar en ny och separat projektfil, utan att radera den föregående. Versionsbyte av samma dokumentidentitet och vanlig ändring av dokumentinnehåll förblir tillåtna. Regressionstestet prövar manipulation med korrekta samtidighetsnycklar, kontrollerar att de tidigare filbyten förblir oförändrade, provar en separat Save As och kräver en lyckad normal Save av den ursprungliga källan. Inga nya motor- eller protokollanspråk görs.


## Idempotent presentation-only Save under optimistic concurrency (2026-12-08)

`save_project_layout` used to increase `layoutRevision` and rewrite the project file on **every request**, even if the submitted normalized positions/zoom/routes/pan/panel/locks were identical to the already saved layout. A duplicated Save therefore invalidated another browser's still-current version token without any actual presentation change, and needlessly modified the durable bytes and timestamp. The implementation now validates **both exact integer CAS guards first** under the same project transaction lock, normalizes the incoming layout against the current source, and compares all presentation fields **excluding only the server-owned `layoutRevision` token**. A genuine no-op returns the already saved record without replacing its file, changing `updatedAt`, or advancing either revision; a real layout change still increments only `layoutRevision`. An outdated or boolean CAS guard still fails even if the content would otherwise match. Regression tests cover default revision-zero projects, repeated normalized revision-one no-ops, exact on-disk byte stability, invalid/stale guards, a subsequent actual edit, and unchanged network revision. This is data-persistence correctness, not a new protocol capability.


### Regression korrigerad: legacy-revision 0 och HTTP-idempotens (2026-12-08)

Den första idempotenskorrigeringen i `d32711c5` gav två **verkliga** Static CI-fel: dels `KeyError('layoutRevision')` vid oförändrade projektbytes vars persistenta `viewLayout` **inte** innehåller en explicit revisionsnyckel (den är implicit 0; detta avser layoutrevision, inte NetworkDocument-version), dels ett äldre HTTP-test som fortfarande förväntade ökning till revision 1 vid helt tom oförändrad layout. Layout-only Save returnerar nu `saved['viewLayout'].get('layoutRevision', 0)` utan att skriva om äldre revisions-0-filer. HTTP-smoke kräver autentiserad och CSRF-skyddad no-op som returnerar revision 0 även efter en upprepad Save, **därefter** en faktisk positionsändring som höjer layoutrevisionen till 1; båda gamla/rubbade CAS-anropen måste då avvisas med HTTP 409. Den befintliga Python-regressionen kontrollerar att de faktiska filbyten förblir identiska. Den nya HEAD måste passera CI innan korrigeringen räknas som godkänd.
