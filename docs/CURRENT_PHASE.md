# Sim – CURRENT PHASE / auktoritativt arbetsläge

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


## Aktuell status 2026-12-15 — produktintegrerad IPv4-idempotens verifierad på exakt HEAD

**Verifierad produktkodrevision:** `cc6d7720c14a6e908b722f5133eb1a75d0ace0cf`, `feature/p1-integrated-acceptance`; PR #6 riktas mot `main@15f470e85670546fb59a8fb57d0e173a073410f1`. PR #6 är fortfarande Draft och omömergead.

- **Fas:** `P1-INTEGRATED-ACCEPTANCE` `IN_PROGRESS`; arkitekturgrind §6.1 `PARTIAL`.
- **Produktmotor:** INET 4.7.0 `libINET.so` med OSPF-, IPv4-routingtabell- och IPv4-konfiguratorfixar; SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`, 221,040,064 byte. Sexdelat, hashpinnat motorarkiv: SHA-256 `caf2461099ea4d635221ab91a55e66b35cc5d62a0fdf57c119811567439d061b`, 233,607,808 byte. Återställning i Linux CI verifierade 35,438 filträdsobjekt.
- **Static CI — PASS**, run [49490305815](https://github.com/Northsw-spec/Sim/actions/runs/49490305815), attempt 1: 1,160 Python-tester och separat stödd Chromium UI-smoke. Browserartefakt [16855357319](https://github.com/Northsw-spec/Sim/actions/runs/49490305815/artifacts/16855357319), 228,946 byte, `sha256:b2429313948ad9ecb4651cca49aa87fcca9e09a64ceaf8491b9252393d9d2df7`.
- **Linuxpaketering — PASS**, run [49490305823](https://github.com/Northsw-spec/Sim/actions/runs/49490305823), attempt 1: faktisk extraherad distribution startade med pinnad motor, körde native och oberoende replay och verifierade paketerad v3-arbetsyta i Chromium. Apparkiv [16856011482](https://github.com/Northsw-spec/Sim/actions/runs/49490305823/artifacts/16856011482), 241,423,536 byte, `sha256:1bcab7a6c6e53423879115e4a444de15c310a655529867f66f2d8a59646dd1a2`; motor-/bevisartefakt [16856235385](https://github.com/Northsw-spec/Sim/actions/runs/49490305823/artifacts/16856235385), 1,212,313 byte, `sha256:f4be773c821930db4e62d80d344f60bf03ea0dc69d6e8a313ed944b053855ff0`.
- **Pinned native OMNeT++/INET — PASS**, run [49490305863](https://github.com/Northsw-spec/Sim/actions/runs/49490305863), attempt 1; samtliga 99 native-/replayfall godkända. Motoridentitet: OMNeT++ 6.4.0, INET 4.7.0, produktbibliotekshash `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`. Råarkiv [16855193470](https://github.com/Northsw-spec/Sim/actions/runs/49490305863/artifacts/16855193470), 51,043,591 byte, `sha256:902be3464eb475d0a2a41d168fc088b2f8badc60a4d6baf9f83874b290df6eee`.
- **IPv4-idempotens och OSPF-återhämtning — PASS inom prövade profiler:** native-stegen 32, 34 och 39 passerade. Råresultatet säger `wholeSignalIpv4Idempotence: VERIFIED`, `productIpv4ConnectedRouteIdempotence: VERIFIED` och `productIpv4ConfiguratorIdempotence: VERIFIED`; OSPF-assertioner och oberoende replay passerade. Inga onödiga connected-route `+R/-R`-operationer vid same-state-signaler; opåverkade connected-route-removals 0 och same-state multicast add/remove 0/0. Nätmask-, carrier-, admin-, metrik- och tie-priority-förändringar prövades. Femton manipulerade eller felkopplade evidensmutationer avvisades.
- **Bounded native soak — PASS, inte Extended A/B/D:** 30 batch, 15 live, 10 grupper/20 samtidiga native runs och 300 simulerade sekunder i långscenariot; 76 run records, 45 lyckade replay, 224 assertioner och 173 resursprov. Vid slutsamplingen fanns noll aktiva workers eller native processgrupper. RSS gick från 35,364,864 till 63,930,368 byte, high-water 63,971,328 byte; ingen idle-serie eller tracemalloc-mätning fanns i denna bounded-profil. Detta visar inte minnesplatå eller frånvaro av läcka.
- **Extended A/B/D — NOT_RUN:** PR-körningens Extended-jobb är `skipped`. Manuell dispatch blockerades eftersom `native-soak.yml` inte är tillgängligt/aktiverat från default-branchen; GitHub svarade 404. Samma-branchen får inte ändras via `main` eller merge för att möjliggöra dispatch.
- **Main-releaseattestering — NOT_RUN:** OIDC/Sigstore-jobbet hoppades korrekt över i PR-körningen och får bara köras efter godkänd main-build. Inget `main`-pushförsök gjordes.
- **Ruleset 29378914 — PARTIAL/öppen administrativ grind:** rulesetet kräver två Static CI-kontexter, inte separata native- och Linuxkontexter. Rekommenderad tilläggskonfiguration finns nedan; rulesetet ändrades inte.
- **Öppna P1-grindar:** G5-DOC och full G5-SIM-importkedja/beteendeoracle, generell §6.1-adapter-/protokollbredd, Extended A/B/D, längre minnesstabilitet, ruleset-enforcement och legitim main-attestering. Ingen statusförbättring hävdas utanför observerade profiler. Ingen fasövergång eller merge.


- **Uppdaterad** 2026-12-15
- **Historisk verifierad utgångsrevision (inte aktuell HEAD)** På `2eb8030eb31a5534025a029ad42444fae849a104` passerade [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/49261404672), [Linuxpaketering](https://github.com/Northsw-spec/Sim/actions/runs/49261404553) och [pinned native](https://github.com/Northsw-spec/Sim/actions/runs/49261404482) på försök 1. Extended och main-attestering hoppades över i PR-körningarna. Resultaten gäller utgångsrevisionen. [PR Checks](https://github.com/Northsw-spec/Sim/pull/6/checks) anger resultaten för aktuell HEAD.
- **Gäller** `Northsw-spec/Sim`
- **Senast verifierade integrerade baslinje** `main` @ `15f470e85670546fb59a8fb57d0e173a073410f1`, squash-merge av [PR #5](https://github.com/Northsw-spec/Sim/pull/5). Den tidigare tillfälliga branchen är borttagen.
- **Senast avslutade fas:** `P0-CI-GOVERNANCE` — **DONE**.
- **Aktiv produktfas** `P1-INTEGRATED-ACCEPTANCE` — **IN_PROGRESS**.
- **Aktiv PR** [Draft #6](https://github.com/Northsw-spec/Sim/pull/6), `feature/p1-integrated-acceptance` → `main`.
- **Beslutat användningsomfång 2026-12-13** **gratis och icke-kommersiell Sim**. Kommersiell licens, kommersiell distribution och yrkesmässig användning är utanför utvecklingsplanen och **inte P1-blockerare**. Befintliga OMNeT++/INET-licensnotiser, motsvarande källkod och relevanta villkor vid eventuell spridning ska alltjämt respekteras; avgränsningen är inget undantag från villkoren.
- **Historisk P1-acceptansbaslinje (ersatt av verifierad `ec907c0` ovan):** `c14295fa52bab435e2ab03a288df43ec308c8cce` hade [Static CI PASS](https://github.com/Northsw-spec/Sim/actions/runs/49174309120), [Linux PASS](https://github.com/Northsw-spec/Sim/actions/runs/49174309252), [native PASS](https://github.com/Northsw-spec/Sim/actions/runs/49174309135) och [Extended PASS](https://github.com/Northsw-spec/Sim/actions/runs/49174317510). Dess tidigare kompletterande mätvärden nedan är historiska och kan inte användas som bevis för ny HEAD.
- **Basens CI** [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/49019636790), [Linux-bygge](https://github.com/Northsw-spec/Sim/actions/runs/49019636546) och [pinned OMNeT++/INET](https://github.com/Northsw-spec/Sim/actions/runs/49019637065) exekverade och passerade på bas-SHA:n.
- **Historiska öppna grindar per 2026-12-14** Hela §6.1 var **PARTIAL**. IPv4-statusen i denna historiska rad ersätts av den fokuserade produktpaketerade verifieringen i aktuell status ovan; fulla exact-head CI- och native-matrisgrindar återstår. G5-SIM-beteendeoraklet och OSPF:s same-state-mottagning har avgränsad native-evidens. G5-DOC och G5-SIM bedöms separat. Extended A/B/D på `c14295f`: A 120 batch, 60 live, 30 grupper/60 native, 600 simulerade sekunder, 251 run-ID:n och 162 replay; B replayade/raderade 30/30 och lämnade noll historik/evidens; D återtog gammal körning som `INTERRUPTED` och godkände en ny native-körning. RSS ökade i A från 37,26 till 169,68 MiB efter arbetslasten och i D från 36,63 till 96,19 MiB; B rensade körningshistorik/evidens men slut-RSS var 65,50 MiB mot 36,79 MiB vid start. Idlefönstren var cirka 60 s. Minnesläcka varken bevisad eller utesluten. [Körning och råartefakter](https://github.com/Northsw-spec/Sim/actions/runs/49174317510). HTTP BrokenPipe var förväntat testavbrott plus sekundär skrivbugg; den nya native-loggen saknar disconnect-traceback efter fixen. Inga nya importprofiler eller ValueMaps byggdes.
- **Senast fullt verifierade produktkod-head före omfattningsbeslutet** `500302a9f58ec335a76882e976df3636bb6a5e8a`: [Static CI 49040654866](https://github.com/Northsw-spec/Sim/actions/runs/49040654866) **PASS** (1 172 Python-tester och Chromium), [Linux-bygge 49040654832](https://github.com/Northsw-spec/Sim/actions/runs/49040654832) **PASS** med paketerat Chromium/native och [pinned OMNeT++/INET 49040654765](https://github.com/Northsw-spec/Sim/actions/runs/49040654765) **PASS**. Basens 97 obligatoriska nativefall förblir 90 beteendeassertade + 7 konstruktionstestade; två särskilda beteendeassertade EthernetHub-positiv/negativfall tillkom utanför basens 97. [Råbevis](https://github.com/Northsw-spec/Sim/actions/runs/49040654765/artifacts/16645476231) 30 879 718 byte, retention 2027-01-11 UTC. Senare enbart dokumentära commitar på PR-head är inte nya motorbevis och ska inte redovisas som sådana.
- **Historisk kod- och teststatus** På `c14295f` passerade alla 1 193 Python-tester, produktscope/source-audits och browser smoke. Adaptervalidering körs i deterministisk registreringsordning; samma NED/INI/EngineIR skapas oavsett ordning, tvärfamiljs-ID:n samexisterar, dubbletter/native-aliaser och registerkonflikter avvisas. HTTP-frånkopplingstesterna avvisar sekundärt felsvar utan att dölja diskfel. Exakta testloggar finns i [Static CI 49174309120](https://github.com/Northsw-spec/Sim/actions/runs/49174309120).
- **Liveinspektion** På `87f1808a302bac40b965d6d3ebfe6e38dcc73b08` passerade lokal HTTP-inspektion av PPP/Ethernet, statisk IPv4-routing, kabelbrott vid 0,5 s och paketerad Chromium 156 med replay. Se [kontrakt och gränser](P1_INTEGRATED_ACCEPTANCE.md#interaktiv-motorstyrning). Slutlig HEAD kräver egna CI-resultat.
- **Soak-underlag** Den historiska lokala körningen på `ca518fcd8a652e94e998b02fc482a98d8b0d8d04` innehöll 30 batchruns, 15 live-sessioner, 10 samtidighetsgrupper/20 samtidiga runs, 300 simulerade sekunder, 76 unika run-ID:n och 45 replay-verifierade lyckade runs; 214 resursprov under 276,307 s. RSS ökade ca 24,0 MB och peakade på 53,5 MB; detta bevisar inte en minnesplatå. Den rapporten hör till sin egen commit och ersätter inte extended-evidens på aktuell PR-head. Se [native soak-protokollet](../tests/NATIVE_SOAK.md) samt PR #6 för aktuell commitbunden rårapport och CI-status.
- **Historisk §6.1-interfacekontroll (helheten alltjämt PARTIAL)** på produktkod-head `c14295fa52bab435e2ab03a288df43ec308c8cce`. Generisk compiler-validering dispatchar till versionerade adapterdeklarationer; WLAN-kännedomen ligger hos adaptern. Testad andra logisk familj valideras utan kärnändring. Samma identitet inom familj och native-interface-aliaser avvisas, oberoende familjeindex är tillåtna, tomma bindningar/resolverfel och registerkonflikter fallerar stängt. Exakt-head-resultat och aktuell PR-head finns i [Draft PR #6](https://github.com/Northsw-spec/Sim/pull/6).
- **IPv4-ruttidempotens — historisk status 2026-12-14:** då var produktmotorn fortfarande `f8f85c0` och korrigeringen endast en isolerad kandidat. Den statusen ersätts av produktintegrerings- och fokuserade restored-package-resultat i dokumentets aktuella status överst. Det historiska negativa resultatet och de äldre 64 route removals/64 additions gäller endast den äldre binären.
- **G5-arbete i Draft #6** Den explicit mappade IPv4-profilen har nu två förhandsdefinierade ICMP-fall som körs från sparade och återöppnade CSV/XLSX/ODS-projekt. Lokal paketerad verklig Chromium/INET och oberoende replay gav fem av fem assertioner per fall. Portlös dokumentation har riktade prov för avbruten Apply och lagringsfel. PR-beskrivningen anger exakt verifierad revision och separata G5-resultat. Hela §6.1 är **PARTIAL**. P1 förblir **IN_PROGRESS**.

- **OSPF same-state — historisk observation 2026-12-14:** den dåvarande binären omsatte IPv4-rutter vid de injicerade signalerna. Den uppdaterade produktbinären och testgränserna finns i [native-provet](../tests/OSPF_CARRIER.md); statusen för hela P1 är fortfarande **PARTIAL**.

> **Läs detta dokument FÖRST i varje ny konversation eller agentkörning.** Verifiera därefter live-tillstånd i GitHub (standardbranch, HEAD, öppna PR, check runs, branch protection). Detta dokument är en *versionshanterad plan och senast dokumenterad status*, inte en ersättning för API-observationer. Om GitHub avviker: redovisa skillnaden, uppdatera denna fil i den enda aktiva PR:n och låt aldrig en gammal fasrad övertrumfa verkligheten. Planen gäller från 2026-12-12 och ersätter äldre PR #3-instruktioner om fortsatt arbete i den numera raderade branchen. Produkt-/säkerhetskraven i `MASTERPROMPT.md` och `STYRDOKUMENT.md` består.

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
- **Kvarvarande grindar:** produktintegrerad IPv4-ruttidempotens är PARTIAL;
  kandidatbiblioteket ändrar inte levererade `libINET.so`. Ruleset 29378914
  saknar separata obligatoriska native- och Linuxkontexter och förblir en öppen
  administrativ grind. PR-attestering körs inte; legitim post-merge `main`
  körning krävs. P1 är IN_PROGRESS och §6.1 PARTIAL.
- **NEXT_ACTION vid nytt arbete:** läs aktuell branch HEAD och senaste
  workflow-attempts live, uppdatera endast Draft PR #6 och verifiera varje ny
  commit på exakt SHA. Ingen fasövergång, ny branch/PR eller merge.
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
| `P1-INTEGRATED-ACCEPTANCE` | **IN_PROGRESS** | Appomfattande verifiering av v3-UI, import/migrering/Save/Open, verkliga OMNeT++/INET-scenarier, evidens, Linux-paketering och negativa säkerhets-/livscykelprov | Alla tillämpliga jobb passerar på exakt slutlig PR-head; A–D och importkedjan har råreplay; adapter-/runtime-begränsningar redovisas; icke-kommersiell scope är fastställd. P1 förblir öppet tills resterande partial/blockers har beslutats och ägaren uttryckligen godkänner exit. |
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
