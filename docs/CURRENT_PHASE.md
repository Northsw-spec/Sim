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

## Adversarial audit — baseline and current corrections

**Baseline immediately before this audit:** fbf557f52fff0ca0377ee814901c6e8dea1bfa70. Its exact-HEAD workflows were Static CI **FAIL** ([49511254777](https://github.com/Northsw-spec/Sim/actions/runs/49511254777)) on the README permanent-branch wording assertion; the packaged browser job passed. Linux packaging **PASS** ([49511254946](https://github.com/Northsw-spec/Sim/actions/runs/49511254946)); pinned OMNeT++ 6.4.0 / INET 4.7.0 **PASS** ([49511254794](https://github.com/Northsw-spec/Sim/actions/runs/49511254794)). The native raw archive was artifact 16865251693, SHA-256 127c57f52f852d8b780be9adcb58b1e20aa726e19c21ff1515bd3ce8d5bf49aa. These results predate the code below and do not verify it.

This audit revision corrects the governance wording, rejects NED unit-family mismatches while preserving exact-unit literals for other pinned dimensions, hashes nested manifest.json files, archives original probe source and typed transform receipts for independent candidate rederivation, prevents stale import responses from reviving a replaced source, rejects ambiguous duplicate documentation profiles, removes the unsupported sourceIdentity mapping option, and records workbook cell provenance for every imported documentation table.

Final status for this revision is determined only by checks attached to the live [Draft PR #6](https://github.com/Northsw-spec/Sim/pull/6/checks). P1 stays IN_PROGRESS; §6.1 stays PARTIAL. No phase transition, merge, or change to main.


## Aktuell fas och senast dokumenterade evidens

Aktuell HEAD och senaste workflow-attempts hämtas från [live PR-checkar](https://github.com/Northsw-spec/Sim/pull/6/checks), inte från en statisk SHA i detta dokument. Alla nedanstående körningsresultat är revisionsbundna historiska observationer. Den senaste verifierade utgångsrevisionen före denna sanering var `7c220da5b7ebe44d130616e0362e6c3f92ca5ab3`: [Static](https://github.com/Northsw-spec/Sim/actions/runs/49505099636), [Linux](https://github.com/Northsw-spec/Sim/actions/runs/49505099452) och [native](https://github.com/Northsw-spec/Sim/actions/runs/49505099410) har bekräftad success-status. Det är inte ett PASS för senare commits.

### Produktintegrerad IPv4-idempotens – verifieringssnapshot fca6c5d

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
