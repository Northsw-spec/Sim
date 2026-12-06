# STYRDOKUMENT — GENOMFÖRANDE, KVALITET OCH BESLUT FÖR SIM

**Version:** 1.3
**Datum:** 2026-12-06
**Gäller för:** `Northsw-spec/Sim`, inklusive den pågående draft-implementationen i PR #2 på `review/architecture-renovation-2026-12-05`
**Status:** bindande arbets- och leveransstyrning; PR #1 är stängd utan merge. Ingen renoveringsgrind får antas godkänd utan relevant evidens på aktuell HEAD.

**Aktuell statusreferens:** Kodrevision `d602b14ad47c25a3053f469dc2def872a78b3f96` klarade en ren 10/10 motormatris och 148 källkodstester. Verkliga API-körningar vid 100/200 värdar misslyckades med `std::bad_alloc`; full kapacitet är inte godkänd. Fynden F01–F15, råevidensarkivet och blockerarna dokumenteras i [`docs/RENOVATION_STATUS_2026-12-05.md`](docs/RENOVATION_STATUS_2026-12-05.md) och [`docs/ENGINE_VERIFICATION_2026-12-05.md`](docs/ENGINE_VERIFICATION_2026-12-05.md). Fortsätt endast på PR #2-branchen; varje ny kod-/kontraktsändring kräver en ny rå motorverifiering på exakt HEAD.

## 1. AUKTORITET OCH BESLUTSORDNING

1. `MASTERPROMPT.md` är **överordnat produkt-, mål- och arkitekturkontrakt**. Detta styrdokument operationaliserar dess krav men får **aldrig** minska produktvisionen, begränsa INET-utrymmet till ett godtyckligt antal protokoll eller godkänna en hårdkodad demonstrationsapp som slutprodukt.
2. Användarens explicita nya beslut gäller framför äldre instruktioner. Vid konflikt mellan detta dokument och `MASTERPROMPT.md` ska utvecklingen stoppas på den berörda punkten, konflikten redovisas och det överordnade kontraktet följas tills ett uttryckligt nytt beslut finns.
3. Gamla Sim-/YadiLab-repositories, gamla PR:er, gamla promptar och äldre styrdokument är **inte arkitektoniska auktoriteter**. De får endast användas som tydligt identifierade, licenskontrollerade inspirations- eller referenskällor; ingen tidigare kod är implicit godkänd för migration.
4. Dokumentation, tester och diagram är inte bevis för levererad funktion. Endast faktisk kod, kontrollerad integration och rätt slags reproducerbara tester kan styrka respektive nivå.
5. Agenten ska vid osäkerhet formulera tekniska alternativ, evidensbrist och konsekvenser. Den får inte fylla luckor med hallucinerade INET-parametrar, påstådd licensrätt, falska kördata eller ogrundade löften.

**Permanenta, absoluta förbudet mot gissningar:** `MASTERPROMPT.md` §1.2 gäller utan undantag i varje arbetsuppgift, även om en agent bedömer en automatisk konstruktion som "sannolik", "rimlig", "smart" eller "praktisk". Ingen agent får skapa, föreslå som faktum, lägga till eller dölja saknade kablar, portar, portindex, kabeländpunkter, MAC-/IP-adresser, gateways, VLAN, routes, protokoll- eller andra nätverksinställningar. **INGA GISSNINGAR FÅR SKE.** Saknad/otydlig källa innebär `UNKNOWN`/`MISSING_SOURCE`/`CONFLICT` och blockering för den berörda konstruktionen. Ett uttryckligt användarbeslut eller en entydig källstyrkt transformation är inte en gissning, men måste journalföras och valideras. Automatisk layout får endast förändra presentationsgeometri för dokumenterade objekt.

## 2. UPPDRAG OCH SLUTMÅL — FÅR INTE KRYMPAS

Bygg en högkvalitativ, praktiskt användbar **lokal Linux-webbapplikation för nätverkssimulering i Google Chrome, Chromium och Mozilla Firefox**, utan VM-/firmwareemulering som normal drift, med **OMNeT++ och INET som enda nätverksexekveringsmotor**. Backend, projektfiler och motor körs lokalt; native desktoppaketering är inte ett krav för denna leverans. Ett centralt mål är mycket bred tillgång till verkligt installerade, kompatibla INET-modeller, inklusive protokollkombinationer och varierande topologier; långsiktig Packet Tracer-jämförelse ska mätas *funktion för funktion*.

**Bindande webbläsarpolicy (gäller även Codex Cloud):** Sim ska fungera i **Google Chrome, Chromium och Mozilla Firefox** på Linux. En gemensam lokal GUI-/E2E-grind är **PASS när ett (1) verkligt E2E-prov har godkänts i någon av de tre webbläsare som finns att köra i testmiljön**. Codex måste inventera tillgängliga webbläsare och välja en fungerande; saknas Google Chrome men Chromium eller Firefox finns ska testet **köras där**, inte hoppas över eller markeras `BLOCKED`. Chrome-exklusiva testskript/CI ska göras miljöanpassade på samma PR när de annars hindrar provet. Testad webbläsare/version och faktisk täckning ska redovisas. Ett enskilt PASS visar inte automatiskt kompatibilitet i de andra två; slutligt produktkrav är fortfarande stöd i samtliga tre. Saknas alla tre (eller fungerande automatiseringsmöjlighet efter rimlig felsökning), rapportera exakt `BLOCKED_ENVIRONMENT` med provade alternativ. DOM-/syntaxprov är inte ersättning för browser-E2E; browser-E2E är inte ersättning för verkliga motortester. Se `MASTERPROMPT.md` §1.1.

**Princip:** `funktion beskriven` ≠ `modul finns upstream` ≠ `kompilatorbindning finns` ≠ `riktig körning fungerar` ≠ `hela GUI-arbetsflödet fungerar`.

En prototyp ska bevisa att arkitekturen kan utökas till helt andra modellfamiljer, inte cementera en handfull typer eller ett fördefinierat nätverksfel. Inga centrala lager får anta vissa enhetsnamn, ett visst antal noder, en viss protokollfamilj, en särskild PingApp eller en fixerad topologigeometri.

## 3. ÄGANDE AV ANSVAR OCH ARTEFAKTER

| Artefakt | Auktoritet / uppgift | Får inte användas till |
|---|---|---|
| `MASTERPROMPT.md` | Överordnad vision, produktkrav, arkitekturella invarianta krav och grindar | Tillfällig sprintstatus eller otestade implementationspåståenden |
| `STYRDOKUMENT.md` | Arbetsmetod, beslut, evidenskrav, kvalitetsgrindar och leveransdisciplin | Konkurrerande eller förminskat produktmål |
| ADR i `docs/adr/` **vid verkliga beslut** | Motiverade arkitekturval med alternativ, risk och omprövningsvillkor | Tomma mallar eller beslut som redan tagits utan evidens |
| Versionsbunden kapabilitetsmatris **när G1 påbörjas** | Upstream-moduler, beroenden, stödnivåer och validerade exekveringsfall | Påhittade generella stödgarantier |
| Tester, körloggar och manifest | Verifiering på exakt käll-/motorversion | Marknadsföringspåståenden eller ersättning för rådata |
| PR-beskrivning och GitHub Issues | Enskild uppgiftsstatus, blockerare och granskbar historik | Parallell huvudstyrning, ändlösa öppna arbetsspår |

Håll antalet styrande dokument minimalt. Skapa inte fem olika filversioner av samma arkitekturplan. Vid beslut ska berörda aktiva dokument uppdateras i samma avgränsade PR utan att gamla motstridiga påståenden lämnas kvar.

## 4. ARKITEKTURINVARIANTER — SKA KONTROLLERAS I KOD

Detta är krav på varje färdig arkitekturgräns, inte instruktion att genast skapa tomma kataloger och klasser.

**4.1 Domän och presentationsgräns**

- `NetworkDocument` är neutral, versionerad, typad och koordinatfri. Nätverksfakta, källa/proveniens och användarens layout är separata ansvarsområden.
- Objektidentitet, ägande, interfacehierarki, relationsgraf, routinginstans, protokollinstans, application/traffic configuration och mediarelationer ska kunna representeras utan att vara bunden till en viss demonstrationsövning.
- Validering, import, AI, automatisk mappning, layout, migrering och kompilering får aldrig gissa eller skapa saknade kablar, portar, gränssnitt, IP-adresser, gateways, VLAN, routes, protokollinstanser eller nätverkstillstånd. Detta är ett **absolut och permanent förbud**, inte en justerbar heuristik. Ofullständig information ska synliggöras, inte tyst kompletteras. Dokument utan fullständigt INET-stöd ska fortfarande kunna sparas som tydligt märkt dokumentation med synlig begränsning.
- Schema och semantik utvecklas tillsammans med migrations- och bakåtkompatibilitetstester. Nya fält motiveras av verkliga fall, inte en lista med tomma framtidsord.

**4.2 Kapabilitetsupptäckt och bindningar**

- Inventera faktisk installerad INET-version och källkod: NED-moduler, parametrar, bibliotek, beroenden, stödda kombinationer, build flags, dokumentation och upstream-exempel.
- Katalogen ska täcka **hela den kompatibla installationen som upptäckts**, med `UNSUPPORTED`/`UNKNOWN`/`BLOCKED` där bindning inte finns. Den får inte filtrera bort moduler för att produkten ska se mer färdig ut.
- Modellbindningar och kompilatorregler är versionerade, testbara och granskningsbara. Ett protokolls särkonfiguration får finnas i dess avgränsade bindning, men inte som specialfall i en central GUI-/körcontroller.
- Ett avancerat NED/INI-läge kan öka användbarheten för experter men får aldrig ersätta säker, typad modellvalidering för vanliga arbetsflöden eller skapa falskt fullständighetsstöd.

**4.3 Kompilering och motor**

- En deterministisk, spårbar kompilering producerar NED/INI/tillgångar från validerade fakta och redovisar alla avvisade eller dokumentationsenbart bevarade anspråk.
- OMNeT++ äger simulerad tid, köer, protokolltillstånd och händelser. Inget JavaScript/Python får lokalt beräkna simulerade paket som ersättning.
- Körgränsen ska kunna utvecklas från säker batch till **verklig** interaktiv pause/step/inspect om en kontrollerad native bridge blir tekniskt verifierad; inga knappar får göra låtsasstegning genom att bara starta om en körning.
- Osupporterade kombinationer ska avvisas före eller vid motorexekvering med korrekt förklarat fel, aldrig genom att tyst ignorera krav.

**4.4 Observation och träning**

- Håll råa motorsignaler/loggar/resultat åtskilda från parserns tolkning och scenariots godkännande. Beviset ska kunna kontrolleras av en separat verifierare.
- Scenarier ska vara data-/kontraktsstyrda och kunna avse olika topologier och protokollfamiljer utan en universell specialfallsklass.
- Felinjektion får endast förändra explicit tillåten konfiguration eller stödd motorparameter och måste ge spårbar revision.
- Save/Open, rapport och export måste bevara korrelation mellan dokumentrevision, kompilerad modell, köridentitet, motoridentitet och råbevis.

## 5. KAPABILITETSMATRIS OCH SANNINGSNIVÅER

Använd statusnamnen från `MASTERPROMPT.md`: `DISCOVERED_UPSTREAM`, `BINDING_IMPLEMENTED`, `MODEL_COMPILES`, `ENGINE_TESTED`, `SCENARIO_VERIFIED`, `UI_TRAINING_VERIFIED` och de ärliga blockeringsstatusarna `UNSUPPORTED`, `INCOMPATIBLE`, `UNKNOWN`, `BLOCKED`.

För varje faktisk kapabilitet ska matrisen kunna spåra:

- Exakt INET-modul/NED-typ, version, källfil, parametrar och beroenden.
- Supported/configuration subset, kända begränsningar och inkompatibla kombinationer.
- Vilken adapter-/modellbindning och testrevision som gäller.
- Positivt/negativt/kausalt körfall, eventuella topologikombinationer och råbevisens identiteter.
- Om UI-, import-, persistens- och träningsflöden faktiskt har verifierats.

Att modulen finns, kan importeras eller kan byggas får aldrig ensam höja den till fungerande simulatorstöd. Det finns ingen automatisk omvandling från `ENGINE_TESTED` till `SCENARIO_VERIFIED`. Ange alltid skillnaden mellan upstream-funktion och produktens egen integration.

## 6. EVIDENS, TESTNING OCH OBEROENDE GRANSKNING

**Minsta testskikt:**

1. Struktur- och kontraktstester: schema, referenser, kapabilitet, unsupported-vägar och informationsbevarande.
2. Kompilatortester: NED/INI-semantik, determinism, faktisk möjlighet att ladda/skapa modellen, varierande identiteter och godtycklig giltig topologi inom deklarerat scope.
3. Verkliga OMNeT++/INET-prov: positivt och avsiktligt negativt beteende, observationer, routing/protokolltillstånd och en irrelevant kontrolländring när orsaksanspråk görs.
4. Evidens-/felvägstester: saknade/korrupta/duplicerade/trunkerade resultat, inkonsekventa räknare, fel version, fel SHA, stale revision, exitkod, timeout och dataförlust.
5. Verkliga Linux-browser-E2E i valfri tillgänglig Google Chrome, Chromium eller Mozilla Firefox: skapa eller importera, konfigurera, kör, observera, diagnostisera, spara, öppna och återköra med samma semantiska fakta. Ett (1) PASS i någon av de tre uppfyller den gemensamma lokala webbläsargrinden. Välj miljöns tillgängliga webbläsare och byt till Chromium/Firefox om Chrome saknas; logga den faktiskt testade webbläsaren. Blanda inte ihop PASS i en med verifierat stöd i alla tre.
6. Säkerhetsprov: fientlig filimport, filvägar, symlänkar, ZIP/XML, minnesgränser, processavbrott och kontroll av lokala API-/filoperationer.

**Obligatorisk negativ import- och konstruktionstestmatris:** G5 och varje ändring i import/automatisk mappning/layout/migrering/kompilering måste visa att saknade portändpunkter, saknade kablar, okänd gateway/VLAN, tvetydiga kolumner och motstridiga originalrader **inte** genererar eller antyder nya nätverksfakta. Kontrollera source SHA, blad/rad/cell, dokumentstatus `DOCUMENT_ONLY`/`BLOCKED`, oförändrad aktiv arbetsyta vid avslag, atomisk Apply och att endast bekräftade objekt läggs ut visuellt. Negativa kontroller ska underkänna gissning även när resultatet ser rimligt ut. Påstå inte att testmatrisen är implementerad innan relevant kod och CI har verifierats.

**Bevismanifest per verklig körning** bör minst ange: Sim commit och ren/oren status; versions- och byggidentitet för OMNeT++/INET; relevanta hashvärden och verifierad biblioteksladdning där möjligt; dokument-/modellhash; seed; körkommando; exitkod; resultat- och loggfiler; explicit förväntat och observerat utfall; verifierarens revision och resultat. Filer som inte kan inspekteras är inte oberoende bevis.

**Falsifieringskrav:** minst ett medvetet negativt prov ska underkännas av *rätt anledning*. En ping som fungerar under felaktig routing kan innebära att testscenariot inte isolerar orsaken. Kör om och undersök rotorsak; ändra inte testet till grönt utan teknisk motivering.

**Markera alltid testnivån:** statisk CI, simuleringskörning, scenarioacceptans och GUI-E2E är separata. En grön GitHub-check får inte kallas full INET-verifiering om inga verkliga INET-processer har körts på exakt relevant revision.

## 7. ARKITEKTURGRINDAR FÖRE SKALNING

Följ etapperna **G0–G6 i `MASTERPROMPT.md`**. Grinden efter en fas är ett faktiskt beslut på evidens, inte en godkänd dokumentrubrik.

| Grind | Vad som ska vara visat innan vidare expansion | Underkänn när |
|---|---|---|
| G0 | Tydlig vision, fullbreddsmål, versions-/licensantaganden, första hotmodell, verifierbar acceptans | Den avsedda produkten åter reduceras till få enheter/protokoll |
| G1 | Reell kompatibel OMNeT++/INET-miljö, upstream-referensfall, råresultat, exakt identitet | Motor saknas, används med fel version eller resultat fabriceras |
| G2 | Neutral modell, deterministisk kompilering, två olika verkliga topologier, fail-closed | Samma demonstration är hårdkodad i kärnan eller källfakta ignoreras |
| G3 | Fyra väsentligt olika **verkliga** modell-/protokollkategorier enligt `MASTERPROMPT.md` §6 | En ny kategori kräver parallell motor eller ändring av kärnans tids-/identitetslogik |
| G4 | Lokal Linux-app för Chrome/Chromium/Firefox, flera verkliga scenarier, inspektörer, Save/Open, ett godkänt E2E i valfri tillgänglig stödd webbläsare | GUI visar syntetiska effekter som verkligt motorutfall |
| G5 | Källtrogen CSV/XLSX/ODS-import utan koordinatkrav, uttrycklig källspårning, obligatoriska negativa gissningsprov enligt §6, konflikter, atomisk Apply och verklig E2E | **Omedelbart FAIL** om någon saknad kabel, port, portindex, IP, gateway, VLAN, route eller annan nätverksinställning gissas, dold default fyller en källa, en icke verifierad fysisk länk framställs som komplett, källvärden tappas eller importen ändrar aktivt projekt halvvägs |
| G6 | Bredd, interoperabilitet, belastning, livscykel och avancerad runtime med mätbar effekt | Påstått stöd överstiger verifierad kapabilitet |

**G3 är den centrala antidoten mot förra misstaget:** en enkel pingkedja godkänner **inte** framtidsarkitekturen. Arkitektur ska testas även mot switching/VLAN/STP, dynamisk routing och en ytterligare annorlunda INET-familj enligt masterpromptens exakta villkor. Om en vald INET-modul inte finns eller inte stöder tänkt funktion ska det upptäckas och redovisas, inte ersättas med en egenskriven låtsasmodell.

Ingen ska lova allmän Packet Tracer-paritet efter G3. G3 bevisar ett urval av arkitekturens utbyggbarhet, inte färdig funktionsbredd.

## 8. GITHUB, CODEX OCH EN PR ÅT GÅNGEN

**Första uppladdningen av `MASTERPROMPT.md` och detta styrdokument i ett faktiskt tomt repository får göras som grundläggande bootstrap.** Därefter gäller normal PR-styrning.

1. Innan varje ny uppgift: hämta aktuell `origin/main`, inventera alla öppna PR:er (även draft/branchberoenden), kontrollera konflikter, required checks och tidigare arbetsstatus.
2. Endast **en aktiv Codex-implementations-PR** åt gången utan användarens explicita undantag. Fortsätt en befintlig PR för samma uppgift; skapa aldrig dubbla eller staplade PR:er som standard.
3. En PR ska ha ett enda konkret vertikalt mål med begränsad diff, negativt testfall, tydliga beroenden, verifieringsnivå och relevanta säkerhetskontroller.
4. En PR får inte kallas levererad förrän den är integrerad i skyddad `main` och den uppdaterade `main` har granskats. Skapad branch, öppnad PR och grön statisk CI är inte leverans.
5. Merga inte med röd eller saknad required check. Ändra inte branch protection, forcera inte referenser och hoppa inte över granskning. Agenten får inte beskriva egen review som oberoende extern granskning.
6. En PR som lämnas öppen måste innehålla exakt blockerare, nästa åtgärd, ägare/beslutsbehov och testad HEAD. Vid nästa uppdrag kontrolleras gamla PR:er före nya features. **Stäng inte automatiskt en PR på grund av ålder**, men lämna inte tysta backloggar; avveckla obsoleta spår individuellt med bevarad historik och motivering.
7. Inga massraderingar, destruktiva ändringar, force-push, ändrade skyddsregler eller merges utan relevant mandat. Ett stängt utvecklingsspår är inte en raderad historik.
8. Ingen passiv väntan på Actions, täta poll-loopar, onödiga ombyggnader av OMNeT++/INET eller kostsam CI för rena textändringar. Saknas relevant testmiljö: rapportera `BLOCKED` och fortsätt endast med produktivt arbete som inte förfalskar verifieringen. **För GUI-E2E måste samtliga tillgängliga alternativ Chrome/Chromium/Firefox kontrolleras innan browsermiljön får kallas blockerad; avsaknad av Chrome ensam är inte ett stoppvillkor.**

## 9. KODKVALITET, GRANSKNINGSREGLER OCH STOPPVILLKOR

- **Ingen huvudcontroller som känner alla protokoll.** Den får orkestrera men inte innehålla protokollspecifika specialfall för varje ny INET-typ.
- **Ingen växande skuggsimulator.** All protokolltillståndslogik hör till OMNeT++/INET eller direkt modellerad upstream-bunden komponent, inte lokala heuristiska GUI-resultat.
- **Inga dekorativa abstraktioner.** Komponentgränser ska härledas ur verkliga användningsfall, inte från ett stort diagram över framtida klasser.
- **Inga otestade kompatibilitetslöften.** Stöd måste vara versionsbundet, negativt testat och observerat.
- **Inga handskrivna bevis.** Råresultat och verifiering ska kunna återskapas eller granskas; tyst interpolation, syntetiska paketantal eller raderade fel är förbjudna.
- **Ingen oavsiktlig dataförlust.** Save/Open, import, uppgraderingar, kraschåterhämtning och körarkiv ska ha negativtestad integritet.
- **Absolut gissningsförbud.** Stoppa berörd funktion och underkänn PR/grind om någon automatisk eller AI-baserad nätverkskonstruktion uppfinner, antar eller fyller i saknade kablar, portar eller nätverksinställningar. Ingen bekvämlighetsfallback tillåts. Se `MASTERPROMPT.md` §1.2.
- **Ingen licensgissning.** Rättigheter för OMNeT++, INET och andra komponenter utreds mot exakt version och tänkt användning före distribution.
- **Inga ogrundade betyg.** Skilj källkodsgående granskning, faktisk exekvering, verkliga INET-prov och produktacceptans; betygsätt inte oprövad funktion som verifierad.

**STOPPA fortsatt expansion** när en kritisk arkitekturgrind misslyckas, en allvarlig dataintegritetsrisk är påvisad, ett falskt motorbevis upptäcks, eller en ny protokollfamilj kräver dubblerad motor/tidsmodell. Gör då en adversariell analys: rotorsak, små korrigeringar kontra riktad ombyggnad kontra ny grund, mätbar konsekvens och minst ett verkligt falsifierande prov. Ingen får försvara en arkitektur för att mycket kod redan skrivits.

## 10. UPPDRAGSFORMAT OCH SLUTRAPPORT FÖR VARJE FAS

**Vid uppdragsstart:** fastställ exakt repo/branch/SHA, kontrollera öppna PR:er, avgränsa förmågan som ska bevisas, ange acceptans, risker och vilken del av installerad OMNeT++/INET som krävs.

**Under arbete:** håll ändringar små, dokumentera reproducerade defekter före reparation, skriv positiva och negativa tester och redovisa när rätt testmiljö saknas. Överdriv inte omfattningen av källkodsläsning eller tester.

**Vid avslut:** rapportera i kompakt ordning: exakt commit och kodändringar; testkommandon och resultat; vilka prov som var verklig motor kontra statiska/mocks; råbevis och deras platser; avvikelser och blockerare; PR-/merge-status; nästa **enda** prioriterade steg. Använd slutstatus `MERGED`, `OPEN/BLOCKED`, `CLOSED_UNMERGED` eller `REVIEW_ONLY` med tydlig mening.

**Minst en gång före en ny större fas:** presentera användaren ett tydligt **FORTSÄTT / OMFORMA / ERSÄTT GRUNDEN**-beslut baserat på faktiska arkitekturprov. Det ska inte bygga på agentens egen tidigare försäkran.

## 11. AKTUELL ARBETSORDNING — FORTSÄTT PR #2 UTAN LAPPVERK

### 11.1 Känt läge

Källkodsrevisionen `17f88724c69010b2e41ec1f13e0975bf8e2279ae` och `codex/network-simulator-foundation` beskriver det historiska PR #1-grundarbetet. PR #1 är stängd utan merge. Den aktiva konsoliderade draft-implementationen är PR #2 på `review/architecture-renovation-2026-12-05`, riktad mot `main`. Repositoryt är inte tomt. De ursprungliga G0–G1-instruktionerna nedan är därför **historisk initial ordning**, inte uppdrag att börja om eller koda en ny pingprototyp.

Den aktuella, enda detaljerade åtgärdsplanen är [`docs/ARCHITECTURE_RENOVATION_PLAN_2026-12-05.md`](docs/ARCHITECTURE_RENOVATION_PLAN_2026-12-05.md). Planen dokumenterar A01–A20 och R0–R8, godkännandekriterier och falsifierande prov. Den ersätter inte `MASTERPROMPT.md` utan styr *hur* dess mål nu återupptas.

### 11.2 Prioriterad ordning

1. **R0 — Oberoende körbevis:** exakt HEAD, äkta OMNeT++/INET, råfiler, käll-/library-hash, verifierbar CI och negativa fail-closed-prov.
2. **R1 — Kritisk persistens/drift:** samtidiga saves, run-kö, processgrupper, cancel/timeout, återstart, kvoter och skyddad evidens.
3. **R2 — Historisk milstolpe: NetworkDocument v2:** interface, IPv4, routes, VLAN, OSPF och explicit v1-migration. **Inte längre kanonisk arkitektur.** Aktuellt designbeslut är v3-graf med typad `EngineIR` och v1/v2 endast i kompatibilitetsgräns; se `docs/ARCHITECTURE_DECISIONS.md`.
4. **R3 — Verkliga versionsbundna modellbindningar:** kompatibla gate/parametrar, avsedd INET-modulprojektion, separat supported/discovered.
5. **R4 — Observations- och orakelkedja:** protokolltillstånd, kausala ändringar, irrelevant kontroll och verifiering av råbevis.
6. **R5 — Professionell elevfelsökning:** elevens egen ändrade arbetsyta, före/efter, hypotes, rubric och rapport.
7. **R6 — Full koordinatfri dokumentimport:** typade enheter/interface/IP/VLAN/routes, ValueMaps, konflikter, stale-safe Apply.
8. **R7 — Legacy-trogen UI:** verkliga interaktiva portar, typade inspektörer, miljöanpassad E2E i Chrome/Chromium/Firefox (ett PASS räcker för lokala grinden) och skärmbildsjämförelser.
9. **R8 — Bredd och färdigställande:** fler standardbaserade INET-protokoll, minst 20 genuint motorverifierade övningar, installation, licens och skalning.

Planen tillåter en sammanhängande Codex-körning med flera interna delmoment, men ingen grind får certifieras utan motsvarande test. **Stoppa protokollbredd och marknadsföringspåståenden vid röd R0–R4.** Det är inte tillåtet att lägga fler INI-specialfall i en controller som substitut för R2–R3.

### 11.3 Granskningsregler medan PR #2 är öppen

- PR #2 stannar som **draft** tills huvudblockerare och oberoende motorbevis är hanterade; detta styrdokument ger **inte** merge-mandat.
- Ingen ny konkurrerande implementations-PR så länge PR #2 är aktiv, utan uttryckligt användarbeslut.
- Varje ändring beskriver rotorsak, test som misslyckades före fix, typad lösning, negativ kontroll, arkitektureffekt och mätbar utkomst.
- En separat engine-teststatus ska alltid anges. Enhetstester och syntaxkontroller är endast `STATIC_ONLY`.
- Verifierade scenarier ska knytas till aktuell dokumentrevision och faktisk körning. Historisk katalogstatus ersätter inte elevens bevis.
- Undvik massrefaktorering, dekorativa klasser, dubbla v1/v2-kompilatorer, ett specialgränssnitt per protokoll och otestade "allt-INET-stöds"-påståenden.
- Efter varje grind: kontrollera ny PR-HEAD, testa på exakt SHA och rapportera `PASS/FAIL/BLOCKED`. Inget passivt CI-väntande.
- `main` förblir oförändrad tills uttrycklig merge och post-merge-kontroll, samt faktiska required checks enligt repo-konfiguration.

### 11.4 Aktuell avgränsning efter R0/R1-inkrementet

På kodrevision `d602b14` återanvändes den befintliga `--no-build`-motorn; ren 10/10-matris, 148 tester, Chromium-smoke och verkliga API-körningar finns redovisade i statusrapporten. R0-resultatet är positivt för dessa tio referensfall. R1 är inte fullständigt godkänd: extern replay saknas, 100/200-värdsproven gav `std::bad_alloc`, och större UI-/persistenslast är inte täckt. Fortsätt R0/R1-blockerare på samma PR #2-branch; återuppta R2 endast när stoppvillkoren är uppfyllda. Ny kod eller kontraktsändring kräver en ny testad HEAD och rå motorverifiering.

### 11.5 Historik

Första uppdraget i det tomma repositoryt var G0–G1 och upstream-motorverifiering. PR #1:s historiska R0–R1-evidens finns i den lokala workspace-historiken, inte i GitHub. Den ersätter inte en ny körning av PR #2:s aktuella HEAD; varje verifieringsrapport måste ange exakt testad commit och var råfilerna kan hämtas.

---

**Permanent säkerhets- och sanningsgräns:** Inga nätverksfakta får gissas, vare sig av programmet, AI, importlogik eller Codex. Endast användarens nya uttryckliga beslut kan ompröva detta förbud.

**Överordnad regel:** `MASTERPROMPT.md` definierar den fullständiga produkten. Detta dokument och den refererade åtgärdsplanen förhindrar att fler funktioner byggs på fel datamodell, falsk evidens eller växande specialfall.
