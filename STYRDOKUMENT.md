# STYRDOKUMENT — GENOMFÖRANDE, KVALITET OCH BESLUT FÖR SIM

**Version:** 1.0  
**Datum:** 2026-12-05  
**Gäller för:** det nystartade, tomma repositoryt `Northsw-spec/Sim`  
**Status:** bindande arbets- och leveransstyrning; dokumentet innebär **inte** att någon funktion är implementerad.

## 1. AUKTORITET OCH BESLUTSORDNING

1. `MASTERPROMPT.md` är **överordnat produkt-, mål- och arkitekturkontrakt**. Detta styrdokument operationaliserar dess krav men får **aldrig** minska produktvisionen, begränsa INET-utrymmet till ett godtyckligt antal protokoll eller godkänna en hårdkodad demonstrationsapp som slutprodukt.
2. Användarens explicita nya beslut gäller framför äldre instruktioner. Vid konflikt mellan detta dokument och `MASTERPROMPT.md` ska utvecklingen stoppas på den berörda punkten, konflikten redovisas och det överordnade kontraktet följas tills ett uttryckligt nytt beslut finns.
3. Gamla Sim-/YadiLab-repositories, gamla PR:er, gamla promptar och äldre styrdokument är **inte arkitektoniska auktoriteter**. De får endast användas som tydligt identifierade, licenskontrollerade inspirations- eller referenskällor; ingen tidigare kod är implicit godkänd för migration.
4. Dokumentation, tester och diagram är inte bevis för levererad funktion. Endast faktisk kod, kontrollerad integration och rätt slags reproducerbara tester kan styrka respektive nivå.
5. Agenten ska vid osäkerhet formulera tekniska alternativ, evidensbrist och konsekvenser. Den får inte fylla luckor med hallucinerade INET-parametrar, påstådd licensrätt, falska kördata eller ogrundade löften.

## 2. UPPDRAG OCH SLUTMÅL — FÅR INTE KRYMPAS

Bygg en högkvalitativ, praktiskt användbar **lokal Linux-webbapplikation för nätverkssimulering i Google Chrome**, utan VM-/firmwareemulering som normal drift, med **OMNeT++ och INET som enda nätverksexekveringsmotor**. Backend, projektfiler och motor körs lokalt; native desktoppaketering är inte ett krav för denna leverans. Ett centralt mål är mycket bred tillgång till verkligt installerade, kompatibla INET-modeller, inklusive protokollkombinationer och varierande topologier; långsiktig Packet Tracer-jämförelse ska mätas *funktion för funktion*.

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
- Validering får aldrig skapa saknade kablar, IP-adresser, VLAN, routes, protokollinstanser eller nätverkstillstånd. Dokument utan exekverbart INET-stöd ska fortfarande kunna sparas som dokumentation med synlig begränsning.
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
5. Verkliga Linux-browser-E2E i Google Chrome: skapa eller importera, konfigurera, kör, observera, diagnostisera, spara, öppna och återköra med samma semantiska fakta. Chromium är kompletterande och får inte rapporteras som Google Chrome.
6. Säkerhetsprov: fientlig filimport, filvägar, symlänkar, ZIP/XML, minnesgränser, processavbrott och kontroll av lokala API-/filoperationer.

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
| G4 | Lokal Chrome-app på Linux, flera verkliga scenarier, inspektörer, Save/Open, end-to-end-verifiering | GUI visar syntetiska effekter som verkligt motorutfall |
| G5 | Källtrogen CSV/XLSX/ODS-import utan koordinatkrav, konflikter, atomisk Apply, verklig e2e | Saker gissas fram, källvärden tappas eller importen ändrar aktivt projekt halvvägs |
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
8. Ingen passiv väntan på Actions, täta poll-loopar, onödiga ombyggnader av OMNeT++/INET eller kostsam CI för rena textändringar. Saknas relevant testmiljö: rapportera `BLOCKED` och fortsätt endast med produktivt arbete som inte förfalskar verifieringen.

## 9. KODKVALITET, GRANSKNINGSREGLER OCH STOPPVILLKOR

- **Ingen huvudcontroller som känner alla protokoll.** Den får orkestrera men inte innehålla protokollspecifika specialfall för varje ny INET-typ.
- **Ingen växande skuggsimulator.** All protokolltillståndslogik hör till OMNeT++/INET eller direkt modellerad upstream-bunden komponent, inte lokala heuristiska GUI-resultat.
- **Inga dekorativa abstraktioner.** Komponentgränser ska härledas ur verkliga användningsfall, inte från ett stort diagram över framtida klasser.
- **Inga otestade kompatibilitetslöften.** Stöd måste vara versionsbundet, negativt testat och observerat.
- **Inga handskrivna bevis.** Råresultat och verifiering ska kunna återskapas eller granskas; tyst interpolation, syntetiska paketantal eller raderade fel är förbjudna.
- **Ingen oavsiktlig dataförlust.** Save/Open, import, uppgraderingar, kraschåterhämtning och körarkiv ska ha negativtestad integritet.
- **Ingen licensgissning.** Rättigheter för OMNeT++, INET och andra komponenter utreds mot exakt version och tänkt användning före distribution.
- **Inga ogrundade betyg.** Skilj källkodsgående granskning, faktisk exekvering, verkliga INET-prov och produktacceptans; betygsätt inte oprövad funktion som verifierad.

**STOPPA fortsatt expansion** när en kritisk arkitekturgrind misslyckas, en allvarlig dataintegritetsrisk är påvisad, ett falskt motorbevis upptäcks, eller en ny protokollfamilj kräver dubblerad motor/tidsmodell. Gör då en adversariell analys: rotorsak, små korrigeringar kontra riktad ombyggnad kontra ny grund, mätbar konsekvens och minst ett verkligt falsifierande prov. Ingen får försvara en arkitektur för att mycket kod redan skrivits.

## 10. UPPDRAGSFORMAT OCH SLUTRAPPORT FÖR VARJE FAS

**Vid uppdragsstart:** fastställ exakt repo/branch/SHA, kontrollera öppna PR:er, avgränsa förmågan som ska bevisas, ange acceptans, risker och vilken del av installerad OMNeT++/INET som krävs.

**Under arbete:** håll ändringar små, dokumentera reproducerade defekter före reparation, skriv positiva och negativa tester och redovisa när rätt testmiljö saknas. Överdriv inte omfattningen av källkodsläsning eller tester.

**Vid avslut:** rapportera i kompakt ordning: exakt commit och kodändringar; testkommandon och resultat; vilka prov som var verklig motor kontra statiska/mocks; råbevis och deras platser; avvikelser och blockerare; PR-/merge-status; nästa **enda** prioriterade steg. Använd slutstatus `MERGED`, `OPEN/BLOCKED`, `CLOSED_UNMERGED` eller `REVIEW_ONLY` med tydlig mening.

**Minst en gång före en ny större fas:** presentera användaren ett tydligt **FORTSÄTT / OMFORMA / ERSÄTT GRUNDEN**-beslut baserat på faktiska arkitekturprov. Det ska inte bygga på agentens egen tidigare försäkran.

## 11. VAD DET FÖRSTA CODEX-UPPDRAGET SKA VARA

**Börja i G0–G1 — inte med en treenhetsapp.** Efter att detta styrpaket finns i `main` ska Codex:

1. verifiera att mål, licenser, versioner och kapabilitetskrav i `MASTERPROMPT.md` är möjliga att testa,
2. inspektera faktisk installerad OMNeT++/INET-källa och skapa en reproducerbar, versionsbunden inventering av upptäckta kapabiliteter,
3. köra riktiga upstream-referensfall med råa loggar/skalärer/vektorer och dokumenterad käll-/motoridentitet,
4. dokumentera de viktigaste arkitekturalternativen och hur G2–G3 kan falsifiera dem,
5. avsluta med ett tydligt `PASS`, `FAIL` eller `BLOCKED_ENVIRONMENT` för G1 utan att hävda att en egen nätverkssimulator redan är byggd.

**Förbjudet första steg:** att skapa ett GUI med tre hårdkodade enheter och därefter kalla integrationsarkitekturen färdig.

---

**Överordnad regel:** `MASTERPROMPT.md` definierar **vad** produkten ska bli; `STYRDOKUMENT.md` definierar **hur vi säkert bevisar att vi bygger rätt produkt**. De ska inte reducera eller motsäga varandra.
