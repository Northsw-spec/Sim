# STYRDOKUMENT — GENOMFÖRANDE, KVALITET OCH BESLUT FÖR SIM

> **Aktuell statusuppdatering den 2026-12-19.** PR #6 mergades till `main@ba3560b40fe81958831dad29b1c3b9c134641ba5` efter villkorat ägarbeslut och godkända exact-head-kontroller. P1 är fortsatt `IN_PROGRESS` och P3 `NOT_STARTED`. PR #7 är enda öppna Draft-PR:n. På produktkod-HEAD `9b338b5c816a3fd7b8d254c13a9ef34803533087` passerade [Static CI 50526550817](https://github.com/Northsw-spec/Sim/actions/runs/50526550817), [Linuxpaketering 50526550825](https://github.com/Northsw-spec/Sim/actions/runs/50526550825) och [pinned OMNeT++/INET 50526550805](https://github.com/Northsw-spec/Sim/actions/runs/50526550805). Native-provet omfattade den begränsade OSPFv3-profilen och statisk IPv4 UDP NAT @1 med positivt map-fall, matchad no-map-kontroll samt oberoende PCAP-replay. NAT-profilen styrker inte TCP, stateful NAT, PAT, ACL, flera maps eller generell RFC-konformitet. NAT-profilen styrker inte TCP, stateful NAT, PAT, ACL, flera maps eller generell RFC-konformitet. Main-only-attesteringen var **SKIPPED**, inte PASS, på PR-event. Denna dokumentuppdatering ändrar inte produktkod; aktuell exact-head-status ska verifieras via [PR #7:s live-checkar](https://github.com/Northsw-spec/Sim/pull/7/checks). PR:n förblir Draft och merge eller fasändring kräver uttryckligt ägarbeslut. Se [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md).
>
> **Pågående ACL-arbete i PR #7.** En avgränsad IPv4 UDP egress ACL @1 har implementerats med en INET 4.7.0 IPsec-policyhook. Den kräver native-prov för discard, bypass och kontroll utan policy samt oberoende PCAP-replay. Stöd gäller endast den exakta revision som passerar native-grinden och övriga obligatoriska kontroller. Se [profilen](docs/TYPED_IPV4_ACL_BINDING.md) och [live-checkarna](https://github.com/Northsw-spec/Sim/pull/7/checks). P1 och PR:ns Draft-status är oförändrade.

>


> **Historiskt ägarbeslut 2026-12-18, genomfört inom PR #6**
> IPv6/NDP, RA/SLAAC och avgränsad DHCPv6 genomfördes inom PR #6. P1 förblir pågående och inga fas- eller skyddsändringar följer automatiskt.
> Den avgränsade IPv6-profilen omfattar Ethernet-StandardHost och Router, explicita /64-adresser, statiska unicast-rutter, NDP och ICMPv6 Echo. En separat RA/SLAAC-profil omfattar en direkt router–värd-länk med annonserat /64-prefix. DHCPv6 omfattar separata direkta profiler för link-local DNS-information och IA_NA med DAD, T1-förnyelse, T2-rebind och adressutgång i en avgränsad cykel. Relä, prefixdelegering, återförsök och dynamisk IPv6-routning ingår inte. Native-evidens gäller endast verifierad revision.
> Verifieringen av dessa profiler krävde NS/NA, ekopaket, faktisk vidarebefordran, råpaket och en negativ kontroll på samma SHA. Resultat gäller endast respektive verifierad revision.
>
> **Historiskt fortsättningsbeslut 2026-12-18, genomfört inom PR #6:** Den avgränsade DNS A/UDP-adaptern är implementerad i befintliga PR #6 och positivt A-svar samt NXDOMAIN har passerat native-körning och oberoende PCAP-replay på produktkod-HEAD `173399b5f8180d6ea9fbd9334d3d119021bca356`. Kontrollerna finns i [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/50401118093), [Linuxpaketering](https://github.com/Northsw-spec/Sim/actions/runs/50401117970) och [pinned OMNeT++/INET](https://github.com/Northsw-spec/Sim/actions/runs/50401117988). Profilen avser en direkt Ethernet-/24-länk. Ingen generell DNS- eller RFC-konformitet påstås.
>
> **Historiskt fortsättningsbeslut 2026-12-19, genomfört inom PR #6:** Den versionsbundna eBGPv4-adaptern är avgränsad till två direktanslutna routrar på Ethernet-/30, ett explicit anslutet IPv4-prefix per router och typade AS-, router-ID- och timerfakta. Riktad native-verifiering av OPEN/UPDATE, paketen före/under/efter peer-länkavbrott, route withdrawal/recovery samt oberoende replay av INET:s routingtabell passerade på produktkod-HEAD `5c5e3db618b7737751cbde7b38a0d62ba9df9d7f`. INET 4.7.0 hämtar IPv4 OPEN-identifieraren från lokal TCP-interfaceadress, så typat `routerId` måste matcha den. En efterföljande fail-closed-kontroll kräver olika `connectRetryTime` mellan peers och har en riktad negativ regression. Den senare exact-head-statusen finns i PR #6:s historik. Resultaten gäller enbart sina angivna SHA. Detta styrker endast den namngivna profilen, inte iBGP, policyfilter, multipath, redistribution, alternativ failoverväg, IPv6/MP-BGP eller generell RFC-konformitet. P1 och fasstatus ändras inte genom detta beslut. Beslutet godkände inte merge. Senare villkorat ägarbeslut redovisas i aktuell status.
> Detta ändrar inte P1/P2-fasstatus, branchskydd eller mergevillkor.

> **Verifieringspolicy 2026-12-18**
> Långvariga Soak-profiler och deras CI-grindar är avvecklade.
> Använd avgränsade produkt-, säkerhets- och återhämtningsprov.
> Kontrollera verklig motor och oberoende replay för berörda funktioner.
>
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
> Detta beskrev arbetsläget för PR #6 före merge. PR #6 är nu mergad efter godkända exact-head-grindar. P1 är fortsatt IN_PROGRESS och §6.1 PARTIAL för egenskaper som ännu inte styrks.
>
> **Statusreferens.** Läs [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md) och kontrollera aktuell live PR-status på GitHub för revision, motorstatus och öppna grindar. NetworkDocument v1/v2-saneringen och produktintegreringen av IPv4-idempotens är genomförda enligt den senaste dokumenterade produktbaslinjen. Beskriv endast profiler vars respektive revision är verifierad. P1 förblir `IN_PROGRESS` och §6.1 `PARTIAL`. Historisk evidens finns i P1-dokumentationen och PR-historiken.

**Version:** 1.17
**Datum:** 2026-12-19
**Gäller för:** `Northsw-spec/Sim`; PR #3 integrerad i `main` 2026-12-12, tidigare feature-branch borttagen.
**Status:** bindande arbets- och leveransstyrning. **Läs alltid [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md) först** för faktisk arbetsfas, aktuell PR, öppna grindar och nästa åtgärd; bekräfta sedan GitHub live. Äldre PR-instruktioner är historiska.

**Bindande omfattningsbeslut 2026-12-13:** Sim är en **gratis, icke-kommersiell** produkt. Arbeten om kommersiell licensiering, kommersiell distribution och yrkesmässig användning ingår inte i produktplanen och får inte läggas tillbaka som P1-blockerare utan nytt uttryckligt användarbeslut. Befintliga licensnotiser, motsvarande källkod och komponentvillkor ska fortsatt respekteras vid eventuell spridning; omfattningsbeslutet är inte en befrielse från tillämpliga villkor.

**Aktuell status** `P0-CI-GOVERNANCE` är **DONE**. [PR #4](https://github.com/Northsw-spec/Sim/pull/4) mergades och Static CI, Linux-bygge samt riktig pinned OMNeT++/INET-matris passerade på exakt `main` `a52bed225581fbc9bc2712317bcf1b1961e5aba5`. Branchskyddet är aktivt via [ruleset 29378914](https://github.com/Northsw-spec/Sim/rules/29378914). Produktfasen `P1-INTEGRATED-ACCEPTANCE` är fortsatt **IN_PROGRESS** efter att [PR #6](https://github.com/Northsw-spec/Sim/pull/6) mergades. [PR #7](https://github.com/Northsw-spec/Sim/pull/7) är den aktiva Draft-uppföljningen. Dess huvud-SHA och kontroller finns i [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md). [PR #5](https://github.com/Northsw-spec/Sim/pull/5) är mergad och övergångsbranchen är borttagen. Merge och fasavslut kräver ägarens uttryckliga godkännande. Slutliga SHA-/CI-/regeldetaljer finns i [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md).

## Historisk renoveringsplan – produktarkitektur och kodkvalitet

**Ägarens prioritering 2026-12-17, genomförd inom PR #6.** Den breda renoveringen och acceptansarbetet genomfördes i PR #6, som nu är mergad. Denna historiska plan ger ingen grund för att återuppta samma breda arbete utan ny uppgift. Den aktuella PR #7-uppföljningen innehåller releaseattesteringsfixen och den avgränsade OSPFv3-adaptern. Verifieringsstatus finns i [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md). Följ alltid den permanenta en-branch-policyn. Merge och fasövergång kräver uttryckligt ägarbeslut.

**Historisk resultatredovisning för PR #6 från 2026-12-18 och 2026-12-19.** DNS A/UDP är native-verifierad med positivt A-svar, NXDOMAIN och oberoende PCAP-replay på produktkod-HEAD `173399b5f8180d6ea9fbd9334d3d119021bca356`. Den begränsade eBGPv4-profilen är native-verifierad på `5c5e3db618b7737751cbde7b38a0d62ba9df9d7f` med OPEN/UPDATE, route withdrawal/recovery, ICMP-fasprober och oberoende routingtabell-replay. Kvarvarande begränsningar finns i denna fil och `docs/PROTOCOL_ARCHITECTURE.md`. P1 förblir IN_PROGRESS. Detta godkänner inte merge eller fasövergång.

### Mål och utgångsläge

Målet är en enklare, korrekt och underhållbar produkt med tydligt ägarskap, verkliga funktioner och spårbara bevis. Färre rader är ett möjligt resultat. Radantal är inget acceptanskriterium.

Vid källträdet `aca4d0c` räknades 22 970 rader i sim/, 8 219 i webapp/, 12 276 i tools/ och 32 370 i tests/. Mätningen omfattade spårade filer med ändelserna py, js, ts, css, html, cc, cpp, h och hpp. Den inkluderar tomrader, kommentarer, HTML och eventuell tredjepartskod i dessa kataloger. Dokumentation, binärer och övriga kataloger ingår inte. Cirka 43 500 rader avser här sim/, webapp/ och tools/ tillsammans. Verktyg ska särredovisas från levererad produktkod. Upprepa mätningen på aktuell HEAD och skilj egen kod från levererad tredjepart innan förändringar bedöms.

Utgångspunkten är riktad renovering. V3, EngineIR och den enda OMNeT++/INET-motorn behålls så länge en genomgång av verkliga fel inte visar att en större förändring behövs. Native-root-ägarskap och compile-manifest har redan rapporterats korrigerade. Verifiera dem på aktuell kod innan de ändras. Den rapporterade statusen är en ledtråd som måste kontrolleras.

### Konkreta granskningspunkter

Följande är kontrollpunkter från den tidigare granskningen. Flera har enligt senare kodändringar redan fått korrigeringar. Verifiera dem på aktuell HEAD och registrera utfallet innan ytterligare ändringar görs.

| Område | Kontroll och acceptans |
|---|---|
| Scenarier och reparation | Reproducera det tidigare API-svaret 400 och kontrollera att samtliga fem berörda v3-reparationspolicyer kan väljas och behandlas genom rätt UI/API-kontrakt. Kontrollera även avslag för fel policy och oförändrad källdokumentation. |
| ODS och XLSX | Prova stora upprepningar och sammanlagd expansionsbudget i ODS. Prova XLSX-formler med saknat eller tomt cachevärde. Verifiera att formeln identifieras och aldrig exekveras eller tyst behandlas som en vanlig cell. |
| XML | Prova DTD och entiteter i både UTF-8 och UTF-16. Kontrollera att parsern stoppar dem innan expansion och att vanliga dokument fortsatt fungerar. |
| Källproveniens | Prova ignorerad eller manipulerad bytekod, ändrade källor och felaktig paketidentitet. Verifiera att körning och replay inte godkänner obunden kod. |
| Health | Mät upprepade health-anrop med kall och varm cache. Undersök vilka stora motorfiler som hashas och när. Bevara integritetskontroller vid exekvering när onödigt arbete tas bort. |
| Ansvar och storlek | Vid mätbaslinjen omfattade sim/app.py cirka 1 200 rader och webapp/legacy/sim-import.js cirka 1 180. Följ deras faktiska anrop och skilj ansvar som ändras av olika skäl. Filstorlek ensam visar inget fel. |

### Arbetsregler

- Börja med produktens verkliga körvägar. Följ källa, validering, adapter, kompilering, körning, observation, replay och UI. För varje fel anges fil och symbol, reproduktion, konsekvens, rotorsak och regressionstest.
- Klassificera fynd som bekräftat, motbevisat, redan åtgärdat eller ännu oklart. Ange allvar och berörda beroenden. Prioritera dataförlust, säkerhetsbrister och falska beteendebevis före struktur och läsbarhet.
- Bevara beslutad funktionalitet, versionsbundna kontrakt, användardata och det enda publika v3-gränssnittet. Ändra gränser stegvis med tester. Undvik parallella produktvägar och tillfälliga adaptrar som blir permanenta.
- Lägg ansvar där det hör hemma. Inför ingen ny klass, tjänst eller modul utan ett konkret ansvar. Flytta inte komplexitet till ett nytt stort hjälplager. Ta bort oanvänd kod först när anrop, paketering och kompatibilitet kontrollerats.
- Hitta aldrig på kablar, portar, adresser, routes eller andra nätverksfakta. Visa saknad eller motstridig källa och blockera berörd exekvering. Layout ändrar bara presentation.
- Förändra inte testernas förväntningar för att dölja produktfel. Skilj produktfel, testfel och miljöfel genom reproduktion. Ingen påhittad native-evidens.

### Steg 1 – Inventera och fastställ prioritering

1. Kontrollera PR, branch, exakt SHA och ren arbetskopia. Identifiera nya commits sedan mätbaslinjen. Samordna med pågående arbete så att inga ändringar skrivs över.
2. Kartlägg beroenden och anrop mellan domän, import, UI, adapter, runner, lagring och verifiering. Lista stora filer och funktioner, duplicerade regler, importcykler och oanvända vägar. Särredovisa testkod, verktyg och tredjepart.
3. Granska tidigare rapporterade problem på nytt. Kontrollera scenarioreparation och UI/API-policyer, ODS-expansion och XLSX-formler, XML med UTF-16 och DTD, bytekod och källproveniens samt kostnaden för health-kontroller. Kör riktade reproduktioner där de är relevanta. Skriv inte upp historiska fel som öppna utan ny kontroll.
4. Redovisa varje fynd med prioritet och åtgärdsordning. Knyt det till en verklig användarväg och ett test. Sätt ett mätbart utgångsläge för kodstorlek, testtid, beroenden och observerade resursproblem där mätning är möjlig.

Godkänt när varje prioriterat fynd har belägg eller uttrycklig osäkerhet och arbetet kan genomföras i avgränsade ändringar.

### Steg 2 – Täta säkerhets- och datagränser

1. Granska sim/importers.py, import_v3.py och import_service.py samt UI:s importväg. Kontrollera gemensamma budgetar för arkiv, XML, rader, celler och upprepningar innan expansion. Testa UTF-8/UTF-16, DTD/entity-deklarationer, externa referenser, formler och tvetydiga kolumner. Avvisa eller redovisa enligt kontraktet, utan tyst dataförlust.
2. Kontrollera sim/projects.py och körlivscykeln för atomisk Save/Open, samtidighet, avbruten skrivning, fsync/replace, rollback och omstart. Bevara föregående giltiga revision när en transaktion misslyckas.
3. Granska HTTP-gränsen i sim/app.py och sim/app_routes.py. Behåll Host-, Origin-, access key- och CSRF-kontroller, fullständig routematchning och säkra filvägar. Prova sökvägstraversering, symlänkar, frånkopplade klienter och felaktiga begäranden.
4. Kontrollera att scenarioreparation använder samma giltiga policyer i UI, API och produktkontrakt. Testa giltiga och ogiltiga värden samt oförändrad arbetsyta vid avslag.

Godkänt när varje bekräftat fel har ett reproducerbart regressionstest och relevanta negativa fall visar att data och behörighetsgränser bevaras.

### Steg 3 – Förenkla domän och kompilator

Vid nästa protokoll används införandekontraktet i MASTERPROMPT.md §4.3.
Kör den syntetiska utbyggnadsregressionen och berörda produktprov.
Verifiera källschema, oberoende effekter, beroenden, paketval och
kombinationer innan native-stöd rapporteras. P1 förblir pågående tills
dess exitvillkor har verifierats och ägaren fattat fasbeslut.

1. Följ NetworkDocument v3 genom sim/semantic_v3.py, EngineIR, sim/compiler.py och sim/ini_renderer.py. Markera var varje faktum valideras och vem som får ändra det.
2. Kontrollera sim/protocol_contracts.py, protocol_projection.py och binding_registry.py. Protokollspecifik semantik ska ägas av versionsbundna adaptrar. Kontrollera även inaktiva registerposter, cykler, dubbla ägare, versionsglapp och strikt typjämförelse.
3. Kontrollera native-root via samma ägda kontrakt som övriga funktioner. Generella renderare ska endast serialisera validerade inställningar. Bevara stödda ingressformat med entydig normalisering.
4. Kontrollera sim/compile_manifest.py och run-manifestets bindning. Källrevision, motoridentitet, ägare, beroenden, gate/interface och genererade filer ska bindas deterministiskt. Oberoende replay ska bygga om och jämföra. Kompilerad konfiguration innebär inget observerat beteende.
5. Ta bort verifierad duplicering och specialfall först efter att positiva och negativa kontraktstester finns. Bevara den enda verkliga exekveringsvägen.

Godkänt när representativa topologier fungerar genom samma väg, okända kombinationer avvisas tydligt och byte av en relevant källfakta ändrar rätt resultat. En ny adapter ska kunna införas utan protokollgrenar i kärnan.

### Steg 4 – Renodla körning, observation och proveniens

1. Följ appens anrop till sim/run_lifecycle.py, run_evidence_store.py, run_observations.py och runnern. Håll processägarskap, lagring och observation åtskilda. Granska låsning, avbrott, timeout, kvoter och städning.
2. Kontrollera sim/source_provenance.py, scenario_provenance.py och verifieraren. Hasha rätt källor och exekveringsartefakter, även när ignorerade bytekodsfiler eller förändrad miljö förekommer. Fastställ uttryckligen vilka filer som ingår och testa manipulation.
3. Skilj konfiguration, råa paket-/routingobservationer, assertioner och oberoende replay. Kontrollera sim/pcap.py och relaterade läsare mot verkliga råfiler. En route-dump styrker installerad route, inte paketväg.
4. Håll health-kontroller billiga och förutsägbara. Undersök onödiga upprepade fullhashningar och diskåtkomst. Cache får endast införas med korrekt invalidation och får inte ersätta integritetskontroll vid användning.
5. Testa manipulerade, saknade, trunkerade och felbundna bevis samt felaktiga motorversioner. Ett påstående om PASS kräver rätt rådata för samma körning och revision.

Godkänt när felaktiga bevis avvisas och korrekt körning kan återspelas oberoende. Mät kostnaden för health och resursstädning före och efter ändring.

### Steg 5 – Förenkla UI och importens tillstånd

1. Kartlägg webapp/legacy/ med fokus på sim-import.js, sim-ui.js, canvas.js, sim-projects.js och kör-/evidensreglering. Behåll det beslutade publika UI:t på /. Filnamnet legacy betyder inte att gränssnittet får tas bort.
2. Gör ägarskapet för dokumentrevision, förhandsvisning, layout, Apply, Save/Open och pågående asynkrona svar entydigt. Kontrollera startup/import, föråldrade svar, samtidiga ändringar och avbrutna operationer.
3. Säkerställ att dokumentationsrelationer kan sparas utan att bli fysiska länkar. UI får inte skapa saknade nätverksfakta. Semantiska data ska överleva layout och round-trip.
4. Dela endast upp stora moduler där tydliga ansvarsgränser och verkliga anrop motiverar det. Återanvänd befintliga funktioner och undvik dubblerad validering.
5. Verifiera i en tillgänglig riktig webbläsare med importer, stora grafer, Save/Open, felvägar och körning. Redovisa webbläsare och exakt täckning.

Godkänt när användarens senaste giltiga handling inte kan skrivas över av gamla svar och källor, layout samt revisioner förblir korrekta.

### Steg 6 – Rensa tester och arbetsflöden

1. Skilj produktkod från testharnesk, verktyg och levererade beroenden. Identifiera överlappande tester, långa fixtures och duplicerad orkestrering. Bevara unika felvägar och oberoende verifiering.
2. Kör riktade tester vid varje ändring. Behåll korta verkliga native- och browserprov för de berörda vägarna. Använd positiva, negativa och kausala kontroller där det behövs.
3. Soak, långvariga upprepnings- och viloprofiler är avvecklade. Lägg inte tillbaka dem i projektet, CI eller fasgrindar. Kör avgränsade riktade prov för produktbeteende, säkerhet och återhämtning.
4. Redovisa ej körda prov som NOT_RUN. Ändra inte branchskydd eller övriga obligatoriska säkerhetsgrindar.
5. Kör tillämpliga obligatoriska kontroller på exakt slutlig SHA. Gör om berörda kontroller efter kodändringar.

Godkänt när testernas syfte är tydligt och kvarvarande prov är synliga.


### Steg 7 – Slutgranskning och beslut

- Gör en ny adversariell genomgång av ändrade och angränsande produktvägar. Försök falsifiera ägarskap, databevarande, säkerhet och evidens. Åtgärda bekräftade fel med regressioner.
- Kör statisk CI, paketerad Linux/browser, verklig pinnad OMNeT++/INET, oberoende replay samt övriga bindande fasgrindar. G5-DOC och G5-SIM redovisas separat. Redovisa även SKIPPED, PARTIAL och NOT_RUN korrekt.
- Bind resultat till exakt commit, motorversion och råbevis. En äldre grön körning är historik. Dokumentera run-/job-/artifact-ID och verifierade hashvärden när sådana finns.
- Jämför före/efter för ansvar, beroenden, duplicering, fel, kodrader och uppmätt körtid. Förklara ökningar och kvarvarande risker. Redovisa kod som faktiskt tagits bort och funktion som bevarats.
- Uppdatera aktuell fasstatus och PR-beskrivning med verkliga resultat. Ge ett motiverat beslut FORTSÄTT, OMFORMA eller ERSÄTT GRUNDEN. P1 förblir IN_PROGRESS tills ägaren uttryckligen godkänner fasavslut. Ingen merge eller fasövergång utan uttryckligt ägarbeslut; varje uppföljnings-PR ska följa den permanenta en-branch-processen.

### När arbetet ska stoppas eller omprövas

Stoppa berörd förändring vid risk för dataförlust, säkerhetsregression, fabricerade nätverksfakta, felbunden evidens eller behov av en parallell motor. Reproducera problemet och jämför en lokal korrigering med riktad ombyggnad. Om grundbyte övervägs ska ägaren få belägg, konsekvenser och migreringsrisk innan det genomförs. Miljöproblem redovisas med provade alternativ och kvarvarande arbete.

## Evidensdisciplin och autonom produktivitet

- Långa autonoma körningar är tillåtna när de ger verifierbara produktförbättringar. Ingen godtycklig tidsgräns; fortsätt med nästa oberoende blockerare när den föregående är löst. Upprepa inte resultatlösa försök utan ändrad hypotes eller ny evidens.
- Skilj faktisk källkod, registrerade kapabiliteter, native-beteende, historiska snapshots, aktuell HEAD och framtida mål. Varje positivt beteendepåstående kräver relevant råevidens och oberoende replay; saknat eller överhoppat bevis är inte PASS. Ändra inte gamla hashvärden eller påståenden för att få dem att motsvara nyare revisioner.
- Vid CI: samla sammanhängande ändringar, kör riktade tester under implementationen och fulla obligatoriska grindar på integrationsrevisionen. Undvik passiv pollning och upprepade dokumentcommitar; utför oberoende produktivt arbete medan verifiering pågår. Slutacceptans kräver fortsatt exakt HEAD.
- Redovisa verkliga kodändringar, uppmätta körtider där de finns, verifiering och blockerare; gissa aldrig en tidsuppdelning eller en framgång. Öppna påståenden ska kontrolleras mot källkod och faktisk evidens innan de ändras.

## ÖVERORDNAT PERMANENT FÖRBUD – ENDAST PRODUKTUTVECKLING

**Användarbeslut 2026-12-11. Gäller före samtliga äldre avsnitt, kommentarer, planer och historiska undantag.**

1. **Forskning är absolut förbjuden i Sim.** Repositoryt, dess körbara kod, dataformat, UI, verktyg, tester, documentation, paketering och GitHub Actions får inte innehålla forskningslägen, research-only-varianter, forskningsfixturer, sidospår, temporära experimentmotorer eller fristående försök som inte är en del av den verkliga, användaråtkomliga produkten.
2. **All funktionalitet måste vara produktfunktionalitet** genom kanonisk `NetworkDocument v3`, ägd och versionsbunden motoradapter, samma kompilator/runner som appen och råreproducerbar faktisk OMNeT++/INET-verifiering. Ingen ny isolerad NED/INI-bana, separat C++-observatör, extra forsknings-CLI, alternativt dataplan eller simulering vid sidan av produktmotorn får tillkomma.
3. **Testning är obligatorisk och är inte forskning.** Endast negativa och positiva regressioner, kompatibilitetsprov, säkerhetsprov, belastningsprov och acceptanstester som bevisar verkliga produktkrav får införas. Testfall får inte användas som undantag för att behålla fristående forskningsimplementationer. Tester ska använda samma faktiska produktkod och aldrig utge historiska sidospår för produktstöd.
4. **Borttagning, inte namnbyte:** redan existerande forskningsfiler, forskningskörningar, särskilda CI-jobb, forskningsberoenden, arkivposter och dokumentkapitel ska avlägsnas ur den aktuella källträdsrevisionen. Att dölja, inaktivera eller byta namn på ett forskningsspår utan att ta bort den fristående arkitekturen uppfyller inte kravet.
5. **Maskinell spärr:** statisk CI ska kontinuerligt kontrollera det aktiva källträdet och avvisa återinförda förbjudna forskningsnamn eller forskningsspecifika artefakter. Nya ändringar måste passera denna spärr och oförändrade produktgrindar. Produktstöd får aldrig försvagas för att få ett grönt resultat.
6. **Källhistorik är inte aktuell arkitektur:** äldre Git-commits och redan publicerade CI-loggar är historiska; inga gamla försök får återintroduceras genom cherry-pick, återställning eller framtida PR. Förbudet gäller alltid nya och nuvarande källträd.

## OBLIGATORISK KÄLLTROGEN OCH BOUNDED V3-RENDERING

- Det godkända YadiLab-gränssnittet (`webapp/legacy/`) ska undvika onödigt renderingsarbete; omritningar ska grundas på verkliga käll- och layoutvärden, inte på osäkra antaganden om objektidentitet. Det tidigare formulärgränssnittets renderingsimplementation är pensionerad.
- Stora objektlistor får vara stegvis renderade men alla objekt måste förbli åtkomliga och de ursprungliga `NetworkDocument v3`-data får aldrig trunkeras för UI-prestanda.
- Nya optimeringar måste verifieras i verklig browser-smoke med många källobjekt, bevarad DOM-identitet vid presentationsändringar, och samma servervalidering/körningsgrindar. Källdokumentet, länkar, interface, adresser och paket får inte ändras eller hittas på av ritmotorn.

## OBLIGATORISK TJÄNSTEUppDELNING FÖR KÖRNING OCH BEVIS

- `sim/run_lifecycle.py` är enda ägare för journal, omstart, kapacitet, skyddade run-operationer och kontrollerat processavslut.
- `sim/run_evidence_store.py` är enda ägare för listning, explicit radering och bounded arkivering av originalfiler. Råevidensens innehåll får aldrig omtolkas till en körnings-PASS i detta lager.
- `sim/run_observations.py` är enda ägare för separat, SHA-bunden verifierad läsning av originala ICMP/ARP-, PCAP-, kernel-eventlog- och vektorobservationer. Ingen oavslutad eller overifierad körning får returnera positiva observationsanspråk. Ingen HTTP-, simulerings- eller livscykellogik får flyttas hit.
- `AppState` sammansätter de tre tjänsterna utan att duplicera deras metoder. Inga nya importcykler, nya sidomotorer, oskyddade filsystemvägar, eller alternativa HTTP-rutter får införas.
- Regressioner måste omfatta säker export/radering, atomisk persistens, återhämtning efter omstart och samma verkliga motorbevis på aktuell commit.

## BINDANDE HTTP-TRANSPORTGRÄNS FÖR ALLA PRODUKTAPI:ER

- `sim/app.py` äger säkerhetskontroller, HTTP-transport och behörigt strömmad evidens. `sim/app_routes.py` äger strikt matchade JSON-produktrutter och deras källkontrakt. Inga nya JSON-endpoints får utvecklas direkt i transportklassen eller koppla bort Host-, Origin-, access key- eller CSRF-grindarna.
- Varje dynamisk GET-/POST-route ska matcha **hela** sökvägen, inte ett godtyckligt prefix. Okända och manipulerade sökvägar måste avvisas innan projekt- och körningsmetoder anropas.
- Råmotorevidens får endast streamas i den existerande auktoriserade binärvägen; API-dispatch får inte skapa alternativa beviskällor. Alla ändringar kräver reella HTTP-regressioner och oförändrade produkt-motorgrindar.

## BINDANDE MODULGRÄNS FÖR ALL NY PROTOKOLLUTVECKLING (2026-12-11)

- `NetworkDocument v3` och `EngineIR` förblir helt protokollneutrala. Nya protokoll får inte skapa villkorsgrenar i det centrala dokument-, projekt-, kompilerings- eller körningslagret.
- `sim/protocol_contracts.py` äger adapterkontrakt, globalt exklusivt NED/INI-ägarskap, beroende-DAG och kapabilitetsmetadata. Även inaktiva registreringar ska valideras för felaktiga deklarationer, oregistrerade beroenden och cykler.
- `sim/protocol_projection.py` äger isolerad produktprojektion, frysta källorakel, strikt typjämförelse, oföränderliga gamla effekter och misslyckande vid otillåten mutation. Den får inte importera några protokollspecifika INET-adaptrar eller produktens konkreta register.
- `sim/binding_registry.py` deklarerar endast konkreta versionerade produktadaptrar och behåller den befintliga bakåtkompatibla ingången. Nya funktioner kräver ägda `network.*@version`-fakta, verklig native-motorbevisning, negativa tester, uppdaterad källproveniens, offlinepaket och CI.
- Viktiga framtida familjer som ytterligare IPv6-funktioner, utbyggd DHCP, mer NAT/ACL, QoS och WLAN får tillkomma enligt detta enda produktflöde. PR #7 innehåller en implementerad, versionsbunden profil för en statisk IPv4 UDP-adressöversättning. Den passerade positivt UDP-map-fall, matchat fall utan NAT-fakta och oberoende PCAP-replay på produktkod-HEAD `9b338b5c816a3fd7b8d254c13a9ef34803533087`. Profilen styrker inte TCP, stateful NAT, PAT, ACL, flera maps eller generell NAT-/RFC-konformitet. DNS A/UDP och den avgränsade direkta eBGPv4-profilen har native-evidens på sina dokumenterade revisioner, utan anspråk på generell DNS- eller BGP-konformitet. Förteckningen är en prioriteringsriktning, inte ett påstående om fullständigt protokollstöd.

Konkret modulkontrakt och tilläggsprocess: `docs/PROTOCOL_ARCHITECTURE.md`.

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
- Schema och semantik utvecklas tillsammans med migrations- och bakåtkompatibilitetstester endast när ägaren uttryckligen godkänner en framtida NetworkDocument-version. Det skapar inte stöd för de pensionerade v1/v2-formaten. Nya fält motiveras av verkliga fall, inte en lista med tomma framtidsord.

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

### 4.5 GENOMFÖRANDEKONTRAKT: BESLUTAD AUTOMATISK DOKUMENTIMPORT OCH TOPOLOGIVISUALISERING

**Detta är en beställd produktfunktion – inte en dokumentationsidé eller filspecifik fix.** Bindande `MASTERPROMPT.md` §4.9 och §1.2 gäller för varje Codex-uppgift, arkitektur-PR, implementation, review och release. **INGA GISSNINGAR FÅR SKE.** Saknade tekniska uppgifter får inte ersättas med antaganden.

**En sammanhängande implementationskedja:** (1) återanvänd säker CSV/XLSX/ODS-`inspect_document` och flera ark/filer; (2) deterministisk, versionerad kolumn-/tabellmappning utan intern JSON i vanlig UI, endast entydig autoigenkänning och uttryckligt godkända ValueMaps; (3) källspårbar, temporär `ImportCandidate`, fel/konflikter och användargranskning; (4) atomisk revision till enda kanoniska `NetworkDocument v3`; (5) automatisk första, rent visuell ELK/elkjs-layout i separat `ViewLayout`, utan autosparande; (6) separat, strängt verifierad `EngineIR`/OMNeT++/INET-körning enbart när explicit fysisk underlagskompletthet finns. Ingen extra persistent grafmodell, parsermotor, simuleringsmotor eller specialfall i central controller.

**Kravet på dokumenterad enhetsrelation:** när originalet uttryckligen anger A–B men saknar portändpunkter ska dokumentationsgrafen kunna visa en tydligt märkt icke-exekverbar länk med källspår. Gör en schemaversionerings- och persistensgranskning av en typad v3-relation (förslag `network.documented-connection`, inte ett slutligt fastställt namn). Detta är ALDRIG automatiskt `network.physical-link` och får ALDRIG konverteras till INET-kabel. Visa `MISSING_SOURCE`/`DOCUMENT_ONLY`, håll körning `BLOCKED` och förhindra att inkompletta relationsfakta tyst tappas i kompilatorn. Dokumentationsvy och körbar topologi är två olika produktförmågor.

**Presentation:** nätverksdokument utan X/Y ska få automatisk första layout efter Apply och utan separat klick, men med separat Save. Layout får bara flytta befintliga bekräftade objekt och linjer, aldrig skapa nätverksfakta. Förklara i visningen skillnaden mellan streckad dokumentationsrelation och fysisk portbunden kabel via etikett/legend och källhänvisning, inte enbart färg. Följ revisions-/stale-kontroll, bevara manuell layout tills omlayout uttryckligen begärs och låt layoutfel lämna kanoniskt dokument oskadat.

**Faser:** **Fas A** – tabeller med entydiga explicita ID:n och relationer, dokumentationsgraf, förstavy, Save/Open och negativprov; **Fas B** – flexibla rubriker, flera källor, mappningsprofiler, zoner/etiketter, komplexa grafer, prestanda och riktig browser-E2E; **Fas C** – godtyckliga PDF-/fritext-/bilddokument omfattas **inte** av någon generell garanti och får bara påbörjas efter nytt användarbeslut. Återanvänd `YadiLab_legacy` som UX/layoutreferens först efter käll-/licensgranskning, men inte dess simulator. Andra granskade precedensprojekt: N2G, diagrams.net/draw.io, NetBox Topology Views och ELK – inget av dem bevisar denna Sim-implementation.

**Uttryckligen förbjudet lappverk:** automatisk kabel- eller portgissning, inferens från IP/subnet/närhet/zon/namn, tysta semantiska defaults, kund-/testfilsspecifika undantag, "smart" AI som skapar fakta, obunden dokumentationslänk som körbar fysisk kabel, dold partiell exekvering, en parallell importdomänmodell, egen duplicerad protokollsimulator, massor av smala ad hoc-adaptrar eller påståenden om stöd utan källbevis.

**Två nivåer av förkunskapsgrind, i fast ordning:** (1) **först hela appvisionens arkitekturberedskap** enligt `MASTERPROMPT.md` §6.1 med adversariell prövning, riktad grundkomplettering och verkliga breddbevis; (2) **först därefter** importens specifika designgrind: godkänd versionerad relations-/proveniensmodell, dokumentationsrelation kontra fysisk EngineIR, atomisk kandidat-Apply, entydig mappning, ELK-invarians och negativa G5-DOC/G5-SIM-fall. Fas A får inte påbörjas före nivå 1. Implementera inte Fas B ovanpå en röd Fas A. Den här dokumentuppdateringen **levererar inte** själva funktionen.

**4.6 GENOMFÖRANDEREGEL: DOKUMENTATIONSILLUSTRATION ÄR INTE PAKETANIMATION (beslut 2026-12-07)**

Följ det överordnade, permanenta `MASTERPROMPT.md` §4.9.1 i **varje** import-, canvas-, probe-, replay-, UI-, adapter- och verifieringsändring:

- **Två avgränsade funktioner:** `DOCUMENTED_CONNECTIVITY_ONLY` får enbart visa/stegvis markera deklarerade källrelationer och benämnas *illustration* eller *dokumentationsväg*. Motorbaserad paketanimation får endast återge konkret, revisions- och run-bunden OMNeT++/INET-observation av just de paket-/länkhändelser som faktiskt finns. Dela inte evidensstatus, trafikmarkörer, playback-flaggor eller testorakel på ett sätt som kan ge falska paketresultat.
- **UI-kontrakt:** visa alltid skillnaden i text/legend, inte bara färg. Dokumentationsläge ska ange *inga paket skickade / ingen motorkörning*, och får inte visa en rörlig paketikon, RTT, förlust, lyckad ping eller simulerad forwarding. En grafväg är aldrig ett ICMP-bevis. Riktiga paket får inte animeras utan kontrollerad motoridentitet, modell-/dokumentrevision, tids-/tracekälla samt exakt mappning av berörda enheter/ändpunkter. Om observationer saknas, markera `UNKNOWN`/`BLOCKED` och erbjud inte en låtsasuppspelning.
- **Tillståndslivscykel:** dokumentbyte, omimport, käll-/målval, drag/omlayout, ny dokumentrevision, avbrott och stale async-svar måste avsluta eller ogiltigförklara aktuell illustration. Stegvis genomgång är en ren presentationsfunktion och får inte mutera `NetworkDocument`, motorinställningar eller kör-/bevisarkiv.
- **Testgrind med positiva och negativa fall:** (a) browser-E2E av dokumentationsgraf med flera led, stegvis framhävning, stop/restart, korrekt source relation-ID och oförändrad semantisk hash; (b) bevis att inga motor-/probe-anrop, INET-paketmarkörer, fabricerade tider eller falska leveranspåståenden uppkommer; (c) avslag på borttappad/stale/saknad källrelation; (d) **separat** riktig motorkörning för att tillåta paketanimation, plus negativa prov av saknad trace, fel run-ID, fel ändpunktsmappning och otillräcklig dataprecision. Statisk CI/browser-PASS för (a)–(c) får inte redovisas som motor-PASS för (d).
- **Review-/stopregel:** underkänn PR-delen om dokumentationslänkar behandlas som körbara INET-portar, användaren kan förväxla en illustrerad grafkedja med faktiskt skickat ICMP, eller paket-/leveransdata interpoleras utan motorevidens. Begär teknisk komplettering av den fysiska modellen innan riktig simulering, inte automatiska gissningar.

Detta avser även framtida avancerade animationer och andra protokoll än ICMP; det är **inte** en ny motor eller ett avsteg från full INET-räckvidd.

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

**Ny bindande import-/layout-/motoracceptansmatris för §4.5 (får inte rapporteras PASS utan faktiska tester på exakt SHA):**

- **Positiv enkel/flexibel import:** verkliga CSV/XLSX/ODS med olika rubriker och kolumnordning, flera ark/filer, explicit enhets-/relations-ID, källhash+blad/rad/cell, Unicode, zoner, ValueMaps och tydliga saknade fält. Testa flera **oberoende** dokumentstrukturer, inte bara två likartade arbetsböcker. Enbart källbelagda objekt får skapas; ingen X/Y-kolumn krävs.
- **Dokumenterad länk utan portar:** ritad, märkt enhetsrelation och bevarad källspårning, **ingen** port/gate/NED-kabel; import och Save/Open fungerar; `engineCompilable` måste inte bli true. INET-exekvering ska blockeras med konkret orsak.
- **Negativa sanningsprov:** saknat/duplicerat enhets-ID, fel ändpunktsreferens, portindex saknas, fysisk port saknas, okänd gateway, VLAN/route/protokollparameter, tvetydig rubrik, motstridiga källrader, liknande IP/subnet, zon och namn. Systemet får **aldrig** fylla i, dölja, maskera eller härleda gissade fakta.
- **Transaktionsprov:** preview/Cancel, stale-revision, valideringsfel och misslyckad layout lämnar original arbetsyta/disk intakt; godkänd Apply skapar exakt väntad semantisk revision; separat Save/Open bevarar identiteter, ursprung och användargodkända vypositioner.
- **Layout och stora grafer:** identisk semantisk hash, nod-/relationsmängd och käll-ID före/efter layout; ringar, redundanta korskopplingar, långa etiketter, zoner, felaktiga Worker-svar och timeouts; ingen dold "rättning" genom skapad kabel eller borttagen relation.
- **Separat simuleringsprov:** endast ett **fullständigt uttryckligt** fysiskt dokument körs i verklig INET och kontrolleras mot råbevis. Enbart renderat diagram, grön browser-smoke eller parservärde får inte beskrivas som motorverifiering.
- **Säkerhets-/E2E-prov:** korrupta/överstora ZIP/XML/CSV, formler, externa referenser, filvägar, resursgränser samt äkta import→preview→Apply→layout→Save/Open i en faktiskt tillgänglig Chrome/Chromium/Firefox enligt browserpolicyn.

Rapportera alltid **G5-DOC och G5-SIM separat** som PASS/FAIL/BLOCKED. Underkänn om någon port/kabel/inställning gissas, ett dokumentationsstreck misstas för INET-kabel eller data tyst faller bort.

**Bevismanifest per verklig körning** bör minst ange: Sim commit och ren/oren status; versions- och byggidentitet för OMNeT++/INET; relevanta hashvärden och verifierad biblioteksladdning där möjligt; dokument-/modellhash; seed; körkommando; exitkod; resultat- och loggfiler; explicit förväntat och observerat utfall; verifierarens revision och resultat. Filer som inte kan inspekteras är inte oberoende bevis.

**Falsifieringskrav:** minst ett medvetet negativt prov ska underkännas av *rätt anledning*. En ping som fungerar under felaktig routing kan innebära att testscenariot inte isolerar orsaken. Kör om och undersök rotorsak; ändra inte testet till grönt utan teknisk motivering.

**Markera alltid testnivån:** statisk CI, simuleringskörning, scenarioacceptans och GUI-E2E är separata. En grön GitHub-check får inte kallas full INET-verifiering om inga verkliga INET-processer har körts på exakt relevant revision.

## 7. ARKITEKTURGRINDAR FÖRE SKALNING

Följ etapperna **G0–G6 i `MASTERPROMPT.md`** med **§6.1 som överordnad, appomfattande arkitekturprövning innan G5-DOC/import-Fas A**. Grinden efter en fas är ett faktiskt beslut på evidens, inte en godkänd dokumentrubrik.

| Grind | Vad som ska vara visat innan vidare expansion | Underkänn när |
|---|---|---|
| G0 | Tydlig vision, fullbreddsmål, versions-/licensantaganden, första hotmodell, verifierbar acceptans | Den avsedda produkten åter reduceras till få enheter/protokoll |
| G1 | Reell kompatibel OMNeT++/INET-miljö, upstream-referensfall, råresultat, exakt identitet | Motor saknas, används med fel version eller resultat fabriceras |
| G2 | Neutral modell, deterministisk kompilering, två olika verkliga topologier, fail-closed | Samma demonstration är hårdkodad i kärnan eller källfakta ignoreras |
| G3 | Fyra väsentligt olika **verkliga** modell-/protokollkategorier enligt `MASTERPROMPT.md` §6 | En ny kategori kräver parallell motor eller ändring av kärnans tids-/identitetslogik |
| G4 | Lokal Linux-app för Chrome/Chromium/Firefox, flera verkliga scenarier, inspektörer, Save/Open, ett godkänt E2E i valfri tillgänglig stödd webbläsare | GUI visar syntetiska effekter som verkligt motorutfall |
| G5-DOC | Koordinatfri källtrogen dokumentimport, normal UI utan intern JSON, explicit enhetsrelationsgraf, tydlig DOCUMENT_ONLY-status, säker automatisk ELK-layout, atomisk Apply, separat Save/Open, riktig browser-E2E och hela §6:s negativmatris | FAIL vid gissad nätverksfakta, dokumentationsrelation som fysisk kabel, bortfall av källfakta, layoutmutation av topologin, felaktigt gröna simuleringspåståenden eller delvis arbetsyteändring |
| G5-SIM | **Separat** källkomplett uttrycklig fysisk topologi → EngineIR → verklig OMNeT++/INET med råbevis för flera topologier | FAIL när portar/kablar/inställningar gissas, dokumentationslänkar tyst tas bort eller diagramprov används som motorbevis |
| G6 | Bredd, interoperabilitet, belastning, livscykel och avancerad runtime med mätbar effekt | Påstått stöd överstiger verifierad kapabilitet |

**G3 är den centrala antidoten mot förra misstaget:** en enkel pingkedja godkänner **inte** framtidsarkitekturen. Arkitektur ska testas även mot switching/VLAN/STP, dynamisk routing och en ytterligare annorlunda INET-familj enligt masterpromptens exakta villkor. Om en vald INET-modul inte finns eller inte stöder tänkt funktion ska det upptäckas och redovisas, inte ersättas med en egenskriven låtsasmodell.

Ingen ska lova allmän Packet Tracer-paritet efter G3. G3 bevisar ett urval av arkitekturens utbyggbarhet, inte färdig funktionsbredd.

## 8. GITHUB, CODEX OCH EN PR ÅT GÅNGEN

### 8.0 Permanent branchpolicy: `main` + högst en tillfällig utvecklingsbranch

**Bindande användarbeslut 2026-12-12:** Sim ska ha **exakt en permanent Git-branch: `main`**. Under aktiv utveckling får det därutöver finnas **högst en kortlivad utvecklingsbranch och en aktiv implementations-PR åt gången**. Både öppna och Draft-PR räknas. Inga parallella, staplade eller permanenta feature-/release-/experimentbrancher utan nytt uttryckligt tillstånd. **Detta är en stående policy för alla kommande konversationer och utvecklingsfaser**, inte en engångsplan för PR #4.

**Sekvens:** kontrollera först live-brancher/PR och `main`-SHA → fortsätt i befintlig temporär branch/PR om sådan finns → när föregående etapp är avslutad, skapa en enda ny temporär branch från verifierad `main` och en Draft-PR → genomför kod, relevant CI, riktig native-evidens och granskning i denna PR → merga **endast efter användarens uttryckliga godkännande** → verifiera integration och CI på nya `main`-SHA:n → radera den temporära branchen först när dess ändringar säkert finns i `main` och inget omergat arbete finns → återgå till enbart `main` innan nästa etapp. Ett godkännande att skapa kortlivade brancher är **inte** ett förhandsgodkännande att merga, force-pusha eller kringgå skyddsregler.

**Skydda `main`:** ingen direktutveckling/direktpush, ingen automatisk merge, ingen force-push och inga förbigångna kontroller. Kräv relevanta tester, kodgranskning och branchskydd; saknade eller `skipped` statusjobb är inte PASS. Bevara PR-historik, råbevis och testade SHA även efter branchradering. Vid misslyckad/avbruten merge eller konflikt ska den enda temporära branchen behållas tills problemet är åtgärdat; skapa ingen ersättningsbranch bredvid.

**Auktoritativ aktuell fas och aktivt PR-nummer:** [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md). Vid varje ny konversation kontrolleras live-läget först. Tidigare instruktioner att för alltid använda PR #3 eller behålla flera brancher gäller inte längre.

**Historisk statussekvens per 2026-12-12:** PR #3 och PR #4 är mergade. Båda tidigare tillfälliga brancherna har raderats. GitHub hade endast `main` och inga öppna PR före starten av [PR #5](https://github.com/Northsw-spec/Sim/pull/5), som endast synkroniserar P0:s slutstatus och nästa P1-fas. PR #5 är mergad och den tillfälliga branchen är raderad. **Inga parallella PR:er eller brancher; ingen merge utan uttryckligt godkännande.** Varje ny konversation läser [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md) först och verifierar live GitHub-tillstånd. Fas DONE får endast anges när exakt-SHA-verifiering och aktiva skyddsregler faktiskt är bevisade.

**Första uppladdningen av `MASTERPROMPT.md` och detta styrdokument i ett faktiskt tomt repository får göras som grundläggande bootstrap.** Därefter gäller normal PR-styrning.

1. Innan varje ny uppgift: hämta aktuell `origin/main`, inventera alla öppna PR:er (även draft/branchberoenden), kontrollera konflikter, required checks och tidigare arbetsstatus.
2. Endast **en aktiv Codex-implementations-PR och en tillfällig branch** åt gången. Fortsätt ett befintligt aktivt spår; skapa nästa branch/PR först när föregående är avslutat och nya `main` verifierats. Nya temporära brancher följer stående beslut §8.0; merge är fortsatt separat godkännandekrävande.
3. En PR ska ha ett enda konkret vertikalt mål med begränsad diff, negativt testfall, tydliga beroenden, verifieringsnivå och relevanta säkerhetskontroller.
4. En PR får inte kallas levererad förrän den är integrerad i skyddad `main` och den uppdaterade `main` har granskats. Skapad branch, öppnad PR och grön statisk CI är inte leverans.
5. Merga inte med röd eller saknad required check. Ändra inte branch protection, forcera inte referenser och hoppa inte över granskning. Agenten får inte beskriva egen review som oberoende extern granskning.
6. En PR som lämnas öppen måste innehålla exakt blockerare, nästa åtgärd, ägare/beslutsbehov och testad HEAD. Vid nästa uppdrag kontrolleras gamla PR:er före nya features. **Stäng inte automatiskt en PR på grund av ålder**, men lämna inte tysta backloggar; avveckla obsoleta spår individuellt med bevarad historik och motivering.
7. Inga massraderingar eller destruktiva ändringar av repository, brancher/PR-historik, produktdata eller användardata, force-push, ändrade skyddsregler eller merges utan relevant mandat. Riktad rensning av Codex egna temporärfiler, cache och inaktiva reproducerbara byggartefakter är permanent uttryckligen tillåten enligt §8.1 och ska skydda ocommittat arbete, osäkrade råbevis och aktiva resurser. Ett stängt utvecklingsspår är inte en raderad historik.
8. Ingen passiv väntan på Actions, täta poll-loopar, onödiga ombyggnader av OMNeT++/INET eller kostsam CI för rena textändringar. Saknas relevant testmiljö: rapportera `BLOCKED` och fortsätt endast med produktivt arbete som inte förfalskar verifieringen. **För GUI-E2E måste samtliga tillgängliga alternativ Chrome/Chromium/Firefox kontrolleras innan browsermiljön får kallas blockerad; avsaknad av Chrome ensam är inte ett stoppvillkor.**

### 8.1 Permanent användarbeslut: säker rensning av Codex exekveringsmiljö

Codex får utan ny fråga rensa sina egna temporärfiler, cachefiler, inaktiva reproducerbara byggartefakter och redundant nedladdade/extraherade CI-artefakter när nödvändig evidens har säkrats. Detta omfattar `/tmp`. Rensningen ska vara riktad och föregås av `df -h`, `df -i` och inventering av sökväg, storlek, ägare, ålder och aktiv användning.

Skydda ocommittad källkod, ej pushade commits, unika råbevis som ännu inte säkrats, aktiva arbetskopior och byggen, processer/sockets/systemresurser och andras filer. Använd inte blind massradering. Vid utebliven utrymmesåtervinning ska borttagna men öppna filer kontrolleras med `lsof +L1`; döda inte processer för att frigöra utrymme. Om problemet kvarstår efter säker rensning, redovisa faktiska byte-/inodevärden och exakt teknisk orsak.

Detta gäller Codex exekveringsmiljö. Det ändrar inte Sim-produktens retention, export- och raderingskrav för originalkörningar eller råbevis enligt `MASTERPROMPT.md` §4.8, och ger inget mandat att radera Git-historik, användarprojekt eller osäkrade bevis.

## 9. KODKVALITET, GRANSKNINGSREGLER OCH STOPPVILLKOR

- **Ingen huvudcontroller som känner alla protokoll.** Den får orkestrera men inte innehålla protokollspecifika specialfall för varje ny INET-typ.
- **Ingen växande skuggsimulator.** All protokolltillståndslogik hör till OMNeT++/INET eller direkt modellerad upstream-bunden komponent, inte lokala heuristiska GUI-resultat.
- **Inga dekorativa abstraktioner.** Komponentgränser ska härledas ur verkliga användningsfall, inte från ett stort diagram över framtida klasser.
- **Inga otestade kompatibilitetslöften.** Stöd måste vara versionsbundet, negativt testat och observerat.
- **Inga handskrivna bevis.** Råresultat och verifiering ska kunna återskapas eller granskas; tyst interpolation, syntetiska paketantal eller raderade fel är förbjudna.
- **Ingen oavsiktlig dataförlust.** Save/Open, import, uppgraderingar, kraschåterhämtning och körarkiv ska ha negativtestad integritet.
- **Absolut gissningsförbud.** Stoppa berörd funktion och underkänn PR/grind om någon automatisk eller AI-baserad nätverkskonstruktion uppfinner, antar eller fyller i saknade kablar, portar eller nätverksinställningar. Ingen bekvämlighetsfallback tillåts. Se `MASTERPROMPT.md` §1.2.
- **Ingen licensgissning.** OMNeT++, INET och andra komponenter används enligt sina faktiska villkor för gratis, icke-kommersiellt bruk. Bevara notiser/källmaterial och följ tillämpliga villkor vid eventuell spridning; kommersiell licensutredning är inte ett P1-exitvillkor.
- **Inga ogrundade betyg.** Skilj källkodsgående granskning, faktisk exekvering, verkliga INET-prov och produktacceptans; betygsätt inte oprövad funktion som verifierad.

**STOPPA fortsatt expansion** när en kritisk arkitekturgrind misslyckas, en allvarlig dataintegritetsrisk är påvisad, ett falskt motorbevis upptäcks, eller en ny protokollfamilj kräver dubblerad motor/tidsmodell. Gör då en adversariell analys: rotorsak, små korrigeringar kontra riktad ombyggnad kontra ny grund, mätbar konsekvens och minst ett verkligt falsifierande prov. Ingen får försvara en arkitektur för att mycket kod redan skrivits.

## 10. UPPDRAGSFORMAT OCH SLUTRAPPORT FÖR VARJE FAS

**Vid uppdragsstart:** fastställ exakt repo/branch/SHA, kontrollera öppna PR:er, avgränsa förmågan som ska bevisas, ange acceptans, risker och vilken del av installerad OMNeT++/INET som krävs.

**Under arbete:** håll ändringar små, dokumentera reproducerade defekter före reparation, skriv positiva och negativa tester och redovisa när rätt testmiljö saknas. Överdriv inte omfattningen av källkodsläsning eller tester.

**Vid avslut:** rapportera i kompakt ordning: exakt commit och kodändringar; testkommandon och resultat; vilka prov som var verklig motor kontra statiska/mocks; råbevis och deras platser; avvikelser och blockerare; PR-/merge-status; nästa **enda** prioriterade steg. Använd slutstatus `MERGED`, `OPEN/BLOCKED`, `CLOSED_UNMERGED` eller `REVIEW_ONLY` med tydlig mening.

**Minst en gång före en ny större fas:** presentera användaren ett tydligt **FORTSÄTT / OMFORMA / ERSÄTT GRUNDEN**-beslut baserat på faktiska arkitekturprov. Det ska inte bygga på agentens egen tidigare försäkran.

## 11. AKTUELL ARBETSORDNING – FASREGISTRERING EFTER MERGE AV PR #3

**Statuskälla för varje ny konversation:** [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md), följd av verklig kontroll av GitHub. Detta avsnitt ger bindande arbetsregler men är **inte en parallell statuslista**.

**P0 (DONE, 2026-12-12):** [PR #4](https://github.com/Northsw-spec/Sim/pull/4) är mergad i `main` `a52bed225581fbc9bc2712317bcf1b1961e5aba5`. På denna exakta squash-SHA är [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/48992124746), [Linux-bygget](https://github.com/Northsw-spec/Sim/actions/runs/48992124696) och [pinned real-engine](https://github.com/Northsw-spec/Sim/actions/runs/48992124758) verkligt exekverade och PASS, med sparade råa motorevidensfiler. Branchskyddet för `main` är `active` via [ruleset 29378914](https://github.com/Northsw-spec/Sim/rules/29378914): PR-krav, linjär historik, raderings-/force-push-skydd och två obligatoriska Static CI-jobb. Inget skyddsregel-bypass. Noll obligatoriska godkännande-reviews, men ägarens uttryckliga mergegodkännande är ett separat bindande krav.

**Historisk administrativ fasövergång:** [PR #5](https://github.com/Northsw-spec/Sim/pull/5) korrigerade dokumentstatus och regressionstest och är mergad. PR #6 var P1:s utvecklingsspår och är nu mergad. GitHub och [fasregistret](docs/CURRENT_PHASE.md) anger aktuell fas, uppföljning och basrevision.

**P1 (PÅGÅR):** integrerad produktacceptans av v3-UI, faktisk OMNeT++/INET, evidens/observationer, referenskatalog, Linux-start/paketering, negativa och representativa skalfall. PR #6 genomförde en stor del av arbetet och är mergad. Markera exakt vilka egenskaper som är verifierade, partiella eller blockerade i den aktuella statusfilen. Bedöm §6.1:s appomfattande arkitekturgrind; om röd måste rotorsaker åtgärdas innan ny protokollbredd.

**Historisk P2-leverans, genomförd i avgränsad omfattning inom PR #6:** IPv6/NDP, RA/SLAAC och DHCPv6 har begränsade produktprofiler med de exakta evidensgränser som anges i [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md). Det innebär inte generell IPv6- eller RFC-konformitet. Framtida protokoll följer samma neutrala v3/fakta/adapter/EngineIR/native-motor, med positiva och negativa nativebevis. Ingen egen paket- eller tidsmotor får införas.

**P3 (formellt VÄNTAR):** DNS A/UDP-källadapterns positiva A- och NXDOMAIN-fall passerade pinned INET och oberoende raw-PCAP-replay på produktkod-HEAD `173399b5f8180d6ea9fbd9334d3d119021bca356`. eBGPv4-adapterns begränsade två-AS-/30-profil med ett anslutet prefix per router har separat native-stödbevis på `5c5e3db618b7737751cbde7b38a0d62ba9df9d7f`, inklusive route withdrawal/recovery och oberoende replay. Profilen kräver router-ID lika med lokal peer-interfaceadress i INET 4.7.0 och skilda peer-återförsökstimers. iBGP, policyfilter, multipath, redistribution, alternativ failoverväg, IPv6/MP-BGP och generell BGP/RFC-konformitet ingår inte. Verifieringen startar inte P3 och ändrar inte fasstatus. **P4 (VÄNTAR):** skalning, säkerhet och robust kostnadsfri icke-kommersiell leverans. Kommersiell licens-/distributionsutbyggnad är inte planerad.

**Vid varje uppdragsstart:** kontrollera `main`-HEAD, alla öppna PR, aktuell statusfil, workflow-villkor, check-jobbs verkliga exekvering, exit-kriterier och blockerare. **Vid varje övergång:** uppdatera enbart den kanoniska statusfilen + tillämpliga referenser i samma PR; anteckna testade SHA och länkar; lämna en enda nästa huvudåtgärd. G0–G6 och import-Fas A/B/C är separata kvalitets-/produktgrindar, inte dagens aktuella arbetsfas.

**Övrigt oförändrat:** Bevara den fulla appvisionen, den permanenta gissningsspärren, research-/sidomotorförbudet, oberoende evidens och ingen merge utan godkännande. **Permanent Git-modell: endast `main` mellan etapper och max en temporär branch/PR under utvecklingen enligt §8.0.** Historiska PR #1/#2/#3- och R0–R8-resultat får inte återanvändas som färska bevis.

---

**Permanent säkerhets- och sanningsgräns:** Inga nätverksfakta får gissas, vare sig av programmet, AI, importlogik eller Codex. Endast användarens nya uttryckliga beslut kan ompröva detta förbud.

**Överordnad regel:** `MASTERPROMPT.md` definierar den fullständiga produkten, det permanenta gissningsförbudet och §6.1:s **appomfattande arkitekturgrind före import**. Detta styrdokument styr genomförandet; gamla renoveringsplaner är historiska referenser, inte parallella instruktioner. Inga nya funktionslager får byggas på en för fulla visionen otillräcklig/obestyrkt arkitektur, falsk evidens eller växande specialfall.


### Dokumentationsanimering får aldrig förväxlas med INET-paket

Två tydligt märkta mekanismer måste förbli åtskilda: **dokumenterad
väg/animation från importerade källnät** visar en källbelagd uppgift
utan bevisad trafik; **verklig paketanimation** kräver råverifierade
OMNeT++/INET-observationer från relevant körning, med exakt käll-SHA
och matchad proveniens. GUI, API, loggar och utbildningsresultat
får aldrig uppgradera dokumenterade relationer eller ritade
highlight-linjer till faktisk sändning, mottagning eller paketväg.
För Wi-Fi fordras dessutom explicit radiointerface, radiomedium,
fysisk INET-position och mobilitet samt både positiva och negativa
motorpaketfall innan exekveringsstöd markeras som verifierat.
