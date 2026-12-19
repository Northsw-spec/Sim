# MASTERPROMPT — GENERELL LINUX-NÄTVERKSSIMULATOR MED OMNeT++ OCH INET

> **Aktuell statusuppdatering den 2026-12-19.** PR #6 mergades till `main@ba3560b40fe81958831dad29b1c3b9c134641ba5` efter villkorat ägarbeslut och godkända exact-head-kontroller. P1 är fortsatt **IN_PROGRESS** och P3 **NOT_STARTED**. PR #7 är enda aktiva Draft-PR:n från denna bas. På produktkod-HEAD `9b338b5c816a3fd7b8d254c13a9ef34803533087` passerade [Static CI 50526550817](https://github.com/Northsw-spec/Sim/actions/runs/50526550817), [Linuxpaketering 50526550825](https://github.com/Northsw-spec/Sim/actions/runs/50526550825) och [pinned OMNeT++/INET 50526550805](https://github.com/Northsw-spec/Sim/actions/runs/50526550805). Native-provet verifierade OSPFv3 samt den avgränsade NAT @1-profilens positiva UDP-map- och matchade no-map-fall med oberoende PCAP-replay. NAT-stödet begränsas till en statisk UDP-adressmappning för alla portar på de uttryckliga adresserna, enligt profilens kontrakt. Main-only-attesteringen är **SKIPPED** på PR-event, inte PASS. Dokumentuppdateringen ändrar inte produktkod; aktuell exakt HEAD-status finns i [PR #7:s live-checkar](https://github.com/Northsw-spec/Sim/pull/7/checks) och [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md). PR:n förblir Draft; merge och fasändring kräver uttryckligt ägarbeslut.
>
> **Pågående ACL-arbete i PR #7.** En avgränsad IPv4 UDP egress ACL @1 har implementerats med en INET 4.7.0 IPsec-policyhook. Den kräver native-prov för discard, bypass och kontroll utan policy samt oberoende PCAP-replay. Stöd gäller endast den exakta revision som passerar native-grinden och övriga obligatoriska kontroller. Se [profilen](docs/TYPED_IPV4_ACL_BINDING.md) och [live-checkarna](https://github.com/Northsw-spec/Sim/pull/7/checks). P1 och PR:ns Draft-status är oförändrade.

>

> **Historiskt ägarbeslut 2026-12-18, genomfört inom PR #6**
> IPv6/NDP, RA/SLAAC och avgränsad DHCPv6 genomfördes inom PR #6. P1 förblir pågående och inga fas- eller skyddsändringar följer automatiskt.
> Den avgränsade IPv6-profilen omfattar Ethernet-StandardHost och Router, explicita /64-adresser, statiska unicast-rutter, NDP och ICMPv6 Echo. En separat RA/SLAAC-profil omfattar en direkt router–värd-länk med annonserat /64-prefix. DHCPv6 omfattar separata direkta profiler för link-local DNS-information och IA_NA med DAD, T1-förnyelse, T2-rebind och adressutgång i en avgränsad cykel. Relä, prefixdelegering, återförsök och dynamisk IPv6-routning ingår inte. Native-evidens gäller endast verifierad revision.
> Verifieringen av dessa profiler krävde NS/NA, ekopaket, faktisk vidarebefordran, råpaket och en negativ kontroll på samma SHA. Resultat gäller endast respektive verifierad revision.
>
> **Historiskt fortsättningsbeslut 2026-12-18, genomfört inom PR #6:** Den versionsbundna DNS-adaptern stöder endast A-frågor över UDP/IPv4 på en direkt Ethernet-/24-länk med positivt A-svar och NXDOMAIN. Produktkodens exact-head `173399b5f8180d6ea9fbd9334d3d119021bca356` passerade [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/50401118093), [Linuxpaketering](https://github.com/Northsw-spec/Sim/actions/runs/50401117970) och [pinned OMNeT++/INET](https://github.com/Northsw-spec/Sim/actions/runs/50401117988). Generell DNS-konformitet, recursion, cache, zone transfer, andra posttyper och TCP fallback påstås inte. Detta ändrar inte fasstatus, mergevillkor eller produktens övriga protokollbegränsningar.
>
> **Historiskt fortsättningsbeslut 2026-12-19, genomfört inom PR #6:** Den versionsbundna eBGPv4-adaptern är avgränsad till två direktanslutna routrar på Ethernet-/30, ett explicit anslutet IPv4-prefix per router och typade AS-, router-ID- och timerfakta. Den riktade native-grinden med BGP OPEN/UPDATE, paketprober före/under/efter peer-länkavbrott, route withdrawal/recovery och oberoende replay av INET:s routingtabell passerade på exakt produktkod-HEAD `5c5e3db618b7737751cbde7b38a0d62ba9df9d7f`. INET 4.7.0 sätter IPv4 OPEN-identifieraren från den lokala TCP-interfaceadressen, därför måste typat `routerId` matcha peer-interfaceadressen. En efterföljande fail-closed-kontroll avvisar lika `connectRetryTime`, eftersom samtidiga aktiva återförsök kan kollidera i denna INET-version. Den uppföljande kodändringen har en riktad negativ regression. Exact-head-resultat gäller enbart respektive SHA och finns i PR #6:s historik och den aktuella fasstatusen. Profilen påstår inte stöd för iBGP, policyfilter, multipath, redistribution, alternativ failoverväg, IPv6/MP-BGP eller generell BGP/RFC-konformitet. P1 förblir pågående. Inget merge- eller fasbeslut följer automatiskt.
>

> **Verifieringspolicy 2026-12-18**
> Långvariga Soak-profiler, upprepningsserier och viloprov har avvecklats.
> Kör korta, riktade regressioner och relevanta verkliga motor-/UI-prov.
> Redovisa faktisk täckning och exakt SHA. Ingen ändring av branchskydd.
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

**Version:** 1.15<br>
**Datum:** 2026-12-19<br>
**Dokumentstatus.** Detta är det överordnade produkt- och arkitekturkontraktet. PR #3 och PR #4 mergades 2026-12-12. P0 verifierades avslutad på `main` `a52bed225581fbc9bc2712317bcf1b1961e5aba5` med aktivt branchskydd. **Aktuell fas, enda aktiva PR, beslut och exit-grindar finns i [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md).** Läs den först i varje ny konversation och verifiera därefter live GitHub-status. Dokumentations-PR #5 och P1-PR #6 är mergade. P1 förblir IN_PROGRESS. PR #7 är den aktuella uppföljningen med releaseattestering, bounded OSPFv3 och en kandidat för statisk IPv4 UDP-adressöversättning. Detta dokument definierar fortfarande permanenta produktkrav.
**Syfte:** Detta dokument ersätter äldre Sim-/YadiLab-planer och tidigare begränsningar. Det är inte ett påstående om redan levererad programvara.

**Implementeringsstatus:** Den kanoniska v3-grafen, separata layoutdata, EngineIR och avgränsade CSV/XLSX/ODS-flöden integrerades med PR #3. CI- och styrningsreparation från PR #4 har verifierats på exakt efterföljande `main`-SHA inklusive Static, Linux och verklig pinned engine. Detta bevisar inte full nätverkssimulator, generell importkörbarhet, generell Packet Tracer-paritet eller stöd för ännu obestyrkta protokoll. Produktens aktuella status: [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md), P0 **DONE**, P1 **IN_PROGRESS**. Övriga avgränsningar finns i [docs/CAPABILITY_STATUS_2026-12-12.md](docs/CAPABILITY_STATUS_2026-12-12.md).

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

## 0. TOLKNINGSREGEL — VAD ANVÄNDAREN FAKTISKT BESTÄLLER

Målet är **en omfattande, korrekt och utbyggbar nätverkssimulator för Linux**, avsedd för praktisk utbildning och felsökning som nätverkstekniker och nätverkskonsult. Den ska på lång sikt kunna täcka ett mycket stort antal relevanta funktioner i Cisco Packet Tracer och utvidgas bortom dessa där OMNeT++/INET eller sakligt verifierade modellutökningar tillåter det. Packet Tracer är en jämförelse- och kravreferens, inte en licens att påstå funktionsparitet utan tester.

**En prototyp betyder ett bevis för den generella arkitekturens bärkraft, inte en permanent liten simulator.** En prototyp får demonstrera få fall, men dess centrala modeller, körgränser och utbyggnadsmekanismer ska prövas mot väsentligt olika framtida krav innan arkitekturen godkänns.

Ingen AI-agent, chefsarkitekt eller utvecklare får utan användarens uttryckliga beslut omtolka visionen till ”20 protokoll räcker”, ”tre enhetstyper räcker”, ”en routingincident räcker” eller ”en liten träningsapp är slutprodukten”. Inte heller får agenten lova full Packet Tracer-paritet, full standardefterlevnad eller komplett INET-integration innan det är bevisat.

**Beslutsprincip:** Bevara visionen; prioritera leveranser etappvis; representera varje ännu ostödd funktion som just ostödd, aldrig som bortdefinierad ur produktmålet.

## 1. ABSOLUTA TEKNISKA KRAV

1. **Enda nätverkssimuleringsmotor:** OMNeT++-kärnan tillsammans med INET:s faktiska modeller. All simulerad tid, händelseordning, paketförmedling, protokolltillstånd, timers och köer kommer från denna körmiljö. Ingen parallell Python-/JavaScript-motor för Ethernet, ARP, IP, switching, routing, WLAN, TCP eller andra nätverksprotokoll.
2. **Linux som förstklassig plattform:** en lokal webbapplikation med GUI som fungerar i Google Chrome, Chromium och Mozilla Firefox på Linux. Den lokala backendprocessen, projektlagringen och motorintegrationen körs på samma dator; normal användning kräver ingen molntjänst eller internetanslutning. En native desktopbehållare är inte ett leveranskrav. Webbläsararbetsflödet, installationen och den lokala driften ska verifieras som produktfunktion.
3. **Ingen emulatorkonstruktion:** inga router-VM:ar, virtuella firmwarebilder eller GNS3-liknande apparatinstanser krävs för den ordinarie modellen. Extern emulering kan i framtiden vara en separat, uttryckligen avgränsad integration, aldrig den dolda primära motorn.
4. **Full INET-räckvidd som arkitekturmål:** appen ska kunna upptäcka, konfigurera, komponera och använda relevanta modeller från **hela den installerade, kompatibla INET-distributionen**, inte bara en i Python hårdkodad lista över tre noder eller ett fåtal protokoll. Detta är ett krav på integrationsarkitekturen och täckningens framtida utveckling — inte ett ogrundat påstående att alla modeller automatiskt fungerar med alla andra.
5. **Omfattande neutral nätverksmodell:** enheter, moduler, interface, kablar, delade medier, IP-plan, bridge-domäner, logiska kopplingar, routinginstanser, protokollinstanser, applikationer, trafik, timers, fel och observationer kan beskrivas utan UI-koordinater och utan R3-specifika namn.
6. **Källsanning och absolut gissningsförbud:** GUI, import, AI/Codex, scenario, kompilator och kodgenerator får aldrig gissa, fabricera, extrapolera eller automatiskt komplettera saknade nätverksfakta. Förbudet omfattar bl.a. enheter, interface, fysiska/logiska portar och portindex, kabel-/länkändpunkter, MAC, IP, subnet/prefix, gateway, VLAN/taggning, routing, protokollinstanser, kanalparametrar och paketutfall. Varje nätverksfaktum kräver spårbar uttrycklig källa eller en verklig, identifierad motorobservation i rätt observationskontext; se bindande §1.2.
7. **Verklig verifiering:** positivt och negativt motorbeteende, exakta versioner, korrekt rådata, självständig observationskontroll och reproducerbar körning krävs för påstådd fungerande funktion.
8. **Ingen arkitekturlåsning vid en demonstrationsincident:** ingen central klass ska behöva känna till `client`, `gateway`, `server`, en speciell `client-route`, enbart `PingApp` eller en viss nätverksgeometri.
9. **Inget lappverk:** inga växande `if protocol == ...`-kedjor i huvudcontrollern, ingen duplicerad protokollsemantik i olika lager, inga förtida generella pluginramverk utan testfall och inga massproducerade tomma adaptermoduler.
10. **Oberoende av produktnamn:** produktnamnet deklareras på ett enda ställe i produktkonfigurationen. Applikationens klasser, paket, API:er och grundläggande arkitektur får inte hårdkoda ett historiskt namn.

### 1.1 Bindande webbläsarkrav och miljöanpassad E2E-grind (2026-12-06)

**Produktkompatibilitet:** Sim ska fungera i **Google Chrome, Chromium och Mozilla Firefox** på Linux. Kravet gäller den verkliga lokala applikationen, inklusive topologi, typad konfigurering, import, Save/Open, körning, evidens och användarinteraktion. Browser-specifika avvikelser ska dokumenteras och korrigeras; stödet för alla tre är produktmålet, inte en rätt att hoppa över en misslyckad testad webbläsare.

**Godkänd lokal webbläsargrind:** För varje relevant lokalt GUI-/E2E-prov räcker **ett (1) godkänt verkligt automatiserat test i valfri tillgänglig Google Chrome, Chromium eller Mozilla Firefox**. Codex ska före körningen undersöka vilka av de tre som finns i miljön, använda en tillgänglig webbläsare och köra det riktiga applikationsflödet där. Ingen särskild webbläsare har företräde som krav för denna gemensamma grind. En fungerande Chromium- eller Firefox-körning är **lika giltig som Chrome** för grinden.

**Obligatorisk fallback, inget Chrome-lås:** Om Google Chrome saknas men Chromium eller Firefox finns, **MÅSTE** Codex testa i Chromium eller Firefox i stället för att avstå, hoppa över eller markera GUI-grinden blockerad. Om testharnessen är Chrome-hårdkodad ska den anpassas med webbläsarval/fallback inom samma PR, utan parallella lappverk eller falska PASS. Ett installerat Chromium får inte underkännas för att binären `google-chrome` saknas; samma princip gäller Firefox.

**Rapportering och bevisgräns:** Ange faktisk webbläsare, version, testsuite, commit-SHA, antal PASS/FAIL/SKIP, eventuella skärmbilder/loggar och vad som faktiskt prövades. **Ett PASS i en webbläsare godkänner den gemensamma lokala E2E-grinden, men bevisar inte automatiskt att de två andra fungerar.** För slutligt tre-webbläsarstöd krävs separat representativ kompatibilitetsverifiering över alla tre när respektive miljö är tillgänglig. DOM-unit-/syntaxkontroll ersätter aldrig webbläsar-E2E, och webbläsar-E2E ersätter aldrig riktiga OMNeT++/INET-prov.

**BLOCKED endast efter faktisk tillgänglighetskontroll:** Endast om ingen av de tre webbläsarna kan köras, eller om ingen användbar testdrivrutin kan fås att fungera efter rimliga åtgärder, får den lokala webbläsargrinden rapporteras som `BLOCKED_ENVIRONMENT`, med exakt orsak och undersökta alternativ. Saknad Chrome **ensamt** är aldrig blockerare. Gör inte onödiga installationer av ytterligare browsers enbart för att få Chrome-specifikt namn på ett redan godkänt lokalt prov.

### 1.2 ABSOLUT OCH PERMANENT FÖRBUD MOT GISSADE NÄTVERKSFAKTA (användarbeslut 2026-12-06)

**INGA GISSNINGAR FÅR SKE.** Detta är ett överordnat, bindande och permanent produkt-, import-, arkitektur- och Codex-krav. **Automatisk nätverkskonstruktion genom gissningar är förbjuden utan undantag.** Förbudet gäller import och migrering från alla format, GUI, AI-/LLM-förslag, kodgeneratorer, adapter-/modellbindningar, automatisk layout, scenarioverktyg, konfiguration, kompilering och exekveringsförberedelse. Inte ens hög statistisk säkerhet, namnlikhet, närhet i ett diagram, en nätverkskonvention eller ett plausibelt standardvärde räknas som källa.

1. **Förbjudet:** hitta på eller härleda saknade enheter, interface, portar/portindex, kablar, kabeländpunkter, anslutningssätt, MAC-/IP-adresser, prefix, gateways, VLAN, routes, routinggrannar, protokollkonfiguration, ACL/NAT, radio-/kanalinställningar eller andra tekniska nätverksfakta ur gissningar. En importerad rad som visar `A — B` belägger endast den relation som uttryckligen står där, **inte** vilka portar, ledningar, medier eller INET-gates som används.
2. **Källkrav:** Varje skapat eller förändrat kanoniskt nätverksfaktum måste kunna spåras till en uttryckligt angiven originaluppgift (filhash och källplats när sådan finns), ett uttryckligt registrerat användarbeslut eller en **dokumenterad, deterministisk, entydig transformation** som följer av dessa uppgifter utan nya antaganden. Saknas belägg får faktumet inte skapas, ens i en "smart" importförhandsgranskning. En AI-genererad sannolikhetsbedömning är aldrig belägg.
3. **Ofullständiga eller motstridiga underlag:** Markera `UNKNOWN`, `MISSING_SOURCE` eller `CONFLICT` i dokumentation/förhandsgranskning, visa exakt vilket underlag som saknas och begär uttryckligt besked. Ingen tyst komplettering, gissad standardkonfiguration, fabricerad port eller tyst bortfiltrering av blockerande rader. Tillåt dokumentationsvy för bekräftade uppgifter; **blockera import till körbar fysisk/teknisk nätverksmodell** där nödvändig faktakälla saknas. Ingen delvis konstruerad topologi får felaktigt framställas som komplett.
4. **Automatiskt är inte detsamma som gissat:** Automatisk igenkänning av **entydigt** deklarerade fält, säker normalisering, validering och koordinatfri graf-/ELK-layout är tillåtna om källfakta bevaras. Automatisk layout får endast placera redan bekräftade objekt och visuellt representera faktiskt dokumenterade relationer; den får aldrig skapa portar, kablar, adresser eller protokollfakta. Tvetydig kolumnmappning eller motstridiga identifierare kräver användarens explicita beslut.
5. **Körmotorns beteende:** Verkliga OMNeT++/INET-observationer (t.ex. dynamiskt inlärda MAC-adresser eller DHCP-tilldelningar) får redovisas som **motorobservationer**, inte påstådda källdokumentfakta. Tekniskt dokumenterade förval i en **uttryckligen vald** motorprofil får bara behandlas som identifierade motorstandardvärden, aldrig som påstått dokumenterade nätverksuppgifter; får inte dölja en saknad obligatorisk användar-/källkonfiguration.
6. **Grind för import, Save/Open och exekvering:** Separat förhandsgranskning, källspårning, explicit användargodkännande, atomisk tillämpning och negativtester är obligatoriska. Testa saknad fysisk port, saknad kabelände, okänd gateway, tvetydiga tabeller, motsägande källuppgifter och koordinatfri import. Varje fall måste bevara original/arbetsyta och stoppa berörd nätverkskonstruktion utan gissning; dokumentation som inte kan köras ska märkas `DOCUMENT_ONLY` eller `BLOCKED`.
7. **Styrningsregel:** Ingen agent, Codex-körning, designplan, refaktorering, PR, AI-modell eller senare automatisk funktion får tolka om, kringgå, göra undantag från eller försvaga detta förbud. Ändring kräver ett **nytt uttryckligt beslut från användaren**; tyst godkännande, grön CI, teknisk bekvämlighet eller existerande kod räcker aldrig.

## 2. VAD ”ANVÄNDA HELA OMNeT++/INET” BETYDER — UTAN HALLUCINATION

**Motor och modellbibliotek har olika roller.** OMNeT++ erbjuder diskret händelsesimulering, simuleringsklocka, NED-komposition, schemaläggning, körmiljö och registrering av resultat. INET erbjuder nätverksmodeller, inklusive men inte begränsat till:

- Ethernet och andra länklagertekniker, switching, bryggning, VLAN och STP/RSTP där installerad modell har verifierats.
- IPv4, IPv6, ARP/Neighbor Discovery, ICMP, multicast och relaterade funktioner.
- TCP, UDP, applikationsmodeller, köer, trafikgenerering och kvalitets-/prioriteringsmodeller.
- Statisk och dynamisk routing som RIP, OSPF och BGP samt andra av installerad version faktiskt tillhandahållna routingmodeller.
- PPP, trådlösa nät som IEEE 802.11, radiomedier, kanaler, mobilitet, störningar och signalmodeller.
- MPLS-/DiffServ-/TSN-/MANET- och andra tillgängliga moduler, i den omfattning just den valda källversionen och konfigurationen stöder.
- INET:s egna observerbara signaler, statistiker, visualiseringsmoduler och exempel.

Detta är en **upptäckts- och utbyggnadsrymd**, inte en verifierad funktionslista i den nyskapade appen.

Skapa ett **versionsbundet kapabilitetsinventarium** genom att undersöka **den faktiska installerade INET-källan, NED-typerna, modulparametrarna, dokumentationen, beroenden, byggflaggorna och exempelscenarierna**. Varje kandidat ska få tydlig status:

- `DISCOVERED_UPSTREAM`: typen finns i den undersökta källan; ännu ingen fungerande Sim-bindning.
- `BINDING_IMPLEMENTED`: konfigurationsbindning finns men är ännu inte verkligt körverifierad.
- `MODEL_COMPILES`: NED/INI laddas/byggs utan relevant fel; nätverksutfall är fortfarande obevisat.
- `ENGINE_TESTED`: faktiska motorobservationer finns, men produktens fulla användarflöde är ännu inte nödvändigtvis verifierat.
- `SCENARIO_VERIFIED`: specificerat positivt, negativt och orsaksbundet scenario passerar med råbevis på exakt version/revision.
- `UI_TRAINING_VERIFIED`: verkligt GUI-flöde för åtgärd, omkörning och diagnos passerar.
- `UNSUPPORTED`, `INCOMPATIBLE`, `UNKNOWN` eller `BLOCKED`: begränsningen är synlig, motiverad och aldrig en tyst fallback.

Modulens existens, en NED-parserträff eller att INET:s hemsida nämner protokollet får **aldrig** upphöjas till `ENGINE_TESTED`. Skillnader mellan protokollversioner, standarddelmängder och distributioner ska redovisas.

**Avancerat läge:** en kunnig användare ska på sikt kunna arbeta med godkänd, explicit NED/INI-konfiguration för ytterligare installerade INET-moduler även innan alla dessa fått ett fullständigt specialiserat formulär. Detta ska vara en tydligt isolerad **expertväg**, med validering, versionsbindning, revisionsspår, säkerhetsgränser och ärlig status. Den får inte kringgå dokumentets sanning eller användas för att dölja brister i normal-UI.

## 3. VERSIONER, BEROENDEN OCH LICENS

**Initial referensbas:** OMNeT++ 6.4.0 och INET 4.7.0, därför att INET 4.7.0 enligt officiell release kräver OMNeT++ 6.4 eller senare. Detta är en **pinnad testbas**, inte en arkitektonisk låsning till just dessa versioner. Uppgraderingar sker genom separat versions-/kompatibilitetsmatris och verkliga regressioner; aldrig genom att anta att en ny minorversion är kompatibel.

Verifiera källrevision och byggidentifiering, faktisk `opp_run`, laddade relevanta bibliotek, NED-sökvägar, byggfunktioner och processens exakta kommandorad. Filhash, versionssträng, Git-källstatus och faktiskt laddat bibliotek är **olika bevis**. En inspelad kommandorad eller två SHA-256-värden är inte självständigt bevis för processens hela binäridentitet.

**Fast produktbeslut 2026-12-13 – gratis och icke-kommersiell Sim:** Sim utvecklas och tillhandahålls endast för kostnadsfri, icke-kommersiell användning. Kommersiell användning, konsultdrift och kommersiella distributionslicenser ingår **inte** i produktomfattningen, P1:s exitvillkor eller den aktiva utvecklingskön. Ett framtida ändrat användningsomfång kräver ett nytt uttryckligt ägarbeslut. OMNeT++ Academic Public License 1.1 och INET 4.7.0:s LGPLv3 samt övriga komponenters faktiska licensvillkor ska fortfarande följas i den avsedda icke-kommersiella användningen och vid eventuell spridning: bevara notiser, motsvarande källkod och relevanta rättigheter för modifierade bibliotek. Scope-beslutet är ingen ny licens eller generell dispens från dessa villkor, men kommersiell licensiering och ett särskilt distributionsprojekt ska inte blockera teknisk P1-acceptans.

Officiella uppslagskällor och kontrollpunkter:

- https://inet.omnetpp.org/docs/4.7/users-guide/index.html
- https://inet.omnetpp.org/docs/4.7/api/index.html
- https://inet.omnetpp.org/docs/4.7/users-guide/ch-routing.html
- https://inet.omnetpp.org/docs/4.7/users-guide/ch-ethernet.html
- https://doc.omnetpp.org/manual/index
- https://doc.omnetpp.org/manual/ch-embedding
- https://omnetpp.org/intro/license

## 4. ÖVERGRIPANDE ARKITEKTUR — RIKTNING, INTE TOMMA KLASSNAMN

Följande är bindande **ansvarsgränser**. Exakta modulnamn och processgränser prövas med fungerande kod och dokumenterade arkitekturbeslut (ADR). Ingen får generera tjugo tomma klasser för att checka av diagrammet.

```text
[Local Linux browser UI (Chrome / Chromium / Firefox) / Topology / Inspector / Import / Training]
                         |
              [Application Commands]
                         |
          [Versioned NetworkDocument] ------ [ViewLayout]
                         |
     [Semantic Validator + Capability Resolution]
                         |
        [INET Model/Module Binding Registry]
                         |
         [NED/INI/Assets Compiler + Audit]
                         |
               [Engine Control Boundary]
                         |
       [OMNeT++ Simulation Kernel + INET Models]
                         |
      [Raw Signals / Events / Tables / Scalars / Vectors]
                         |
             [Evidence + Replay/Projection]
                         |
              [Incident/Training/Reports]
```

### 4.1 Domänmodellen: `NetworkDocument`

Enhetlig, versionshanterad och oberoende av GUI och specifika NED-importsträngar. Minst följande koncept måste kunna uttryckas eller få en tydlig utbyggnadsväg: 

- Enheter, kapslade enhetskomponenter, hårdvaruliknande slot-/portrelationer, identiteter och explicita användarval av modellprofiler.
- Fysiska interface och logiska interface med korrekt ägarskap, föräldrarelationer och källreferenser.
- Fysiska punkt-till-punkt-förbindelser, delade medier, trådlösa radio-/kanalrelationer och skilda logiska overlay-/tunnelrelationer.
- L2-domäner, VLAN-medlemskap/taggning, bridging, spanning-tree-konfiguration, samt tydlig skillnad mellan dokumenterad avsikt och faktiskt stöd i INET.
- IPv4/IPv6-adresser, VRF-/routinginstanser, statiska vägar, dynamiska protokoll, grannar och policyanspråk där avsedd semantik kan fastställas.
- Applikationer, testtrafik, tidpunkter, felinjektioner, komponenttillstånd och verifieringsplaner.
- Okända eller ännu ej stödda egenskaper bevarade som **dokumenterad källa**, aldrig tyst ignorerade exekverbara egenskaper.

Alla referenser ska vara typade och stabila; enbart ett `id` utan ägarscope får inte misstas för ett globalt unikt interface. Schemafel, dubbelidentifierare, felaktiga korsreferenser och inkonsekventa konfigurationer ska ge kontrollerade fel. En validerad dokumentmodell innebär **inte** automatiskt körbar modell.

Kanoniska nätverksfakta får inte innehålla obligatoriska `x/y`, färg, vyzoom eller draggposition. Dokumentets sanningsrevision och dess semantiska hash ska skiljas från visuellt utseende.

### 4.2 `ViewLayout` och presentationslagret

Placering, zoom, grupper, etikettposition, valda paneler och visuell organisering tillhör ett separat dokument. Ändrad vy får inte ändra, härleda eller skapa portar, kablar eller routing. Automatisk layout kan misslyckas utan att själva nätverksdokumentet går förlorat.

### 4.3 Kapabilitetskatalog och modellbindningar

Upptäck verkliga upstream-moduler, deras NED-typ, gränssnitt, parametrar, submodulrelationer, nödvändiga beroenden och eventuell modellspecifik konfiguration. Registrera **typade bindningsbeskrivningar** som kopplar neutral avsikt till verklig INET-konfiguration. En modellprofil får inte vara ett hårdkodat ”host/router/switch”-tak. Profiler är bara testade kompositioner ur en större katalog.

Varje bindning ska ange: versionskrav, källreferens, tillämpliga enhets-/interface-/protokolltyper, obligatoriska beroenden, parameter-/configschema, inkompatibla kombinationer, NED/INI-artefakter, observerbara signaler, begränsningar och verifierade fall. Detta betyder inte att ett allmänt JSON-schema automatiskt förstår NED-modulens semantik; semantiska validerare och verkliga integrationsprov krävs fortfarande.

**Införande av en protokollfamilj:** registrera dess versionerade källschema i
`capabilities/fact-model-v3.json`, eventuella källsemantiska regler och en
versionsbunden adapter med oberoende källoracle för varje effekt. Deklarera
beroenden, ägda NED/INI-fält, eventuella produktmoduler och kända
kombinationsbegränsningar. Källschemat ska finnas före exekvering.
Verifiera positiva, negativa och kausala fall i den riktiga motorn och bind
råbevis och replay till samma revision. En syntetisk adapter prövar kärnans
utbyggnadsgräns och styrker inget nätverksbeteende. Lägg inte till
protokollgrenar i den gemensamma kompilatorn.

**Fail closed:** en begärd exekverbar egenskap utan bindning eller ofullständig mapping får `UNSUPPORTED`/`BLOCKED`, inte en tyst avskalad simulering. En valfri dokumentationsuppgift får lagras utan att exekveras, men detta måste synas i UI, kompilatorrapport och körmanifest.

### 4.4 Generell kompilering till NED/INI

Separera **topologikomposition**, **modul-/interface-/gate-mappning**, **adress-/routingkonfiguration**, **protokollspecifik bindning**, **applikationer/trafik** och **mätinstrumentering**. Kompilatorn ansvarar för att översätta explicit, semantiskt validerad avsikt till INET:s förväntade artefakter — **inte** för att simulera vad som händer.

Kompilatorn ska skapa deterministiska, granskbara NED/INI- och externa konfigurationsfiler samt en maskinläsbar `compile-manifest` med källhash, modulbindningar, explicit stöd/ej-stöd, gate-/interfacekarta och verkliga beroenden. Ingen `GeneratedNetwork`-text eller fast gateindex får dölja antaganden om alla framtida enhetstyper; kompositionsstrategin ska styrkas mot konkreta olika upstream-NED-profiler.

Inga strängkonkatenerade användarvärden får kunna injicera NED/INI-syntax obemärkt. Validera, escapa och typkontrollera per kontext. Ändrade INET-versioner ska kunna ha andra bindningar utan att nätverksdokumentets identitet måste förändras.

### 4.5 Motorgräns och verklig tid

En avgränsad process-/runtimekomponent äger **en riktig OMNeT++-session**, dess livscykel, seed, simulerad tid och motorprocessens resurser. Stöd inledningsvis bevisad `run/stop/restart` med isolerade körkataloger. Arkitekturen ska även ge en tydlig väg till `pause`, `step`, `runUntil`, inspektion och kontrollerade konfigurationsändringar **via riktig OMNeT++-styrning** när den specifika tekniken verifierats.

Om interaktiv stegning kräver inbäddning i C++ eller en särskild `cEnvir`-baserad runner ska en smal, separat native engine bridge utvärderas och genomföras med reella tester. En process som bara kör om från början får **inte** beskrivas som pauserad live-simulering. GUI får aldrig äga en konkurrerande simuleringsklocka eller ersätta motorns eventkö.

**Körändringar måste klassificeras:** `LIVE_MUTABLE_VERIFIED`, `REQUIRES_REINITIALIZATION`, `REQUIRES_RECOMPILE`, `UNSUPPORTED`. Statiska eller initieringsbundna INET-parametrar får inte ”ändras live” i GUI utan faktiskt motsvarande motormutation. Ett före-/efter-test med två riktiga omkörningar är tillåtet men benämns inte live stepping.

Processen startas med argumentlista, kontrollerad arbetskatalog, explicit miljö, timeout, minnes-/diskbudget och korrekt processträdshantering. Motorfel, felaktig modell, timeout, avbrott och observerat nätverksfel är separata statusar.

### 4.6 Observerbarhet, inspektörer och källsanning

Utforma en generell **observationsmodell**, inte en parser som antar att all verifiering handlar om `PingApp`. Råa OMNeT++-/INET-signaler, eventlogg, scalar/vector, packet-/drop-spår, routing-/neighbor-/MAC-tabeller och modulspecifika tillstånd ska bevaras med sin faktiska källa, simulerad tid, modulidentitet och begränsning.

Använd i första hand upstream-gränssnitt som är dokumenterade och observerbara i den valda versionen. Textloggparsning är en namngiven, versionsbunden fallback och får inte tyst användas som ett allmänt stabilt API.

Normalisera bara det som går att bevisa. Visningen får göra härledningar, men de märks `DERIVED` och länkas till råobservationer. Okänt resultat är **okänt**, inte ”ingen paketförlust”. Tom routingtabell eller 0/0 är inte framgångsrik kommunikation.

Bygg protokollspecifika **inspektörs-/observationsadaptrar** där det finns verkliga användningsfall: interface-status, MAC-/ARP-/NDP-tabeller, IPv4/IPv6-route, OSPF-neighbor/LSDB, BGP-session/routes, STP-porttillstånd, TCP-sessioner, DHCP-leases osv. Visa endast data som modellen faktiskt exponerar; ingen fabrikerad CLI eller falsk Cisco-/Fortinet-utskrift.

### 4.7 Scenario- och träningssystem

Scenarier ska vara **data och typade operationer**, inte hårdkodade ID:n i en central controller. Ett scenario beskriver: initial giltig konfiguration, incidenttext, relevanta fel/felorsaker, tillåtna elevåtgärder, observerbara effekter, negativa kontroller, acceptansorakel och rapportkrav.

Ett scenario måste kunna gälla helt andra enheter och protokoll än första demonstrationsfallet. En felinjektion ska tillämpas på verklig modellkonfiguration eller på en verifierad runtime-mutator; den får inte ersätta nätverkshändelser med syntetiska facit.

**Två sanningar hålls isär:** vad simulatormotorn faktiskt visade och elevens diagnos. Scenarioacceptans är en separat kontroll av de observerade fakta mot ett testbart orakel, inte en ersättning för rådata.

### 4.8 Projekt, lagring och evidenslivscykel

Separera `NetworkDocument`, valfri `ViewLayout`, användarens åtgärdshistorik, scenarioinstans, körningar och råbevis. Save/Open ska vara atomiska och versionshanterade; öppning ska validera projektet innan aktivt tillstånd ersätts. Ingen tyst förlust av okända dokumentationsfält, historiska projekt eller refererade körningar.

Varje körning får unik identitet, immutable snapshot, manifest, exact-version-bindning, SHA-256, fullständig processstatus och explicita resultat. Lagringstak måste vara **återhämtningsbara**, men ingen körbevisfil får automatiskt raderas utan en kontrollerad policy. Skilj inventering, integritetskontroll, verifierad export, referensanalys och explicit rensning. Arkivering är aldrig bevis för att en simulering var nätverkstekniskt korrekt. Denna regel gäller originala Sim-körningar och deras råbevis. Den begränsar inte riktad rensning av Codex egna verifierade temporärkopior, cachefiler eller reproducerbara byggartefakter; sådan miljörensning styrs separat av §8.2.

Krasch, avbrott, diskbrist och ofullständigt manifest ska ha definierad återhämtningsväg utan att originalbevis tyst ersätts eller gamla projekt görs oläsbara.

### 4.9 BINDANDE BESLUT: AUTOMATISK DOKUMENTIMPORT OCH KOORDINATFRI TOPOLOGIVISUALISERING (2026-12-06)

**BESTÄLLT PRODUKTMÅL – avgränsade delar integrerade genom PR #3; inte generellt färdigställt.** **Prioritets- och startvillkor:** den automatiska importen är en framtida avtalad produktfunktion, men nästa uppdrag är först en **appomfattande arkitekturprövning och nödvändig komplettering mot hela visionen enligt §6.1**, INTE en importcentrerad arkitekturgranskning. Import-Fas A/B påbörjas först efter att det övergripande fundamentet visats tillräckligt generellt och arkitekturkritiska blockerare rättats. Arkitekturacceptans betyder **inte** att alla planerade protokoll redan är färdigimplementerade. Sim ska automatiskt kunna tolka **entydigt dokumenterade** nätverksobjekt och förbindelser i strukturerade dokument (initialt CSV/XLSX/ODS, inklusive flera ark och filer), föreslå en källspårbar importkandidat och **efter användarens godkännande automatiskt visa en graf med noder och endast dokumenterade länkar, utan X/Y-koordinater i källdokumentet**. Detta är ett generellt produktkrav, inte specialkod för två Excel-arbetsböcker och inte en ny simulator.

**Tre funktioner får ALDRIG förväxlas:**

1. **Dokumenttolkning:** säkert identifiera explicita tabeller/kolumner för enheter, interface, dokumenterade anslutningar, zoner och stödda uppgifter. Användaren ska normalt **inte behöva handskriva intern v3-JSON, `properties`, `references`, NED-gates eller INI** för att importera vanligt kalkylblad. Strikt JSON kan behållas som separat expert-/kanoniskt format.
2. **Topologivisualisering:** efter godkännande skapa grafisk placering och streck för **faktiskt uttryckta** enhetsrelationer. Detta är en dokumentationsvy, inte konstruerad fysisk nätverksinfrastruktur. Grafisk layout får endast ändra `ViewLayout`; den kan utgå från dokumenterade zoner/rank som **presentationsuppgifter** men aldrig för att sluta sig till nätverksfakta.
3. **Körbar OMNeT++/INET-topologi:** kräver uttryckliga verkliga portändpunkter, motorbindningar och nödvändiga tekniska inställningar. Dokumentet `A ↔ B` belägger en **enhetsrelation**, men inte `A.ethg[0] ↔ B.ethg[0]`, medium eller gate-index. Management-/VLAN-interface är inte automatiskt fysiska kabelportar. Ingen automatisk gissad konvertering till en körbar länk; `DOCUMENT_ONLY`/`BLOCKED` när underlag saknas.

**Arkitekturkontrakt (ingen parallell modell, ingen lappverksmotor):**

- **Enda kanoniska sanningskälla:** `NetworkDocument v3` med `elements`, `relations`, `facts`. `ImportInspection → ImportCandidate → Explicit Apply` är en temporär, källspårbar granskningskedja; `ImportCandidate` blir **inte** en alternativ bestående graf eller en ny simuleringsmotor. Efter godkännande uppdateras en enda v3-revision atomiskt. `ViewLayout` och `EngineIR` förblir strikt separata.
- **Dokumenterad enhetsrelation:** utforma en **namngiven, typad och icke-exekverbar** v3-relationssort (förslagsnamn `network.documented-connection`; besluta namn först efter schema-/migrationsgranskning), med stabila referenser till redan existerande enheter och belagd ursprungscell. **Använd aldrig `network.physical-link` för okända fysiska portar.** Relationer utan INET-bindning visas i dokumentationsläge; de får inte tyst utelämnas ur en föregivet fullständig INET-topologi.
- **Befintliga gränser ska återanvändas:** den säkerhetsbegränsade CSV/XLSX/ODS-parsern och inspektions-API:t, v3:s schema-/referensvalidering, projektets revisions-/Save/Open-mekanism och `EngineIR`/versionsbundna INET-bindningar. Fysisk kompilering ska **fail closed** för icke-exekverbara relationssorter; ingen dold fysisk länk, inget bortfiltrerat dokumentationskrav och ingen implicit NED-profil från enhetens namn.
- **Layout endast i presentationslagret:** föredra beprövad lokal, offlinekörbar **ELK/elkjs** eller välmotiverad likvärdig layoutteknik framför en egen omfattande algoritm. Beräkna automatiskt den första vyn **efter godkänd import**, utan automatisk Save. Samma nod-/relations-ID:n, antal och semantiska hash före/efter layout; validera Worker-svar, fel, timeout, överlapp/kabelgeometri och stale-snapshot. Befintliga manuella placeringar bevaras tills användaren uttryckligen begär omlayout. Layoutfel får inte förstöra dokumentet.
- **Två tydliga visuella sanningsnivåer:** enhetsrelation på dokumentationsnivå visas t.ex. med **streckad linje, label/legend och klickbar källhänvisning**; verklig explicit fysisk INET-kabel har separat representation och portändpunkter. Skillnaden ska synas även utan färgseende. Ingen grafisk närhet, liknande IP/subnet, namngivning, zon, länktyp eller AI-sannolikhet får skapa nätverksrelationer.

**4.9.1 BINDANDE ARKITEKTURBESLUT: TVÅ STRIKT ÅTSKILDA ANIMATIONSLÄGEN (användarbeslut 2026-12-07)**

1. **Dokumentationsillustration (`DOCUMENTED_CONNECTIVITY_ONLY`):** Vid en granskad `DOCUMENTATION_ONLY`-import får UI visualisera eller stegvis lysa upp endast uttryckligen källbelagda noder och relationer i den kanoniska grafen. Detta är en **schematisk läsning av dokumentet**, inte en trafikobservation, nåbarhetskontroll eller nätverkssimulering. Vyn ska tydligt och ständigt ange `ICMP-paket skickade: 0` eller motsvarande samt `ingen motorkörning`. Inga paketikoner, falska överföringshändelser, fördröjningar/RTT, TTL, hops som verkligt forwardingbevis, paketförlust, leveransstatus, ARP/VLAN/routingtillstånd eller resultatet ”ping fungerar” får skapas ur denna graf. En ritad relation utan dokumenterade portändpunkter får **aldrig** uppgraderas till en fysisk INET-kabel.
2. **Motorbaserad paketanimation (endast bekräftad OMNeT++/INET-evidens):** Faktiska datapaket, deras överföringssteg, avsändare/mottagare och simulerade tidpunkter får animeras som **verkligt observerad simulering** bara när ett kontrollerat, versions- och körningsbundet underlag styrker just dessa händelser och deras identifierade ändpunkter. Kräv identifierbar run-/scenario-/modellrevision, motorversion, faktisk trace-/råobservation och giltig mappning mellan observerad motoridentitet och de ritade objekten. Om rådata bara visar aggregat, en slutstatus eller ofullständiga steg får UI visa just det – **inte gissa mellanliggande paketväg, tider eller trafik**. En animerad uppspelning av inspelad motorevidens får inte felmärkas som interaktiv live-motorkörning.
3. **Ingen övergång utan uttrycklig modellkomplettering:** Att dokumentationsgrafen innehåller en kedja A–B–C ger inte exekverbar NED/INI, gränssnitt, portar, gates, MAC/IP-konfiguration, VLAN, routes eller lyckad paketrouting. Riktig paketanimation kräver separat, explicit fysisk modell, verifierad kompilering/körning och relevant motorevidens. Ingen automatisk ”simuleringsknapp” får skapa sådana fakta, och ingen JavaScript-/Python-skuggsimulator får ersätta INET.
4. **Förändringar och fel ska städas säkert:** Val av nytt dokument, ny käll-/målpunkt, omritning, avbruten uppspelning, ändrad källrevision eller motorkörning får inte lämna kvar en animation som ser ut att höra till aktuell data. Visuella effekter får inte skriva till `NetworkDocument`, motorprotokoll, bevisarkiv eller faktiska testresultat. Typ av illustration, källidentitet och bevisnivå ska vara synliga även utan att förlita sig på färg.
5. **Negativa acceptansprov krävs:** Verklig browser-E2E ska bekräfta att en dokumentationsillustration går att starta och avbryta men **inte** anropar motor-/probe-API, skapar paketmarkörer, hävdar nätverksleverans eller muterar källan; ändrat underlag ska ogiltigförklara gammal illustration. För riktig paketanimation ska tester separat bekräfta att saknade/felaktiga motorhändelser, fel run-/revisions-ID och ofullständig endpoint-mappning leder till `BLOCKED`/tydlig begränsning, aldrig påhittad trafik. Ett lyckat dokumentationsprov är aldrig motorbevis.

Detta beslut preciserar §1, §1.2, §4.5–4.6 och §4.9; det reducerar **inte** produktmålet om framtida riktiga, motordrivna nätverksprober och paketanimationer.

**Normalt dokumentimportflöde – måste bli användbart:**

1. **Välj filer → säker inspektion:** stödda format, flera ark, rubriker, rad-/cellinnehåll; skydd mot stora/korrupta ZIP/XML, arkivbomber, externa referenser, ogiltig encoding, formler och makron. Inga formler körs.
2. **Automatiskt föreslå entydiga kolumnmappningar:** versionsbundna, testbara deterministiska regler och explicita identiteter. Oklara rubriker, dubbletter, motsägande källor, brist på obligatoriska ID:n och osäkra tolkningar ska begära användarval, **aldrig** bli påhittade fakta. AI får inte utgöra faktaauktoritet eller skapa preliminära gissade nätverksfakta.
3. **Granska kandidat och konflikter:** användarvänliga kolumn-/bladval och ValueMaps, valbara sparade **uttryckligen godkända** mappningsprofiler; visa alla relevanta blockerande källrader, även stödlösa kolumner. Spåra filnamn, SHA-256, ark, rad, cell, explicit transformation och identitetsval. Inget tyst bortfall eller osynlig delimport.
4. **Preview → uttryckligt Apply → automatisk första layout → separat Save:** förhandsvisning muterar inte arbetsyta. Samtliga referenser och gränser valideras. Aplicering förutsätter godkännande och oförändrad workspace-revision samt sker atomiskt. Avbrott/fel/konflikt ändrar varken aktiv graf, layout eller sparat projekt. Efter godkänd import ritas dokumenterade noder/kanter direkt; Save är ett senare separat kommando.
5. **Explicit komplettering för verklig simulering:** nödvändiga okända tekniska uppgifter begärs från användaren och källförs efteråt. Ny fullständig validering, `EngineIR`-projektion och verkligt motortest krävs; ett diagram- eller importtest bevisar aldrig fysisk simulering.

**Genomförande i etapper, utan nya parallella modeller:**

- **Fas A (första bevisbara leveransen):** entydiga vanliga tabeller → källspårad dokumentationsgraf → normal-UI utan intern JSON → visuell automatisk första layout utan X/Y → atomisk Apply och separat Save/Open; detta måste fungera **även när alla fysiska portändpunkter saknas**.
- **Fas B (professionell bred användning):** andra rubriker/kolumnordningar, flera dokument/ark, sparade mappningsprofiler, motsägande källor, zoner, etiketter, ringar och redundanta länkar, större grafer, manuell omlayout, användbar konfliktgranskning och verklig Linux-browser-E2E.
- **Fas C (godtycklig PDF/fritext/bild):** **inte** ett utlovat universellt automatiskt stöd och inte ett dolt beroende till A/B. Kräver separat användarbeslut, hotmodell, faktiska verifieringsfall och manuell källvalidering. Ingen universell korrekthetsgaranti eller AI-gissning.

**Externa designreferenser, inte resultatbevis för Sim:** N2G (tabeller/XLSX→diagram), diagrams.net/draw.io (CSV→diagram), NetBox Topology Views (dokumenterade anslutningsrelationer), ELK/elkjs (automatisk layout) och `Northsw-spec/YadiLab_legacy` (import-UX och ELK-implementation). Utvärdera dem som principer; kopiera inte Legacy-motor eller otillåten tredjepartskod. Licens- och källkodskontroll krävs. Externa referenser: https://n2g.readthedocs.io/en/latest/data_plugins/xlsx_data.html ; https://www.drawio.com/docs/manual/insert/insert-from-csv/ ; https://github.com/netbox-community/netbox-topology-views ; https://eclipse.dev/elk/ ; https://github.com/kieler/elkjs .

**Svårighet och bevisgräns:** tydlig tabell→enhetsgraf är relativt okomplicerad, men flexibilitet/UX/källkonflikter är svårt och godtycklig fritext är mycket svårt. Ingen subjektiv 0–10-bedömning, ett enda testdokument eller ett ritat diagram får räknas som korrekthetsbevis.

**Obligatorisk designgrind före implementation:** redovisa relationstyp, explicit proveniens, normal UI:s käll-/konfliktschema, hur icke-körbara relationer fail-closed-blockeras i `EngineIR`, layout-/revisionens invarianta krav och positiva/negativa testfall. Misslyckas grinden, rätta ansvarsgränsen innan ytterligare kod/format stöd. **Inga specialfall för exemplens filnamn eller kolumnkombinationer.** §1.2:s permanenta gissningsförbud kan bara ändras efter nytt uttryckligt användarbeslut.

### 4.10 Lokal Linux-webbapp och användarupplevelse

Designmålet är en **fullständig grafisk nätverksarbetsyta** med Legacy-inspirerad visuell identitet: fri topologi, portar, kopplingar, grupper, nodpalett, egenskapsinspektör, konfigurationsdialoger, routing-/switching-/radioinspektörer, scenarioverktyg, körkontroller, simulerad tid, observationer och incidentrapport.

Gränssnittet ska kunna visa enheter utifrån registrerade kapabiliteter i stället för en statisk trepostersmeny. Saknade modellbindningar ska markeras ärligt. Samma enhet får ha flera interface-/protokollkombinationer när INET faktiskt stöder kompositionen. GUI får inte innehålla nätverksprotokollsemantik som borde finnas i validering eller motorbindning.

Visa **äkta** live-tillstånd endast när engine bridge stöder det. Annars erbjuds tidsstämplade observationsfiler och verkliga separata omkörningar med tydlig skillnad. Appen körs lokalt på Linux och öppnas via loopback i Google Chrome, Chromium eller Mozilla Firefox. Backend, projektdata, loggar och motorprocesser förblir lokala. Leveransen ska ha ett definierat installations-, start-, stopp-, uppgraderings- och datahanteringsflöde, tillgänglig UI och grundläggande prestandatest. Native desktoppaketering är inte obligatorisk för denna produktversion.

## 5. KVALITET: INGET FALSKT PASS, INGEN FALSK PROTOKOLLKAPACITET

Alla test- och evidenspåståenden ska separera dessa nivåer:

- `SCHEMA_VALID`: struktur och typkrav kontrollerade.
- `DOMAIN_VALID`: semantiska korsreferenser och explicit avsikt kontrollerade.
- `SOURCE_BOUND`: exakt upstream-modell identifierad med versionsanknytning.
- `GENERATED_NOT_RUN`: NED/INI-konfiguration genererad.
- `MODEL_COMPILED_OR_LOADED`: modellen kan laddas/kompileras — inte nätverksbevis.
- `ENGINE_EXECUTED`: faktisk kompatibel OMNeT++/INET-process genomförd.
- `OBSERVATION_INTEGRITY_VALID`: råobservationerna överensstämmer internt och har korrekt koppling till körningen.
- `SCENARIO_ACCEPTED`: oberoende, specifikt orakel har jämfört rådata, route-/protokolltillstånd och avsedd konfiguration.
- `TRAINING_ACCEPTED`: relevant faktisk användaråtgärd och rapport har E2E-verifierats.

Parallellt måste ett fel rapporteras med särskild orsak, till exempel `INVALID_INPUT`, `UNSUPPORTED_MODEL`, `ENGINE_UNAVAILABLE`, `ENGINE_ERROR`, `TIMEOUT`, `CANCELLED`, `OBSERVATION_MISSING`, `INTEGRITY_ERROR`, `SCENARIO_REJECTED`, `STALE_REVISION` eller `LICENSE_BLOCKED`. Ett scenario kan vara **förväntat negativt och ändå accepterat** om den faktiska motorn påvisar korrekt orsak.

**Grön GitHub Actions-status betyder exakt vad körningen kontrollerade**, inget mer. Mockprocesser, fixtures, parserunit-tester och AI-text får aldrig användas som ersättning för INET-körning. Kontroller får inte godkänna sin egen förväntade utdata utan ett oberoende, rådatabaserat orakel.

Kräv även adversariella motexempel: korrupta skalärer/vektorer, falska routeutskrifter, fel modul, saknad signal, oförenligt protokoll, felaktig INET-källidentitet, avvikande installerad route, tom trafik, osynliga fallback, felaktig simtid och tamper av lagrade körningar. Resultat ska klassificeras utan att hitta på packet counts eller dölja motorfel.

## 6. ARKITEKTURBEVIS — FÖRE GENERELLT GODKÄNNANDE

**En första lyckad ping räcker inte.** För att godkänna den nya arkitekturen som utbyggbar grund krävs *flera verkligt olika kompositioner genom samma gemensamma domän-/compile-/run-/observe-väg*.

### Obligatoriska arkitekturprover

**A. Ethernet + IPv4 + statisk routing:** minst två olika topologier och både framgång, saknad route, korrekt reparation och irrelevant ändring. Kontrollera faktiska PingApp-/paketspår och installerade route-tabeller.

**B. VLAN + bryggning + STP/RSTP:** flera switchar, separat segmentering och en slinga som bryts av verifierad protokollmekanism. Bekräfta faktisk port-/bridge-state där installerad modell kan exponera den. Redovisa särskilda modellbegränsningar i stället för att hitta på switchkommandon.

**C. OSPF eller annan verkligt dynamisk routing:** minst tre routrar, neighbor-uppbyggnad, routeinstallation, länkfel, konvergens och återhämtning. Både route-/neighbor-observationer och faktiskt trafikutfall krävs. En statisk route som rubriceras OSPF räknas inte.

**D. Breddprobe:** ytterligare en olikartad modellkategori — exempelvis trådlöst 802.11, TCP-applikation eller BGP — för att pröva att kompilatorn och observationerna inte bara passar A–C. Välj kategori baserat på faktiskt tillgänglig upstream-modell och dokumentera beslutet.

A–D ska återanvända samma grundläggande identitetsmodell, projekt-/körgräns och sanningslogik. Varje prov ska vara en faktisk körning på exakt commit och verifierad motorversion. Arkitekturen är **inte godkänd för bred vidarebyggnad** om varje nytt fall kräver kopierad controller, nya inofficiella paketregler eller ombyggnad av den kanoniska nätverksmodellen.

Dessutom krävs en medvetet **ostödd** kapabilitet som avvisas korrekt med förklarad orsak utan dataförlust. Det är lika viktigt som positiva tester.

### 6.1 ÖVERORDNAD GRIND FÖRE IMPORT OCH ANNAN STÖRRE FUNKTIONSBREDD: ARKITEKTUR FÖR HELA APPVISIONEN (användarbeslut 2026-12-06)

**Permanent kvalitetsgrind, ursprungligt beslut 2026-12-06 (inte längre ett öppet PR #3-uppdrag):** Granska vid ny större funktionsfas faktisk källkod, motorgränser, testbevis och öppna arkitekturbrister **mot Sim som hel produkt**: en långsiktigt omfattande Linux-nätverkssimulator med funktionell bredd jämförbar med och på sikt större än Cisco Packet Tracer, utan VM-/GNS3-emulering och med en enda verklig OMNeT++/INET-simuleringsmotor. Arkitekturen får inte betraktas som generellt verifierad enbart för att v3, `EngineIR` och vissa protokollbindningar fungerar. **Dagens uppgift hämtas från [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md): P0 är DONE och P1-INTEGRATED-ACCEPTANCE pågår. Avgränsade IPv6-profiler har genomförts inom tidigare ägarbeslut. PR #7 fortsätter med en avgränsad releasefix, OSPFv3-adaptern och en statisk UDP NAT-profil. P3 förblir NOT_STARTED tills en separat fasövergång beslutas.**

**Krav på en appomfattande arkitekturprövning och kompletteringsplan:**

1. **Spårbar vision→förmåga→arkitektur→bevis-matris**: täck enhets- och modulmodell, kapslade interface/portar/gates och media, fysiska/logiska/trådlösa förbindelser, L2/L3, IPv4/IPv6, routing, switching, protokoll- och applikationskomposition, trafik, timers, dynamik, VLAN/STP/OSPF/BGP och andra relevanta installerade INET-familjer; även skalning, vendor-profiler, stödda/osupporterade modellkombinationer och säker versionsuppgradering. Detta är **arkitekturprövningsomfång**, aldrig ett obevisat påstående att alla dessa protokoll redan stöds av installerad version eller Sim.
2. **Hela produktens genomgående livscykel:** Linux-UI och inspektörer, generella projekt/Save/Open och eventuella ägarbeslutade framtida schemaövergångar, dokumentimport och separat layout (som framtida integrerad komponent), scenarier, felinjektion, probes/testtrafik, motorstyrning och faktisk pause/step/inspect när verifierad, loggar/signaler/tillstånd, evidens/oberoende replay, felsökningsövningar, säkerhets- och licensgränser samt resurs-/processhantering. Visa var varje ansvar hör hemma utan duplicerad protokollsemantik eller parallella tidsmodeller.
3. **Adversariell gap- och beroendeanalys:** klassificera varje kritisk del som `VERIFIED`, `PARTIALLY_VERIFIED`, `DESIGNED_UNPROVEN`, `MISSING`, `INCOMPATIBLE` eller `BLOCKED`, med exakt kod-/testgrund, allvarlighetsgrad, beroenden, falsifierande prov och vald korrigeringsstrategi. Undvik att kalla planer och diagram för implementation, att förväxla upstream-modulers existens med fungerande adapter och att anta att vissa få scenarier bevisar hela arkitekturen.
4. **Riktningsbeslut:** för varje strukturellt fel bedöm `BEHÅLL` / `OMFORMA` / `ERSÄTT GRUNDEN` mot reproducerbara motbevis, kostnad/risk och konsekvens för fullbreddsvisionen. Ingen kod bevaras av prestige, men en ny motor eller ett nytt repository beslutas inte av bekvämlighet eller gissning. Undvik storskalig funktionsutbyggnad under röd arkitekturgrind.
5. **Konkreta varierade arkitekturprov:** behåll §6 A–D som minsta verkliga multiprotokollbevis; komplettera med scenarier som utmanar nya enhets-/modulfamiljer, flera protokoll/applikationer i samma topologi, varierande interface och medier, faktisk fel-/tidssemantik, korrekt observation, oberoende motorverifiering, fail-closed och kompatibel projekt-/UI-/lagringslivscykel. Bevisen ska vara versions-/SHA-bundna, positiva och negativa. Om något framtida mål inte kan verifieras i nuvarande INET-version anges detta uttryckligen som begränsning, inte som en låtsasimplementation.
6. **Startkriterium för efterföljande import-Fas A:** först när *hela appens centrala arkitekturgränser* är dokumenterat förenliga med målvisionen, särskilt att nya protokoll/enhetstyper/länkmedier kan införas utan återkommande kärnombyggnad, och kritiska beroendefel är korrigerade och testade, får importens avgränsade §4.9-designgrind tas som nästa steg. **Importen är inte den primära omfattningen för den föregående arkitekturgrinden.**

**Skilj arkitekturberedskap från funktionell färdighet:** Ingen behöver färdigställa alla planerade protokoll, varje INET-modul, allt UI eller full Packet Tracer-paritet för att godkänna en **bevisat utbyggbar arkitektur**. Men en partiell prototyp utan robust modell-/adapter-/motor-/observationsgrund kan inte godkännas för bred fortsatt expansion. Denna grind kan förbli `OPEN/BLOCKED` tills faktiska gap har åtgärdats. Tvinga aldrig fram ett grönt beslut enbart för att importfunktionen är planerad.

## 7. TESTPYRAMID OCH REPRODUCERBARHET

1. **Snabba deterministiska tester:** JSON-schema, semantisk validering, stabila identiteter, tysta antaganden, renderad NED/INI, projektmigrering, isolerade processgränser, fil-/API-säkerhet och UI-modell. Dessa ger `STATIC_ONLY`.
2. **Upstream-kontraktsprov:** kontrollera faktiska NED-typer, parameter- och gatebindningar, versionskrav och modellkomposition mot ett verifierat INET-källträd. Ingen modellbindning godkänns enbart för att strängen finns i en fil.
3. **Riktig engine integration:** starta verklig OMNeT++/INET, jämför genererad konfiguration med faktisk modultopologi och inspektera rådata från positiva/negativa prov. Spara exakt SHA, seed, konfiguration, versionsinfo och exitkod.
4. **Metamorfiska/kausala tester:** ändra en avsedd sak åt gången. En irrelevant ändring får inte reparera ett routingfel; en felaktig gateway får inte godkännas för att ping av någon annan orsak fungerar.
5. **Verklig browser-E2E på Linux:** använd den lokala applikationen i en faktiskt tillgänglig **Chrome, Chromium eller Firefox** för att bygga topologi eller importera dokument, konfigurera, starta, observera, diagnostisera, spara, öppna och återköra. Ett godkänt test i **en** av dessa uppfyller den gemensamma lokala E2E-grinden enligt §1.1; saknad Chrome kräver fallback till Chromium/Firefox och får inte blockera provet. Rapportera exakt testad webbläsare och avgränsa kompatibilitetsanspråk. En DOM-unit-test är inte ett fungerande produktflöde.
6. **Regressions- och skalbarhetsprov:** successivt större och mer varierade topologier, minnes-/CPU-/diskmätning, korta avbrotts- och återhämtningsprov, recovery, protokollkombinationer och kända kompatibilitetsproblem. Inga påhittade garantier om 1 000 eller 10 000 noder; mät varje relevant konfiguration.
7. **Säkerhetsgranskning:** hotmodell för fientliga importfiler och projekt, NED/INI-injektion, fil-/ZIP-/XML-sårbarheter, API-åtkomst, symlänkar, processkontroll, rollback och diskfyllnad.

Motorprov ska inte gömmas i en tung CI-körning som byggs om för varje liten dokumentändring. Ha snabba obligatoriska PR-kontroller och en uttryckligt finansierad/verifierad motorgrind när ändring påverkar motor, bindning eller observationsorakel. Återanvänd kompatibla byggartefakter efter identitetskontroll; kör inte gammal artefakt som om den byggts från ny HEAD.

## 8. STYRNING: AI FÅR INTE BYGGA NYTT LAPPVERK

**Permanent Git-policy – användarbeslut 2026-12-12:** `main` är enda permanenta branch. Högst **en tillfällig utvecklingsbranch** och **en aktiv Draft/öppen implementations-PR** får finnas åt gången. Arbeta i den temporära branchen, kör relevanta verkliga tester och granska koden, merga **aldrig** utan användarens uttryckliga godkännande. Efter godkänd merge verifieras exakt nya `main`-SHA:n och dess tester; radera sedan den temporära branchen först när dess ändringar är säkert integrerade och inget omergat arbete kvarstår. Endast `main` ska finnas kvar mellan etapper; skapa nästa tillfälliga branch först därefter. Ingen direktpush till `main`, force-push eller skyddsregel-bypass. Läs [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md) och verifiera live GitHub-status i varje ny konversation; denna policy gäller genom hela produktutvecklingen.

1. **En enda permanent branch (`main`), högst en tillfällig utvecklingsbranch och en aktiv implementations-PR åt gången.** Innan ny uppgift: inventera alla brancher och draft-/öppna PR:er och kontrollera aktuell `origin/main`. Stående godkännande finns för nästa *enda* kortlivade branch/PR efter avslutad och verifierad föregående etapp; inga parallella brancher eller mergebeslut därmed godkända.
2. **Arbete är inte levererat när PR öppnas.** Färdigt betyder granskad diff, riktiga tester på aktuell HEAD, korrekt merge, verifierad ny `main` och inga tyst kvarlämnade beroende-PR:er. Om merge ej godkänns: `OPEN/BLOCKED` med exakt orsak, ägare och nästa beslut.
3. **Ingen automatisk merge, ingen bypass, ingen force-push, massstängning eller radering av repository-/produktdata** utan uttryckligt mandat och säkra kontroller. Denna Git-regel begränsar inte den riktade, säkra rensningen av Codex egna temporärfiler och reproducerbara artefakter som uttryckligen godkänts i §8.2. Ingen passiv Actions-polling och ingen meningslös fullkompilering.
4. **Varje PR har ett användbart vertikalt mål:** tillräckligt liten att förstå, men tillräckligt verklig för att exponera arkitekturproblem. Inga PR:er vars huvudsakliga leverans är en stor mängd tomma kataloger, abstraktionsklasser, dokument eller mockade PASS-resultat.
5. **Adversariell granskning före merge:** identifiera hur ändringen skulle kunna ge falsk verifiering, borttappade fakta, inkompatibla INET-moduler, dataförlust, osäkert subprocessanrop eller växande specialfallslogik.
6. **Ursprungsbevis:** ingen uppgift får hänvisa till påstådd användaravsikt som försvagar detta dokument. Alla oklara krav ska lösas genom att bevara generaliteten och dokumentera öppna arkitekturval; irreversibla avsteg från visionen kräver användarens godkännande.
7. **Arkitekturbeslut:** små ADR:er beskriver problem, minst två verkliga alternativ, evidens, tradeoffs, val och villkor för omprövning. Dokumentera falsifierbara antaganden, inte självbekräftande bedömningar.
8. **Sluta vid rött:** när ett fundamentalt integrationsprov misslyckas, bygg inte nästa funktionslager ovanpå det. Lokalisera grundorsaken. Om hela arkitekturen inte bär testfallen ska alternativet omstart bedömas öppet.

### 8.1 Historisk renovering och fasstyrd fortsatt utveckling (uppdaterad 2026-12-12)

PR #1 stängdes utan merge. PR #2:s v2-renovering och R0–R8-dokumentation är historiska referenser. **PR #3 mergades i `main` 2026-12-12 genom squash-commit `538753d56858ea62556aaa27cf5a20bf63d157f6`; den gamla feature-branchen raderades.** Det tidigare sista testade PR-headets källträd var identiskt men commit-SHA skilde sig. Historiska evidensresultat gäller därför inte automatiskt den nya `main`-SHA:n.

**Auktoritativt aktuellt arbete:** [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md). Den tekniska och styrande fasen `P0-CI-GOVERNANCE` är **DONE**: [PR #4](https://github.com/Northsw-spec/Sim/pull/4) mergades i `main`, alla tre post-merge-workflows passerade på `a52bed225581fbc9bc2712317bcf1b1961e5aba5`, och [ruleset 29378914](https://github.com/Northsw-spec/Sim/rules/29378914) skyddar `main`. [PR #5](https://github.com/Northsw-spec/Sim/pull/5) slutförde fasövergångens dokumentation. `P1-INTEGRATED-ACCEPTANCE` är fortsatt **IN_PROGRESS** efter att PR #6 mergades. PR #7 är aktuell Draft-uppföljning. Dess exakta verifieringsstatus finns i [docs/CURRENT_PHASE.md](docs/CURRENT_PHASE.md) och PR #7:s live-checkar. `P2-IPV6-NDP` får endast inledas efter tillämpliga kvalitetsgrindar. **Högst en tillfällig branch/PR och ingen merge utan explicit godkännande.**

§6.1 och G0–G6 är fortsatta krav och kvalitetsgrindar, inte bevis för färdig arkitektur. Nya protokoll måste gå samma kanoniska v3→EngineIR→OMNeT++/INET-produktväg; ingen parallell motor, tyst antagande eller falskt paketbevis tillåts. Dokumentimportens Fas A/B/C är en **annan** fasindelning än aktuell utvecklingsplan; kontrollera statusfilen innan nästa uppgift väljs.

### 8.2 Permanent användarbeslut: säker rensning av Codex exekveringsmiljö

Codex har permanent uttryckligt tillstånd att självständigt rensa egna temporärfiler, cachefiler, inaktiva och reproducerbara byggartefakter samt redundant nedladdade eller extraherade CI-artefakter när den nödvändiga evidensen redan har säkrats. Tillståndet omfattar `/tmp`; normal riktad rensning kräver inte en ny fråga eller ett godkännandesteg.

Före rensning ska Codex kontrollera `df -h` och `df -i`, inventera större kandidater och fastställa sökväg, ägare, ålder, storlek, kopior/evidensstatus samt om de används av en aktiv process. Ta endast bort identifierade egna filer efter att nödvändiga resultat och unika råbevis har bevarats och validerats. Föredra exakt avgränsad rensning framför masskommandon mot `/tmp` eller hela arbetsytor.

Skydda alltid ocommittad källkod, commits som ännu inte pushats, unika och osäkrade råbevis, aktiva arbetskopior och byggen, aktiva processer, sockets och systemresurser samt filer som tillhör andra processer eller användare. Rensa inte en byggkatalog medan bygget körs. Om borttagning inte frigör förväntat utrymme, kontrollera borttagna men öppna filer, exempelvis med `lsof +L1`; döda inte processer eller sockets för att återvinna utrymme.

Om tillgängligt utrymme fortfarande hindrar arbetet efter säker riktad rensning ska rapporten ange uppmätta byte/inoder, inventerade kandidater, vad som togs bort och den konkreta återstående orsaken. Denna miljöpolicy ger inte tillstånd att radera Sim-projekt, användardata, Git-historik, commits, brancher eller originala produktkörningsbevis; dessa följer respektive produkt- och Git-kontrakt.

## 9. ETAPPORDNING FÖR ETT TOMT REPOSITORY

### G0 — Säkra den verkliga beställningen

Skapa endast nödvändiga styr- och arkitekturfiler. Dokumentera önskad kapabilitetsbredd, kravmatris mot Packet Tracer som långsiktig målbild, testmiljö, licensrisker och minsta evidenskrav. **Inga funktioner utlovas som levererade.** Kontrollera nuvarande upstream-källor; kopiera inte äldre Sim-kod slentrianmässigt.

**Gate:** Visionen har inte krympts till liten prototyp. Arkitekturval och risker är explicita.

### G1 — Kör verklig installerad OMNeT++/INET, utan app-GUI

Verifiera rätt versioner, source/build/runtime och upstream-referensfall. Kör minst ett officiellt eller upstream-nära positivt/negativt fall; inspektera råresultaten. Bygg inte egen simuleringsmotor.

**Gate:** Bevisad verklig motor och reproducerbara resultat, annars `BLOCKED_ENVIRONMENT`.

### G2 — Neutral modell + första verkliga kompileringskedja

Implementera begränsad **men generell** NetworkDocument-bas, semantiska kontroller, NED/INI-kompilator och separat kör/evidensgräns. Bevisa två topologier, säker felhantering och explicit `UNSUPPORTED`. Inga specifika R3-ID:n i kärnklasser.

**Gate:** Verklig motor kör båda fallen med korrekt källa/tillstånd; modellen är inte bunden till en incident.

### G3 — Falsifiera generaliteten innan plattformsbygget

Genomför arkitekturprover A–D i §6, efterhand och som separata integrerade leveranser. Använd samma gemensamma ansvarsgränser. Revidera arkitekturen om nya protokoll avslöjar felaktiga antaganden. **Skala inte GUI, import eller scenariobibliotek ovanpå en obestyrkt adapter.**

**Gate:** A–D uppfyllda, inklusive negativ unsupported-kontroll. Först här får basarkitekturen bedömas som brett utbyggbar.

### G4 — Lokal webbläsararbetsyta och generell träningsmodell

Bygg lokal Linux-webbapp för Google Chrome, Chromium och Mozilla Firefox med komponentpalett kopplad till verkliga kapabiliteter, noder/portar/länkar, inspektörer, scenario- och observationsflöde. Visa inte syntetiska live-resultat. Verifiera riktiga användaråtgärder och Save/Open i webbläsaren. Native desktopmiljö krävs inte.

**Gate:** Minst två väsentligt skilda scenarier kan göras från GUI utan specialkod i huvudcontrollern.

### G5 — Dubbla gränser: dokumentimport och faktisk fysisk simulering

- **G5-DOC (måste kunna stå själv):** källtroget CSV/XLSX/ODS-inspektions-/granskningsflöde, explicit belagda noder/enhetsrelationer, ingen intern JSON i normal UI, koordinatfri automatisk topologivisualisering, tydliga `DOCUMENT_ONLY`-relationer, atomisk Apply, separat Save/Open, källcell/SHA-spår, konflikter, fientliga indata och verklig browser-E2E. Ett **portlöst men explicit dokumenterat nät** måste kunna visualiseras och sparas.
- **G5-SIM (separat):** källkompletta, explicit användargodkända fysiska länkar med riktiga portar och nödvändiga inställningar ska kunna valideras, kompileras till `EngineIR` och köras med verkligt OMNeT++/INET-beteende och råbevis i flera stödda topologier. **G5-DOC ≠ G5-SIM.**
- **Omedelbart FAIL:** gissade kablar, portar, IP/gateway/VLAN eller NED-typ; dokumentrelationslinje som falsk INET-kabel; tyst delvis reducerad nätverksmodell; ändrade nätverksfakta av layout; saknad källcell utan synligt fel; icke-atomisk Apply; falskt grön motorstatus.

### G6 — Bredd, skalning och avancerad runtime

Utöka kapabilitetskatalog och INET-bindningar med väl testade protokollfamiljer; utveckla eventuell C++-runtime bridge för riktig pause/step/inspect. Inför avgränsade skalningsprov vid behov, bättre protokollinspektörer, säker körbevislivscykel, tillförlitlig paketering och versionsmigrering. Långsiktig Packet Tracer-jämförelse blir en verifierad feature-för-feature-matris, inte en marknadsföringsfras.

**Gate:** Varje ny kategori har versionsbunden faktaverifiering, minst ett negativt prov och användbar träningsnytta.

### Ordning för lagringsstädning (tidigare ”Q4”)

Körbevislagring, återhämtning, export och rensning är **verkliga produktkrav**, men får inte bli den första stora arkitekturleveransen i ett tomt repo. Designa immutabla körbevis och integritetsgränsen tidigt; implementera sedan lagringslivscykeln i små avgränsade PR:er när riktiga körningar och sparade projekt existerar: (1) inventering och kraschåterhämtning, (2) verifierad export, (3) referenssäker, uttryckligt godkänd rensning. Radera aldrig bevis som behövs av sparade projekt utan kontrollerad migration och användarbeslut.

## 10. SLUTLIGA GODKÄNNANDEVILLKOR FÖR PRODUKTVISIONEN

Produkten är **inte** färdig bara för att G0–G3 passerar. Det är arkitekturgrindar. Slutprodukten kräver åtminstone:

- Bredd av verkligt stöd för många centrala konsultprotokoll, inte bara ett fast demonstrationsset.
- Möjlighet att komponera varierande topologier och flera protokoll i samma motor utan dubbla simuleringsklockor.
- Pålitlig modellering, rimlig kompatibilitet och tydliga skillnader mot riktig nätverksutrustning.
- Fungerande klientarbetsflöde för felsökning: felanmälan, inspektion, hypotes, mätning, säker ändring, faktisk omkörning/step när implementerad, verifikation och rapport.
- Grafiskt tillgänglig lokal Linux-app för Chrome, Chromium och Firefox samt dokumentimport från praktiska arbetsunderlag.
- Förklarligt saknade funktioner i stället för tysta approximationer.
- Reproducerbara negativa och positiva regressioner på faktiska INET-moduler och exakta versioner.
- Säker data-, projekt- och körbevislivscykel; ingen förlust eller falsk evidens.
- Granskade licensvillkor för avsedd användning och distribution.

**Förbjuden genväg:** att reducera denna vision till ett litet antal hårdkodade profiler eller enbart ett träningsfall för att snabbare kunna kalla projektet färdigt.

## 11. ARKITEKTENS STOPP- OCH OMRÖSTNINGSREGLER

Inför varje stor ny fas måste följande kunna besvaras med källkod och verifierbara resultat:

1. Kan ett nytt protokoll integreras utan att ändra kanoniska identitets- eller tidsmodellen?
2. Kan en ny enhetstyp använda samma editor, projektpersistens och motorkontroll utan specialfallet `client/router/server`?
3. Kan en viktig nätverksfakta överleva import→Save/Open→kompilering→observation med bevarad proveniens?
4. Kan en medvetet felaktig konfiguration **misslyckas korrekt**, utan att UI eller testorakel fabricerar ett utfall?
5. Går det att isolera det konkreta INET-biblioteket, exakt version och verkligt råbevis?
6. Skulle ett för användaren synligt ”stöds” fortfarande vara sant efter kontroll av källkod och runtime?
7. Kan en åtgärd avbrytas, sparas, öppnas och återhämtas utan felaktig projektrevision eller körbevisförlust?
8. Behöver detta ändra motorns tidslogik, kopiera en controller eller anta en enhetstyp? Om ja: pausa och ompröva arkitekturen.

Om flera väsentligt olika, verkliga INET-scenarier inte kan passera dessa frågor utan specialfallsackumulering ska arkitekturen **underkännas och omformas innan expansion**. Om en ny ren grund är tekniskt bättre ska det sägas uttryckligen och motiveras med reproducerbara motbevis — inte försvaras genom tidigare investerade kodrader.

**Högsta regel:** Ingen agent får påstå att nätverksbeteende fungerar utan verklig motorobservation på rätt version och revision. Ingen agent får ersätta användarens omfattande produktvision med en bekväm liten prototyp. Bygg rätt grund, bevisa att den håller, och väx därefter utan lappverk.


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
