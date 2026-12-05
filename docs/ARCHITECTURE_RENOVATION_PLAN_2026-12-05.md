# SIM — ARKITEKTURRENOVERING OCH FULLSTÄNDIG ÅTGÄRDSPLAN

**Statusanmärkning 2026-12-05:** A01–A20 nedan dokumenterar brister på PR #1:s ursprungliga HEAD. Den efterföljande implementeringen i [PR #2](https://github.com/Northsw-spec/Sim/pull/2) har reparerat flera av dessa. Fyndlistan är historisk, inte en ny granskning av PR #2. Motorstatusen är alltid knuten till exakt commit; se [aktuell åtgärdsstatus](RENOVATION_STATUS_2026-12-05.md) och [verifieringsrapport](verification.md) för nivå och tillgänglighet för råbevis.

**Version:** 1.0
**Datum:** 2026-12-05
**Gäller:** \`Northsw-spec/Sim\`. A01–A20 beskriver den historiska basrevisionen \`17f88724c69010b2e41ec1f13e0975bf8e2279ae\` från PR #1; den aktiva fortsättningen är PR #2.
**Status:** Bindande åtgärds- och acceptansplan. **Inget här är ett påstående att bristerna är åtgärdade.**
**Överordnad auktoritet:** \`MASTERPROMPT.md\` anger produktmål och invarianten OMNeT++/INET som enda motor. \`STYRDOKUMENT.md\` anger arbets- och bevisregler. Denna fil är den enda detaljerade åtgärdsbackloggen för denna revision; duplicera inte planen i andra dokument.

## 0. BESLUT OCH RÄCKVIDD

**Beslut: TARGETED_RENOVATION. Behåll repositoryt och den prövbara NED/INI-kedjan; byt ut otillräckliga modell- och integrationsgränser innan protokollbredden växer.** Kasta inte fungerande kod enbart för att den är ofärdig, men försvara inte befintliga scheman när de inte kan uttrycka produktens nätverksfakta.

Målet är en professionell, tillverkarneutral Linux-applikation i **lokal Google Chrome**, för nätverkskonsulters grundläggande och avancerade träning. UI ska följa **YadiLab Legacy** nära, och CSV/XLSX/ODS-import ska aldrig kräva koordinater. Trafik, paket, routingprotokoll, tid och nätverksbeteende kommer **endast** från OMNeT++ och INET. "Hela INET" är ett **generellt, versionsbundet integrationsmål**, inte ett påstående om 1 274 färdigstödda modeller.

Befintliga fördelar att skydda med regressionstester: koordinatfri \`NetworkDocument\`, separat \`ViewLayout\`, explicit portkoppling, generisk NED/INI-emission, riktig engine-runner, konservativ upptäckt av NED-deklarationer, read-only STP-observatör, positiv/negativ scenariodata, atomisk filersättning samt källtrogen grundläggande import.

**Frys utökning av rena demonstrationsscenarier, fler "profiles" och nya protokollspecialfall tills blockerande grindar R0–R4 är uppfyllda.** Ingen "20 övningar"-räkning får ersätta de grindarna. R5–R8 fullföljer produktvisionen och får inte strykas utan användarbeslut.

## 1. VERIFIERINGSLÄGE OCH VIKTIGA KÄLLKODSFYND

Granskning av exakt PR-HEAD; historiska Codex-rapporter anger riktiga motor- och Chromium-körningar men råa \`work/\`-filer har **inte** varit tillgängliga för oberoende granskning i GitHub. Alltså: **source-reviewed; engine claims reported, not independently reproduced**. De 23 Python-testerna är angivna av Codex, inte oberoende omkörda här. Inga GitHub Actions-checks fanns på granskad SHA.

| ID | Allvar | Källställe / problem | Beslut och kontroll |
|---|---|---|---|
| A01 | HÖG | \`sim/domain.py\`: huvudsakligen \`modules/links/settings\`; IP/interface/VLAN/routes/protokoll saknar fullständiga, typade domänobjekt | Inför neutral semantisk modell v2 och migrationskontrakt; verifiera att IPv4, VLAN och OSPF kan styras utan användarskriven INI/XML |
| A02 | HÖG | \`sim/compiler.py\` / inventarium: NED-deklaration ≠ kompatibel gate, parameter, relation eller modellbindning | Versionsbundna, typade INET-bindningar med exakta stödgränser, fail-closed och integrationstester |
| A03 | HÖG | \`sim/app.py:179–215\`: projektets read-check-write saknar transaktionslås | Lås hela operationen, använd förväntad revision och interprocess-säkerhet eller en enda skrivare; multiprocessprova race |
| A04 | HÖG | \`webapp/app.js:447–485, 1224\` och \`sim/app.py:253–287\`: verifierat scenario kör originalfixturen, inte elevens förändrade dokument | Skilj immutable scenario-baslinje, elevens workspace-revision, run och bedömningsorakel; verklig före/efter-verifiering |
| A05 | HÖG | \`tools/run_scenario.py:270–312\`: engine identity bygger delvis på loggmatchning, kod-SHA och fullständigt manifest saknas; bibliotekets hash jämförs inte obligatoriskt mot inventariet | Verifiera faktiskt laddad motor och bibliotek mot betrodd inventering; bind commit, clean state, seed, inputs, artifacts och verifierarversion |
| A06 | HÖG | \`sim/app.py:310–351\`: obegränsat antal körningar, in-memory-status, inga återstart-/diskkvoter | Ägd kö, concurrency-limit, kvoter, atomisk persistent körjournal, recovery, retention och referenssäker borttagning |
| A07 | HÖG | \`sim/app.py:253–309\`, \`tools/run_scenario.py\`: cancel/timeout/HTTP-serveravslut måste hantera hela processträdet, även child som fastnar under build/prepare | Processgrupp på varje exekveringsgräns, bounded shutdown, reaper, race/timeout/cancel-test |
| A08 | MEDEL–HÖG | \`sim/app.py:385–391\`: två importerade filer med samma namn skrivs över i intern dictionary | Avvisa dubbletter eller ge stabilt source-ID; bevara varje filhash och mapping till rätt fil |
| A09 | HÖG | \`sim/importers.py\` och \`apply_import\`: endast devices/links; inga typade IP, interface, VLAN, route, ValueMaps eller konfliktbeslut | Ny typad importplan till v2, källceller, konfliktmotor, preview/Apply/Cancel och atomisk transaktion |
| A10 | MEDEL–HÖG | Positiv/negativ VLAN/OSPF har skilda seeds och huvudsakligen resultat-orakel | Kausala par med samma seed, en enda muterad faktor, oberoende protokolltillstånd, irrelevant kontroll |
| A11 | HÖG | \`capabilities/scenarios.json\` och UI: statiska \`SCENARIO_VERIFIED\`-etiketter oberoende av aktuell körning | Märk kataloghistorik separat från körningens aktiva status; körresultat avser alltid exakt document+expectations+engine |
| A12 | HÖG | \`webapp/app.js\` + \`sim/app.py\`: ingen verklig elevdiagnos, hypotes, åtgärd, rubric och rapport | Generisk scenariomodell, användarkommandon, before/after, rubric på engine-evidens och export |
| A13 | MEDEL–HÖG | UI är egen rekonstruktion, inte verifierad mot körande Legacy; portar delvis dekorativa | Licens-/rättighetsbeslut, deterministiska visuella tester och riktig portbaserad koppling |
| A14 | MEDEL–HÖG | Lokal Chrome-app saknar Chrome-verifiering och paketerad/repeterbar installationskedja | Chrome-E2E på Linux, offline-installation, miljödiagnostik, uppgradering och smoke |
| A15 | MEDEL–HÖG | Endast nio scenarier och fyra begränsade familjer; BGP, RIP, DHCP, IPv6/ND m.m. inte produktbundna | Bygg bredd **efter** semantisk bindning; minst 20 genuint olika övningar med riktiga testsignaler |
| A16 | MEDEL–HÖG | Testerna är 23 Python-testfall + rapporterade lokala körningar; ingen körbar PR-CI och råbevis ej publicerade | PR-check för statiskt, motorintegration på kompatibel runner, Chrome-E2E, evidensartefakt och matris på exakt SHA |
| A17 | HÖG | \`tools/run_scenario.py\` och \`sim/app.py\`: kontrollera per fil att fail-closed gäller även vid missing/truncated/duplicate/stale scalar/vector/log, fel build och exitkod | Adversariell verifiering med manipulerad kopia av raw-data och falska motormiljöer |
| A18 | MEDEL | \`sim/app.py\` ca 700 rader och \`webapp/app.js\` ca 1258 rader blandar flera ansvar | Extrahera efter **semantisk ansvarsyta** som verkligen används; inga tomma framework-klasser |
| A19 | HÖG | Att en NED-typ finns säger inget om IEEE/RFC-konformitet, interoperabilitet eller vendor-defaults | Standard-/modellkontraktsregister med explicit supported/optional/assumed/not-modeled och testreferens |
| A20 | MEDEL–HÖG | Versionbundna absoluta \`/workspace/Sim-engine\`-vägar och \`--no-build\`-antaganden | Portabel installations-/discover-funktion, entydig versionspin, mismatch-blockering och reproducerbar bygginstruktion |

**Anmärkningar om evidens:** A03 är en källkodsbevisad *race-möjlighet*, inte empiriskt uppmätt dataförlust. A05 är en faktisk verifieringslucka, inte bevis för förfalskade resultat. A10 försvagar orsaksslutsatserna; det motbevisar inte rapporterade positiva motorresultat. A13 kan inte slutligt poängsättas visuellt utan samma uppsättning Legacy- och Sim-skärmbilder.

## 2. BINDANDE ARKITEKTURINVARIANTER — INGET LAPPVERK

1. **Enda motor:** OMNeT++/INET äger samtliga paket, protokolltillstånd, simtid, händelser och köer. Ingen kompletterande Python-/JS-"routing" för simulatorresultat.
2. **En semantisk sanning:** \`NetworkDocument\` är kanonisk användaravsikt; NED/INI/XML är **härledda** artefakter. En konfigurationsfakta får inte lagras som både osynkad typad route och separat auktoritativ INI-text.
3. **Typade nätverksfakta:** gemensamma enheter, interface, adresser, VLAN, L2-domäner, länkar, routes, protokollinstanser, tjänster, trafik och fel. Identifierare är stabila över projektrevisioner. Tillåten extension-data är namespaced, versionsbunden och explicit.
4. **Skilj dokumentation från stöd:** ej bundna INET-egenskaper får finnas i dokumentation som \`DOCUMENT_ONLY\`, men får aldrig kompileras tyst som om de stöddes.
5. **Bindingsgräns:** \`NeutralFacts -> semantic validation -> versioned INET binding -> compiled NED/INI/XML -> OMNeT++ -> provenance/observations\`. Varje bindning deklarerar kontrakt, upstream-version, gates/parametrar, begränsningar och test.
6. **Kompilatorn ska vara dum på rätt sätt:** \`compiler.py\` emitterar typade, redan validerade IR-objekt. Den innehåller inga hårdkodade OSPF/VLAN/BGP-incidenter och inga simulatoralgoritmer.
7. **Ingen hårdkodad topologi i controller:** scenariodata är indata, inte specialgrenar. Lägg inte till protokollvillkor i HTTP-controller eller \`webapp/app.js\`.
8. **Layout är alltid separat:** inga importerade koordinater krävs, aldrig skapa länkar av närhet, aldrig mutera protokollfakta vid auto-layout.
9. **En körning = en immutable konfigurationsrevision:** run binder dokument-/scenariorevision, parameterprojektion, kodrevision, modellversion, extensions, seed och råresultat.
10. **Observation ≠ slutsats:** \`configured\`, \`engine-observed\`, \`derived\`, \`hypothesis\`, \`unknown\` har olika typer och tydlig proveniens.
11. **Ingen falsk positiv:** misslyckad eller icke-observerbar motor, versionsavvikelse, fel hash, korrupt fil eller orakelfel blir aldrig \`SCENARIO_VERIFIED\`.
12. **Ärlig begränsning:** INET:s standardimplementation är en modell. Tillverkarneutral betyder standardbaserad inom dokumenterad scope, inte att alla apparater är beteendemässigt identiska.
13. **Säker livscykel:** ägda filer/processer, resurskvoter, deterministisk cancel/recovery och ingen förlust av refererade råbevis.
14. **Ett produkt-/styrkontrakt:** \`MASTERPROMPT.md\` > \`STYRDOKUMENT.md\` > denna åtgärdsplan > ADR/testspecifikationer. Ingen extra konkurrerande masterprompt.
15. **Löpande motprov:** varje ny väsentlig protokollkategori ska gå genom redan etablerad arkitektur utan att semantiken läcker bakåt till GUI eller runner.

### 2.1 Gränser och beroenden

\`\`\`text
Chrome UI / Legacy-faithful visual components / import review / student workflow
          | typed app commands (no network outcome computation)
Application services: ProjectStore, ImportPlan, ScenarioSession, RunManager
          |
NetworkDocument v2 ---- ViewLayout (separate) ---- SourceProvenance
          |
SemanticValidator + CapabilityResolver
          |
Versioned protocol bindings: Interface/IPv4/IPv6/VLAN/StaticRoute/OSPF/...
          |            - supported properties, upstream NED/INI/XML,
          |              deterministic errors and observables
Engine-independent validated IR / NED+INI+XML emitter
          |
Process-controlled real OMNeT++ + INET (one event timeline)
          |
Raw immutable run artifacts -> provenance validator -> typed observations
          |
Evidence-bound scenario rubric / troubleshooting report
\`\`\`

Inte tillåtet: UI -> direkt redigering av råmotorutfall; import -> obevakad NED-text; "scenario controller" -> egen paketsimulering; observationskod -> efterkonstruerade fiktiva ICMP-/OSPF-tillstånd. Expertläge får skapa *avgränsade* INET-specifika inställningar där det behövs, men dessa måste tydligt särskiljas från den neutrala modellen och får inte överstyra samma semantiska fakta.

### 2.2 NetworkDocument v2 — minimikontrakt

Föreslagen konceptstruktur, inte ett påstående om redan beslutad JSON-schemaimplementering:

\`\`\`text
NetworkDocument v2
  id, schemaVersion, revision, metadata, provenance
  devices[id, modelProfileRef, capabilities]
  interfaces[id, deviceId, kind, adminState, linkRef, mtu, media]
  links[id, endpoints(interfaceId), channel/media attributes]
  layer2[bridgeDomains, vlans, memberships, trunks, spanningTreeInstances]
  addressing[ipv4, ipv6, prefixes, gateway intent, neighbor settings]
  routing[vrfs if supported, staticRoutes, ospf/rip/bgp instances + adjacencies]
  services[DHCP, DNS, NTP etc only where model-bound]
  applications[traffic source/sink, diagnostics]
  faults[versioned declarative mutations + preconditions]
  simulation[seed, timeBudget, instrumentation]
  extensions[namespace, declared schema+bindingVersion]
ViewLayout v1 (separate): positions, groups, labels, viewport
\`\`\`

Varje klass av fakta måste ha: stabilt ID, relationsintegritet, explicit canonical form, valideringsregler, importkontrakt, diff, migration, bindning och bevisbar projektion. Ingen generell \`dict[str, Any]\`-soptunna som ersätter typad domän. Samtidigt: inför inte objekt för protokoll som inte ännu kan beskrivas korrekt; dokumentera schemaexpansion och testfall per vertikal funktion.

**NED-vyer:** \`Ipv4NetworkConfigurator\`, VLAN policy och OSPF-XML ska härledas ur typade fakta för bundna egenskaper. Expertstyrd rå NED/INI/XML lagras enbart som explicita, namespacade override-objekt med konfliktkontroll. Dokumentation-only får inte förfalskas till motorstöd.

### 2.3 Bakåtkompatibilitet utan dubbel sanning

- Inför \`schemaVersion=2\` genom strikt \`migrate_v1_to_v2\` med fixturebaserade migrations- och roundtriptester.
- Läs v1 initialt i kompatibilitetsläge; migrera till v2 **innan** ändring; bevara originalbytes och migrationsrapport. Ingen tyst förlust av \`settings\` eller källproveniens.
- Om en v1-konfiguration inte kan översättas semantiskt, behåll den som ett **explicit INET expert override** och märk berörda områden \`NOT_SEMANTICALLY_BOUND\`; stoppa beroende utbildningsrubrics.
- Ingen samtidig auktoritativ v1- och v2-modell i runtime, inga två kompilatorer för samma protokoll. Under övergång får den gamla emitterfunktionen återanvändas som lägre nivå och därefter ersättas kontrollerat.
- Bevisa equivalence med kompilerade NED/INI och faktiska motorkörningar före och efter migration för positiva/negativa fixturefall; var explicit om legitimt ändrade hashar/tilldelade namn.

## 3. GENOMFÖRANDE I KONTROLLERADE GRINDAR

Grindarna är *tekniska beroenden*, inte en order om att bygga en ny pingprototyp per fas. Ett sammanhängande Codex-uppdrag får genomföra flera grindar, men varje grind måste passera innan beroende arbete godkänns. Små kontrollerbara commits; endast en aktiv integrationskedja.

### R0 — Frys referens och gör sann evidens granskbar [BLOCKERAR MERGE]

**Åtgärder:** verifiera exakt PR-head och ren miljö; re-exekvera ett upstream INET-fall och alla nio Sim-fixturer på samma pin med ingen obehörig rebuild. Arkivera rå \`.sca/.vec/.vci\`, motorloggar, genererad NED/INI/XML, extensions, kommandon, exitkoder, dokument/expected, seed, biblioteks- och kod-SHA som *bevisartefakter*, gärna via GitHub CI artifacts eller användaråtkomligt paket. Skriv inte in tusentals binärfiler i Git-trädet. Klassificera vart och ett. Kör negativa verifierartester för falsk motorkörning, manipulerad råfil och fel INET-bibliotek. Inför statisk PR-CI; real-engine-jobb får endast annonseras "passed" när runner faktiskt har motorn.

**Acceptans:** oberoende granskare kan hämta ett avgränsat evidenspaket och kontrollera hashar, kodrevision, motoridentitet och utfall; alla relevanta source-only tester är gröna. **STOPP:** ingen motoråtkomst => \`BLOCKED_ENVIRONMENT\`, inte godkänt.

### R1 — Verklig kör- och projektintegritet [KRITISK]

**Åtgärder:** gör \`ProjectStore.save\` serialiserbar över flera anrop/processer med ett avgränsat per-projektlås eller transaktion; kontrollera \`baseRevision\` och ersätt atomiskt under samma skydd. Lägg till fsync, säkra länkar och bekräftad filåtkomst. RunManager får persistent run state (QUEUED/PREPARING/RUNNING/terminal), max antal aktiva, bounded output/log, CPU/minne/disk/timeout per run där plattformen stödjer det, recovery efter processkrasch och start. Projektdokument får inte muteras av motorprocessen. Processgrupper ska dödas även vid cancel under PREPARING och vid HTTP-service shutdown; inga kvarvarande daemon-/subprocessbarn. Storage-retention aldrig på aktiv/refererad evidens utan explicit säker policy.

**Acceptans:** två samtidiga saves med samma basrevision => exakt en lyckas; återöppning ger giltig v2/revision; process crash/cancel/timeout lämnar inte aktiva barn eller en körning som för alltid ser RUNNING ut; lagringskvoter testas vid gränsvärden. **STOPP:** okontrollerade skrivningar eller orphan-motorprocesser.

### R2 — Typad semantisk domän + migrationsgräns [BLOCKERAR BREDD]

**Åtgärder:** definiera schema v2, identifierare, versionssemantik och tabell av invariants (MAC/IP, interface/gate, trunk/VLAN, routes/protokoll, services). Gör en **vertikal** förflyttning: (a) interface + IPv4 + statisk route, (b) VLAN medlemskap/trunk, (c) OSPF instans/area/granne med definierad INET-scope. Varje vertikal omfattar dokument, validering, en bindning, genererad config, motorpositiv+negativ, UI-inspektör, importväg och minst ett scenario. OSPF ska inte få dold XML som ensam auktoritativ sanning. Migrera v1 med explicit fallback för upptäckta/obundna egenskaper. Behåll sällsynta upstream-parametrar i avgränsat expertläge.

**Acceptans:** användaren kan ändra IP, prefix, interface, VLAN och en route via typade fält; det ger exakt avsedd INET-konfiguration och observerat resultat. V1-fixturer fungerar eller markeras tydligt med dokumenterad begränsning. Import/GUI/controller beror bara på neutral v2-modell. **STOPP:** nya protokollvillkor i \`sim/app.py\`, generell CLI-simulator eller dubbla sanningskällor.

### R3 — Versionsbundna modellbindningar + verkliga kontraktsprov

**Åtgärder:** bygg små registrerade bindningar där en konkret INET-modelfamilj faktiskt behöver olika mapping. Katalogen ska särskilja \`DISCOVERED_UPSTREAM\`, \`BOUND\`, \`MODEL_COMPILES\`, \`ENGINE_TESTED\`, \`SCENARIO_VERIFIED\`, \`UI_TRAINING_VERIFIED\`. Registrera upstream NED-path, källhash, modulparameter/gatekrav, tillåtna kombinationer, beroendeextensions, instrumentation och observerade fall. Testa inkompatibla gate/parametrar före runtime. Skapa *inte* 1 274 tomma bindningsklasser.

**Acceptans:** ett tidigare oprövat men kompatibelt topologifall i samma protokollfamilj kan kompileras och köras utan ändring av huvudcontroller, GUI eller eventmotor. En upptäckt men ostödd modell avvisas tydligt. **STOPP:** \`DISCOVERED_UPSTREAM\` visas som färdig funktion.

### R4 — Observerbarhet, orakel och kausal verifiering [KRITISK]

**Åtgärder:** bind \`RunEvidence\` till exakt Sim-commit + clean/dirty + modell-/compiler-version + samtliga INET-extension-hashar + installerad/loaded INET \`libINET.so\` + ursprunglig dokumentrevision + genererad config + seed + fullständiga råfiler. Koda typed observationer för minst interface, packet/ICMP, IPv4 route, VLAN filtering, OSPF neighbor/route och STP portstate där upstream stöder det. Separera \`configured/observed/derived\` och \`not-observable\`. Korrupterade, duplicerade, trunkerade och motsägande scalars/vektorer ska avvisa orakel. Låt inte "exit 0" innebära godkänt.

**Acceptans:** kausala A/B-test med **samma seed och endast en ändring**, både relevant repair och irrelevant kontroll, för IPv4, VLAN, OSPF och RSTP; oberoende intyg om rådata. Inga falska positiva vid manipulerat manifest, raw-data eller engine-binary. **STOPP:** scenariogrön status utan matchat protokolltillstånd.

### R5 — Generisk felsökning, elevsessioner och verklig bedömning

**Åtgärder:** inför \`ScenarioDefinition\` (immutable baseline, uppdrag, expected symptom, tillåtna förändringar, graderbara egenskaper) och \`ScenarioSession\` (elevens kopierade revisioner, hypotes, observationer, ändringsjournal, run-referenser, bedömning). "Kör originalscenario" skiljs tydligt från "verifiera min reparerade arbetsyta". Bedömning kör samma motor på **elevens** dokument och jämför faktisk evidens med uppgiftsinvarianten; inga hårdkodade \`if scenarioId\` för utfall. Inför invariant för *relevant repair* och *irrelevant change* utan att överanpassa till en enda "facit-rad". Incidentrapport med före/efter, råproveniens, förändringar, felorsak, observationer och återställningsråd. Historik och revisionsavvisning.

**Acceptans:** elev laddar trasig OSPF/VLAN/IPv4-labb, gör korrekt reparation => verifierad, gör irrelevant ändring => underkänd; ingen körning av originalfixtur får räknas som elevens reparation. Fristående test av rubric mot manipulerad råfil. **STOPP:** statisk scenarioetikett används som aktuell verifiering.

### R6 — Källtrogen fullständig dokumentimport

**Åtgärder:** utvidga inspektions- och mappnings-API till typade Devices, Interfaces, Links, Addresses, VLANs, Routes, Services och ProtocolInstances när bindningar finns. Source-ID och fil-SHA ska vara stabila även för dubbla filnamn; avvisa eller namnge om explicit. ValueMaps, deterministiska transformationer, konfliktsammanställning, choose/skip/replace/preserve, preview och dokumentrevisionskontroll. Ingen fullständig import av fri text som "AI-gissar" kablar. Begränsa ZIP/XML/filstorlekar och falsk komprimeringsdata; adversariella parsningstester. Gör UI Apply atomisk mot aktuell lagrad projektversion, inte bara en lokal JSON-fingerprint. Stöd korrekt partial/document-only när modell saknas.

**Acceptans:** CSV/XLSX/ODS för samma källfakta ger likvärdiga semantiska objekt, bevarar ledande nollor och cellproveniens; koordinatlösa filer importeras och auto-layout ändrar inga fakta; Cancel och stale Apply muterar ingenting; konflikt kräver användarbeslut. **STOPP:** tyst importförlust eller påhittad anslutning.

### R7 — Legacy-trogen UI och professionellt diagnostikflöde

**Åtgärder:** besluta rättigheter/återanvändning för Legacy-UI (pinnad commit \`aac82926ced3dbf4cac09242530762ac3da1fe80\`); dokumentera visuella målbilder och komponentfunktioner. Förbättra topologin med **verkliga klickbara portar och portidentitet**, kabeldragning, enhets-/interfaceinspektörer, VLAN/IP/routes, scenario, observation, diagnos, anteckningar och rapport. En introducerad modul ska synas med rätt supported/discovered-markering. Dela \`webapp/app.js\` efter faktisk domänsyta, inte genom tomma moduler. Använd inga simulerade livepaket. Kör skärmbildsjämförelser på samma viewport och typiska projekt; test både 1440×900, 1920×1080 och 800×800 samt Google Chrome på Linux.

**Acceptans:** från UI går det att importera eller skapa ett varierat nätverk, göra typad VLAN/route/OSPF-förändring, köra verklig INET och tolka resultat, spara/öppna/reparera/exportera; portklick mappar exakt till rätt interface. **STOPP:** kosmetiskt gränssnitt som endast kan ändra rå JSON eller saknar studentflöde.

### R8 — Protokollbredd, säkerhet, regression och leverans

**Åtgärder:** efter godkända R0–R7, utöka standardbaserade kapabiliteter prioriterat: DHCPv4, RIP, BGP, IPv6/ND, TCP/UDP-diagnostik, Wi-Fi, multicast/QoS och övrigt dokumenterat INET-stöd. Varje familj levererar domänbindning, positiva/negativa/kausala motorprov, observationer, UI/träning och begränsningar. Minst 20 *olika*, användbara och verifierade övningar; inga fixturdubbletter räknas. Paketera lokalt Linux/Chrome-flöde för offlinebruk med installations-, start-, uppgraderings-, diagnostik- och dataåterställningsinstruktioner. Granska OMNeT++ Academic Public License mot eventuell kommersiell användning och INET LGPL-krav separat. Skala varierande topologier och mät CPU/RAM/disk/duration i riktig motor.

**Acceptans:** kravmatris med verifierad funktion och faktiska testbevis per protokoll, browser-E2E i Chrome, statisk CI, real-engine och säkerhetsprov, uppmätt resursbeteende, fullständigt användbart incidentflöde. **STOPP:** "Packet Tracer-paritet" deklareras utan funktionsvis mätning eller att licensfrågan ignoreras.

## 4. FAS- OCH MERGEKRITERIER

| Grind | Minsta leveransbevis | Får gå vidare? |
|---|---|---|
| R0 | Återskapad engine-råbeviskedja på exakt commit, körbar CI/rapport, falsk-positiv-test | Ja endast om verifierbart |
| R1 | Samtidig Save-race, cancel/timeout/processgrupp, run recovery/kvoter | Ja endast om korrekta invariants |
| R2 | V2 schema+migration+3 typade vertikaler + UI/importväg + riktiga INET-prov | Ja endast om ingen dubbel sanning |
| R3 | Nya bindningar genom samma API; unsupported fall fail-closed | Ja |
| R4 | Felfri orakel-/manifestkedja + kausala kontroller, råbevis tillgängliga | Ja |
| R5 | Riktig elevreparation och negativ kontroll, rubric och rapport | Ja |
| R6 | Full import av nätverksfakta, dokument-only, koordinatfri, konflikt och atomisk apply | Ja |
| R7 | Chrome/Legacy-kontroll, portinteraktion och integration genom UI | Ja |
| R8 | Bredd + minst 20 verkliga övningar + installation/licens/scale | Produktbedömning kan göras |

**Ingen automatisk merge av PR #2.** PR #1 är stängd utan merge; PR #2 är den aktiva draften mot \`main\`. Efter varje commit ska bevis knytas till **den nya exakta HEAD**. PR #2 får bli "Ready for review" först när det finns en *ärlig avgränsad acceptansbas*: minst R0–R4 och en omedelbart användbar vertikal användarresa enligt R5–R7, eller efter uttryckligt användarbeslut om en mindre intermediär merge. Ingen agent får påstå hela produktvisionen är klar när R8 återstår.

**Ingen konstlad PR-storlek:** den befintliga draft-PR:n är ett integrerbart arbete. Vid fortsatt lång utveckling gör små atomära commits på samma branch tills det finns en logisk granskbar mergepunkt. Om storleken försvårar review, gör uttrycklig plan för kontrollerad uppdelning *först efter* att användaren godkänt den; skapa inte parallella PR:er utan uppdrag.

## 5. TESTMATRIS SOM SKA FÖLJA VARJE ÄNDRING

### Unit / kontrakt
- Typad schema-migration: v1→v2, id-integritet, relationer, validering, canonical roundtrip.
- NED/INI/XML: deterministic sorting, samma dokument→samma output, ogiltig gate/parameter/referens avvisas före körning.
- Import: UTF-8/ledande nollor, xlsx/ods/csv, formulas ej exekverade, dubblettnamn, zip bombs, path traversal, XML entities, source cell, batch-conflict, cancel, stale apply.
- Concurrency: 2+ konkurrerande saves inklusive separata processer; extant project/backup; fsync failure and disk full.
- Evidence: missing/duplicate/truncated \`.sca/.vec/.vci\`, falsk library/build, felskedd commit/seed/filhash, fel resultat vid exit 0.
- Safety: Host/Origin/CSRF, lokal token, CORS, resource exhaustion och path/symlink.

### Real-engine
- Upstream referensprov + minst en standardmodifiering som visar att motorn kan ge avvikande faktiska resultat.
- Ethernet/IPv4: positiv, saknad route, korrekt repair, irrelevant mutation med samma seed.
- VLAN/TCP: positiv, fel tagg, korrekt repair, irrelevant mutation med samma seed.
- OSPF: adjacency state + route table + faktisk data path; negativ area, repair, irrelevant mutation med samma seed.
- RSTP: observerad portstate och forwarding-graf, både loopkontroll och förändrat länktillstånd.
- Minst ett ännu inte designerspecifikt utvalt fall för att falsifiera bindningsarkitekturen.
- Verifiera att stöd för två protokoll i *samma* topologi inte kräver två motorsimuleringar med olika timeline.

### Chrome end-to-end
- Import utan koordinater → auto-layout → skapa/linka/konfigurera → spara → öppna → kör → diagnostisera → reparera → återkör → rapport.
- Stale-tab-konflikt, samtidiga körningar, Cancel, motorn saknas, motorfel och ofullständigt observationsresultat.
- 3+ viewports och jämförelseskärmbilder mot licensmässigt tillåtet Legacy-referensmaterial.
- Webbläsarslag ska dokumenteras: Chromium-test ≠ Google Chrome-test.

### Bevisformat
Minst: \`commitSha\`, \`workingTreeClean\`, \`documentSha256\`, \`documentRevision\`, \`scenarioDefinitionSha256\`, \`expectedSha256\`, \`networkNedSha256\`, \`configIniSha256\`, \`engineRootId\`, \`omnetppBuild\`, \`loadedInetLibrarySha256\`, \`inetVersion/sourceRev\`, \`extensionHashes\`, \`seed\`, \`command\`, \`exitCode\`, \`runStatus\`, \`rawFilesSha256\`, \`observations\`, \`assertionResults\`, \`verifierVersion\`, \`timestamp\`. Detta är exempel på schemafält – dokumentera varje fälts faktiska kontroll. Hashmanifest är **inte kryptografisk extern signering**.

## 6. IMPLEMENTATIONSREGLER OCH KODÄGANDE

| Lager | Tillåtna ansvar | Förbjudet |
|---|---|---|
| \`domain\` | validering och neutral nätverkssemantik | simulerad forwarding och osynliga defaultvyer |
| \`bindings\` (nytt vid behov) | versionerad typad fakta→INET | beroenden till DOM, elev-ID, scenariofacit |
| \`compiler\` | renderer för NED/INI/XML från validerad IR | OSPF-/VLAN-specialfall och motor-"fixups" |
| \`runtime\` | processer, timeout, kvoter, audit, artifacts | syntetiska ping-/routetabeller |
| \`observations\` | parsing, proveniens, typed signals, verifiering | att härleda okända tillstånd som "framgång" |
| \`scenario\` | baseline, mutationer, rubric, sessionsrevisioner | direkta referenser till statiska UI-knappar och falska resultat |
| \`import\` | untrusted-källa→typed plan, semantiska konflikter | auto-gissa kablar eller förbigå validering |
| \`project\` | serialiserbart Save/Open, versioner, evidensreferenser | processer och INET-modulsemantik |
| \`web\` | UI, state, visning och typade kommandon | paketsimulering, rå INI som primär utbildningsmodell |

**Kodgranskning efter varje vertikal:** visa vilka gamla grenar/funktioner som togs bort, vilka ägargränser som infördes, vilka nya specialfall som *inte* infördes och ett nytt adversariellt scenario som går via samma kedja. Kräv förenklad dependency graph före/efter när nya servicegränser skapas.

Ingen "massrefaktorering" utan bevis. Föredra extraktion som direkt testas och tar bort faktisk koppling. Stoppa om nya abstraheringar kräver fler ändringar i huvudcontroller per protokoll än gamla lösningen. Efter sista migreringen av respektive funktion: radera gammal dubblettkod (med tester) i stället för att lämna två vägar i drift.

## 7. ARBETSORDNING OCH RAPPORTERING TILL ANVÄNDAREN

1. Bekräfta PR/head/main och öppna integrationer innan varje arbetsuppdrag.
2. Läs \`MASTERPROMPT.md\`, \`STYRDOKUMENT.md\` och denna plan; inventera aktuella artefakter utan nya antaganden.
3. Välj **en** grind med explicit blockerarlista och baslinjetest. Kör inte tio outforskade "fixar" parallellt.
4. Reproducera problemet och skriv failing test eller neutralt evidensfall **innan** reparation. Ange om empiriskt, source-proven eller risk.
5. Implementera hela vertikalen: schema → binding → engine → observation → import/UI/träning efter grindens scope.
6. Kör relevanta unit, kontrakt, engine och browser-tester. Samma SHA i rapport och bevis.
7. Code review av förändringen + adversariell konkurrens-/mutation-/unsupported-kontroll.
8. Dokumentera \`PASS/FAIL/BLOCKED\` per acceptanskrav, risker och nästa blockerare; ingen passiv CI-väntan.
9. Commita små granskbara steg på samma integrationsbranch; undvik återupplivade parallell-PR:er.
10. Avsluta med saklig sanningsmatris. Inget "komplett" före full produktacceptans.

### Beslutsregler
- **FORTSÄTT:** semantiska invariants bibehålls, nytt modellfall genom samma bindningsgräns, faktiska motorbevis och testbar migrering.
- **OMFORMA:** många nya specialfall, dubbla sanningskällor, controller-/GUI-läckage, falsk verifiering eller dataförlust.
- **OMPRÖVA GRUND:** reproducerad arkitekturoförmåga att samtidigt hantera flera protokoll utan parallell eventmotor efter riktad reparation. Först då överväg helt nytt repository; tidigare arbete i sig är inte argument.

**Produktdefinitionen ändras inte av denna åtgärdsplan.** Alla ännu saknade Cisco Packet Tracer-jämförbara generiska nätverksfunktioner återstår som mål, men ska markeras \`NOT_IMPLEMENTED\` eller verifierad kapabilitetsnivå tills de verkligen fungerar. Utvecklarens uppgift är att bygga dem – inte skriva bort dem ur målet.

---
**Ändringshantering:** denna plan får revideras när ett konkret testresultat ändrar bedömningen, men då med datum, bevis, exakt ändrat krav och motivering. Den får inte bytas ut av en "grön" AI-sammanfattning utan underbyggda råtester.

