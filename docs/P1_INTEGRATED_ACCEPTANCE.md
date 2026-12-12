# P1 – integrerad acceptans

**Aktiv ändring:** [Draft PR #6](https://github.com/Northsw-spec/Sim/pull/6), `feature/p1-integrated-acceptance` → `main`. Basen är `15f470e85670546fb59a8fb57d0e173a073410f1`. P1 är fortfarande `IN_PROGRESS`; denna rapport är avgränsad till verkligt verifierade produktflöden och kvarvarande hinder. Aktuell head och kontroller finns i [PR Checks](https://github.com/Northsw-spec/Sim/pull/6/checks).

**Exakt testad kod-head 2026-12-12:** `a25653f90b099a8229dacd96a3b0024c836e9927` passerade [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/49037163356), [Linux-bygge med paketerat Chromium-prov](https://github.com/Northsw-spec/Sim/actions/runs/49037163348) och [riktiga pinned OMNeT++/INET-matrisen](https://github.com/Northsw-spec/Sim/actions/runs/49037163343). Artefakterna bevarades: `sim-browser-smoke` (2,526,978 byte), Linux-distribution (241,393,740 byte), Linux-körningsbevis (872,192 byte) och `v3-pinned-raw-evidence-49037163343` (30,777,893 byte; rapportens 97 nativefall är fortsatt uppdelade i 90 beteendeassertade och 7 konstruktionstestade). Artefakterna har GitHubs retention till 2027-01-11 UTC. Dessa körningar verifierar `a256`; varje efterföljande PR-head måste själv passera samma relevanta grindar. Se PR:ns aktuella checks innan en status räknas som slutlig.

## Resultatstatus

| Status | Område | Underlag och avgränsning |
|---|---|---|
| **VERIFIED** | Källimport till v3 | Browserprovet importerar explicita element, länkar och fakta från CSV, XLSX och ODS; hash, blad, rader, celler och användarens exkluderingar bevaras. Importerad graf jämförs semantiskt med den granskade källgrafen. |
| **VERIFIED** | Migrering och återläsning | v1- och v2-projekt migreras till giltig v3. Dokument-ID, fysiska länkar och `ViewLayout` bevaras genom export/import och Save/Open. Importerat körbart v3-projekt går via ordinarie EngineIR, kompilator och pinned OMNeT++/INET. |
| **VERIFIED** | Lagring, samtidighet och replay | Browserprovet avvisar korrupt projekt utan arbetsyteförlust, provar `503 LOCAL_IO_ERROR` och lyckad omförsökning, kör två samtidigt antagna native-runs med separata journaler och återspelar råbevis separat. Två samtidiga exporter jämför varje arkivmedlems SHA-256 med originalexporten. |
| **VERIFIED** | Process- och återhämtningsgränser | Source CI regressionsprov täcker säkra flertrådade launcher-anrop, arvda resursgränser, processgruppsavbrytning, återtag av avbrutna journaler, rollback vid `fsync`/valideringsfel, begränsningar och autentiserad evidensåtkomst. Produktlaunchers använder inte `preexec_fn`. |
| **VERIFIED** | §6 A–D, för de angivna profilerna | A–D körs genom samma v3 → EngineIR → verkliga INET → råbevis/replay-väg. Det obligatoriska pinned-underlaget har 97 fall: **90 beteendeassertade och 7 konstruktionstestade (`ENGINE_TESTED`)**. De senare räknas inte som beteendebevis. |
| **PARTIAL** | Adapterutbyggnad | Registreringar för protokollfakta, beroenden, gate-/media- och kanalvillkor är dataägda; generisk komposition i kärnlagren är arkitekturtestad. Nya adapters kräver fortfarande källgranskade NED-kontrakt och positiv/negativ native-verifiering. Ingen ny alternativ eller syntetisk motor används. En ny mediefamilj har ännu inte bevisats med en egen native-adapter. |
| **PARTIAL** | Importbredd och långvarig användning | Importen är begränsad och explicit mappad; automatisk mappningsförslagstjänst, omfattande verkliga arbetsböcker, import-/körningssoak över längre tid och Chrome/Firefox-körningar saknas. Browsergrinden kör Chromium. |
| **PARTIAL** | Upprepade OSPF-bärvågscykler | Nativeprovet kontrollerar två verkliga länk-ned/upp-cykler och högst en ny `Full`-grannövergång och ruttinstallation per cykel. INET:s ordinarie `setCarrier` skickar endast signal vid tillståndsändring; samma-tillstånds dubbelnotifiering kan inte skapas via den verifierade `ScenarioManager`-API:n. Källpatchens `DOWN_STATE`-vakt testas separat. |
| **BLOCKED** | Live pause/step, allmän vendor-fidelitet och kommersiell distribution | Appen har ännu inte en verifierad OMNeT++-styrbrygga för pause/step/live-inspektion. Cisco/Juniper/Fortinet-beteende kan inte härledas från generiska INET-modeller. Den inkluderade OMNeT++ Academic Public License 1.1 är icke-kommersiell; kommersiell distribution kräver separat licensbeslut. |
| **BLOCKED** | Ännu obundna protokoll/modeller | IPv6/NDP, BGP, godtyckliga INET-kompositioner och PDF-dokument får inte exekveras via dessa bevis. Okända källfakta bevaras eller avvisas, aldrig konverteras till fungerande topologi genom antaganden. |

Resultat för den här revisionen är giltiga först när de relevanta jobben har exekverat och passerat på PR:ns exakta aktuella head. PR:ns checkar är auktoritativa; saknat, hoppat över eller rött relevant jobb är `BLOCKED`. Pinned-jobbets artefakt `v3-pinned-raw-evidence` bevarar råa `.sca`, `.vec`, `.vci`, `.rt`, `.elog`, körloggar, manifest och rapporter. Linux-jobbet sparar dessutom paketerat Chromium-bevis. Varje native-manifest innehåller källrevision, seed, motoridentitet, råfils-SHA-256 och replaystatus.

## §6 – varierade arkitekturprov

| Prov | Verklig produktkomposition och orakel | Resultatgräns |
|---|---|---|
| **A. Ethernet, IPv4, statiska rutter** | `tools/run_typed_v2_integration.py --document-version 3`: två- och tre-routertopologier, tre-interface-router, korrekt väg, saknad route, irrelevant ändring, reparation, fel next-hop och fel egress. Native PingApp-utdata jämförs med installerade ruttabeller; käll- och bevisidentitet replayas. |
| **B. VLAN, bryggning, RSTP** | `tools/run_v3_vlan_integration.py`: TCP-data över två switchar och negativ fel-taggsvariant med riktiga drop-räknare. `tools/run_v3_stp_integration.py`: tre-switch-ring och produktens kompilerade observer bekräftar tre noder, minst en discarding-port, två forwarding-länkar och sammanhängande loopfritt träd. |
| **C. OSPF och fysiskt fel** | `tests/three_router_ospf_acceptance.py`: tre routrar, faktiska OSPF-grannövergångar, R1:s `.rt`, ICMP före/under/efter avbrott och en extra andra ned/upp-cykel. Logg och ruttfilens SHA-256 måste stämma med det oberoende replay-manifestet. Upstreamhash och ostödd broadcast-profil avvisas före motorkörning. |
| **D. Breddprobe** | `tools/run_v3_wireless_integration.py` verifierar WLAN-när/avlägsen ICMP-fall. `tools/run_v3_multiapp_integration.py`, DHCP-, TCP-, UDP- och blandad native-svit kombinerar routing, applikationer och negativa kontroller. WLAN-resultatet gäller den angivna ad-hoc-profilen, inte AP-association eller generell Wi-Fi-fidelitet. |
| **Fail-closed-kontroll** | Oregistrerad namespaced media bevaras i dokumentet men stoppas som `NOT_SEMANTICALLY_BOUND`; okända fakta blir inte körbara. Medvetet obundna vendor-profiler och OSPF-sammansättningar får namngivna blockerare. |

Matrisens omfattning är de explicit listade profilerna, inte alla INET-moduler eller alla möjliga interoperabiliteter. `capabilities/engine-proof-coverage-v1.json` och `tools/audit_engine_coverage.py` håller de obligatoriska 97 fallen åtskilda från tio referenskatalogfall och de separata OSPF-transitfallen. De sju konstruktionstesterade fallen behåller statusen `ENGINE_TESTED`; de räknas aldrig in bland 90 beteendeassertioner.

## Import, proveniens och återhämtning

Browserprovet i [tests/packaged_browser_acceptance.py](../tests/packaged_browser_acceptance.py) använder den paketerade applikationen i Chromium. Tre inlästa filer ger ett v3-dokument: CSV för element, XLSX för relationer och ODS för fakta. Provet sparar indatafilerna, inspektionstid och SHA-256 i `source-sha256.json`; importkvittona innehåller dokument-ID, källfil, källhash, blad, rad/cell, objektidentitet och explicit beslut. En separat `Notes`-flik och okänd kolumn kräver `EXCLUDED_BY_USER`. Den semantiska jämförelsen ignorerar endast importens provenance-fält och kräver oförändrade element, relationer, fakta, simuleringsparametrar och INET-inställningar. Layout skapas och sparas separat.

Source-only Chromium-smoken i Static CI driver även den dokumenterade XLSX-profilen. Dess 16 rapportomslagsblad och okända kolumner visas var för sig i förhandsgranskning och full import. Kandidatknappen förblir spärrad tills varje post uttryckligen exkluderats; kvittot anger besluten, medan originalarbetsboken och dess hash bevaras.

v1- och v2-formaten i detta prov är dokumenterade projektformat. v2-fixturen skapas av den riktiga v1→v2-migratorn, inte av en separat nätverksmodell. Båda migreras till giltig `NetworkDocument v3`; källidentitet, länk-ID:n och vykoordinater round-trippar genom Save/Open. Ett gammalt XML-konfigurationsfält hålls granskningsbar källdata; motorstart blockeras tills användaren uttryckligen anger typade IPv4- och ICMP-fakta. CSV/XLSX/ODS-importen jämförs sedan mot motorn genom den vanliga EngineIR/INET-vägen och råutdata verifieras av separat replay.

Parsern exekverar inte kalkylbladsformler och avvisar makro-/extern entitetsunderlag och osäkra ZIP/XML-strukturer. Tabeller är begränsade till 5 000 rader och 200 kolumner; arkiv, filer, mappningar och den samlade v3-recordbudgetten har kodade gränser. Överskridanden ger fel före kandidatutökning. Dokument som saknar verifierade portar, ändpunkter eller bindningar blir inte en exekverbar länk. Importen är fortfarande en expert-/kolumnmappad väg, inte generell automatisk tolkning av godtyckliga arbetsböcker.

Felprov bevarar aktiv arbetsyta vid korrupt fil; skrivfel ger `503 LOCAL_IO_ERROR` utan att skriva om den sparade revisionen och lyckad retry följs av återöppning. Lagringsregressionerna provar även `fsync`-fel, ogiltig publicerad post, revisionskonflikt, symlänk, korrupt journal och återstart med `INTERRUPTED`. Samtidiga körningar får skilda run-ID:n, journaler, arbetskataloger och manifest. Upprepade samtidiga evidensexporter hashas medlem för medlem mot samma original.

## Arkitekturval och korrigerade rotorsaker

**Behåll v3/EngineIR och utöka adapterregistren.** Att hårdkoda fler medietyper i den centrala kompilatorn skulle återinföra en familjeswitch och bryta separeringen. Att låta godtycklig NED/INI-text bli en adapter skulle däremot inte bevisa semantik. Den valda gränsen bevarar nya namespaced dokumentationsfakta, men exekverar endast media- och protokolladaptrar med versionsbundna port-/kanal-, faktakäll- och NED-kontrakt. Oberoende NED-källgranskning och riktiga motorassertioner krävs fortfarande innan en adapter registreras som produktstöd.

Rotorsaksfixar i denna PR:

- Okända, välformade fysiska media kunde inte ens sparas i kapslade grupper på grund av en schema-/IR-whitelist. Nu bevaras source-modellen; den fysiska adaptergränsen avvisar okänt medium som `NOT_SEMANTICALLY_BOUND` före kompilering.
- Den centrala `physical_bindings`-koden hade en medietyp → kanaltyp-switch. Kanalvalidering delegeras nu till registrerade adapterkontrakt.
- Importkontrollen upptäckte tidigare okända fält/ark först efter att tabellrader byggts ut. Mappingform, exkluderingar och total recordbudget kontrolleras före kandidatbyggande; exkluderingar kvitteras i provenance.
- `preexec_fn` satte resursgränser i flertrådad processlaunch. Resursgränserna sätts nu i ett kortlivat session-ledarprogram som `exec`-ersätts med samma PID/processgrupp; grupptömning, timeout och quota-grindar är oförändrade och regressionstestade.

## OSPF: fysisk återanslutning

I INET 4.7.0 stänger `Ospfv2::receiveSignal` ned OSPF-interface och `reset()` stoppar Hello-/Wait-/ACK-timers samt avlägsnar grannar när `F_CARRIER` faller. Upstream-grenen vid carrier-retur återstartar inte den nedstängda OSPF-gränssnittsmaskinen. Granskade alternativ:

1. **Produktadapter mot befintlig publik API:** `Ospfv2Interface::processEvent(INTERFACE_UP)` har rätt tillståndsmaskinssemantik, men `Ospfv2` exponerar inget offentligt API som ger Sim åtkomst till rätt privata interface. Modul-/nodomstart skulle också påverka övriga protokolltillstånd.
2. **Versionsbunden Sim-kod runt motorn:** att leta upp privata router-/area-/interface-objekt skulle kopiera INET:s interna livscykel och knyta Sim hårdare till intern struktur utan att lösa API-glappet.
3. **Granskningsbar patch i den pinnade upstream-källan (vald):** när den fysiska INET-interfacenheten har administrativt up-läge och bärvåg skickas INET:s ordinarie `INTERFACE_UP` endast till matchande OSPF-interface i `DOWN_STATE`. INET startar då normala timers, Hello, grannskapsuppbyggnad och routinguppdateringar.

Patchen är [tools/inet-4.7.0-ospfv2-carrier.patch](../tools/inet-4.7.0-ospfv2-carrier.patch) mot INET `dfe270b21f38856874e3ba50ef964bd557e4bb99`. Den återställda/inlästa `libINET.so` måste ha SHA-256 `f8f85c034f92573bb11b16035348009459ab866030cc021c975a589ed5da31a7`; `restore_engine.py --verify-existing` verifierar hela installationen och tillåtna relocationer. Applikationens kompositionsgrind öppnar bara tvåsidig point-to-point Ethernet i OSPF backbone-arean. Upstreamhashen `89dc037f8cce599ac74d0e84b1f7ce5a212fd87e1de7278fc8906b82caf45096` och ostödda profiler som broadcast förblir blockerade som `UNVERIFIED_PROTOCOL_COMPOSITION`.

Det separata OSPF-provet bevarar varje körnings ursprungliga logg, `.rt`, scalars/vectors, manifest, seed, tidsstämplar och SHA-256. Det andra ned/upp-förloppet kräver två återetableringar av grannskapet och exakt sekvens av installera/ta bort/installera/ta bort/installera rutt. Fysisk återställning är därmed verifierad i den avgränsade profilen. Produkten exponerar inte någon generisk mekanism för att tvinga fram en identisk `F_CARRIER=true`-signal; INET:s `setCarrier` undertrycker same-state-notifieringar och `ScenarioManager`-kontraktet avvisar samma-tillstånds återanslutning. Den testade tvåcykelkörningen bevisar dubbla **riktiga** återhämtningsförlopp, inte en separat injektion av en omöjlig same-state-signal. Källpatchens `DOWN_STATE`-vakt är regressionstestad.

**Underhåll och distribution:** INET:s LGPLv3-notis och motsvarande fullständiga källa ligger i motordistributionen. Modifierad delad INET-biblioteksfil behöver fortsätta kunna identifieras och ersättas/relänkas i en licensenlig distribution; den nuvarande strikt hashpinnade motorn har ännu ingen slutlig användarväg för extern ersättning. OMNeT++ är inkluderat under Academic Public License 1.1 med icke-kommersiellt användningsvillkor; detta hindrar kommersiell distribution utan separat kommersiell licens. Varje framtida uppdatering kräver återapplicering och granskning av patchen, ren ombyggnad, verifiering av den verkliga laddatun `libINET.so`, samt uppdatering av installerat motorinventarium, hashmanifest och paketerade segment. Distribueringsbeslutet är blockerat tills licens-/relänkningsvillkoren är godkända.

## §6.1 – visionstäckning och nästa grind

| Visionens del | Status | Kod-/bevisgrund och nästa falsifierande prov |
|---|---|---|
| Kanonisk identitet, layout, projekt, migrering | **VERIFIED för v1/v2 och v3-flödena ovan** | `NetworkDocument v3`, separat `ViewLayout`, atomiskt projektlager och browser Save/Open. Lägg till fler historiska revisioner innan bred migrationsgaranti. |
| Interface, gates, kapsling och fysiska medier | **PARTIAL** | Kapslad NED-komposition och explicit Ethernet/PPP verifieras; okänd media bevaras men stoppas. Kör framtida ny medieadapter positivt/negativt på native-motor innan dess stöd öppnas. |
| L2, L3, routing och protokoll/applikationskomposition | **PARTIAL** | A–D och 97-fallsmatrisen påvisar varierad verklig trafik och fel. IPv6/NDP, BGP, bred OSPF, allmän AP/WLAN och andra kombinationer återstår. |
| Adapter-/kompilatorgräns | **PARTIAL** | Protokollkontraktets beroende-DAG och ordningsoberoende registrering testas; kärnlagren importerar inte konkreta adaptrar. Bevisa nästa protokoll och ny enhets/mediafamilj utan central kompilatorändring. |
| UI, import, autentisering, Save/Open, inspektör och evidens | **VERIFIED för Chromium-flödet** | Browser E2E går genom autentiserade API:er. Chrome/Firefox och generell auto-mappning är inte verifierade. |
| Körning, avbrott, resurser, journal, replay | **VERIFIED för run/stop/restart och specificerade gränser** | Riktig motorprocess, processgrupp, bounded CPU/minne/filutdata, råbevis och replay. Live pause/step/inspect återstår. |
| Scenarier, felinjektion och skalning | **PARTIAL** | Typade länkhändelser och kontrollerade native negativa fall; observerad 500-värdsskalning är en mätpunkt, inte generell garanti. Soak/långvarig användning återstår. |
| Vendor-fidelitet, licens och uppgradering | **BLOCKED för extern produkt-/kommersiell bredd** | Generisk INET får inte påstå vendorbeteende. Kommersiell motordistribution och utbytbar modifierad INET behöver licens- och paketeringsbeslut. |

### P1-exitbedömning

Den här ändringen åtgärdar verifierade brister och täcker §6 A–D:s minimiprover i angivna profiler. Det räcker inte för att markera P1 `DONE`: samma-state carrier-dubbelnotifiering har ingen direkt runtime-injektionsväg, bred medie-/enhetsadapter har ännu ingen ny native-positiv komposition, och §6.1:s runtime-styrning, importbredd, soak samt licens-/relänkningsgrind återstår. P1 förblir `IN_PROGRESS` tills samtliga relevanta slutjobb passerar exakt head, OSPF:s gränser är accepterade och ägaren beslutar nästa arkitekturprov. Merga inte utan uttryckligt godkännande.
