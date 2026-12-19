> Historisk evidens per angiven revision. Äldre Soak-resultat och grindar gäller inte aktuell styrning. Se CURRENT_PHASE.md för nuvarande status.

## Versionsbunden eBGPv4-profil

I Draft PR #6 har en avgränsad `network.routing.bgpv4.instance@1`-adapter
verifierats med pinned INET 4.7.0 på produktkod-HEAD
`5c5e3db618b7737751cbde7b38a0d62ba9df9d7f`. Det native route-cycle-provet
använde två direktlänkade routrar på Ethernet-/30, ett anslutet annonserat
IPv4-prefix per router, OPEN/UPDATE-observationer, ICMP-prober före/under/efter
peer-länkavbrott samt oberoende replay av den hashbundna routingtabellen.
Observerad route installerades, drogs tillbaka och installerades igen.

En efterföljande källvalidering avvisar lika `connectRetryTime`-värden mellan
peers, eftersom INET 4.7.0 kan kollidera vid samtidiga aktiva återförsök.
Denna ändring har en riktad negativ regression. Det senaste exact-head-resultatet
ska kontrolleras i [PR #6-checkarna](https://github.com/Northsw-spec/Sim/pull/6/checks).
Adaptern kräver också att typat `routerId` matchar lokal peer-interfaceadress,
vilket följer INET 4.7.0:s IPv4 OPEN-identifierare. iBGP, policyfilter,
multipath, redistribution, alternativ failoverväg, IPv6/MP-BGP och generell
BGP/RFC-konformitet ingår inte. Detta ändrar inte P1/P2-status och godkänner inte merge.

# P1 – integrerad acceptans

## Aktiv bedömning efter native-root- och compile-manifest-korrigering

### Status och evidensregel

P1 förblir `IN_PROGRESS`. §6.1-beslutet, aktuellt exact-HEAD SHA, Static/Linux/native/Extended-resultat, G5-status och verifierade run-/job-/attempt-/artifact-ID:n redovisas i live [PR #6-beskrivningen och checkarna](https://github.com/Northsw-spec/Sim/pull/6). Äldre PASS flyttas inte till en ny revision. Det tidigare felet i en-paketassertionens operator korrigerades och a3c3164-browserfelet spårades till ett osamordnat svar på initieringens tomma projektvalidering; Chromium-testet matchar nu det importerade dokument-ID:t innan det bedömer svaret. En ytterligare adversariell callback-regression fångade `1 == True` i den opägda-fältkontrollen; registryt jämför nu JSON-värdetyper strikt innan accepterad adaptertransformation. `efa18ad` avslöjade dessutom att startup kunde vinna över en import medan tom arbetsytevalidering fortfarande var aktiv; importen köas nu bakom initieringen och det paketerade browser-provet reproducerar ordningen deterministiskt. Compile-manifestets modellaktivering räknar nu både `network.device` och `network.module`. Endast exact-HEAD-körningarna avgör om ändringarna passerar.

De två tidigare identifierade strukturella bristerna är implementerade i produktkoden:

- **Native-root adapterägarskap:** generisk NativeRootApplication i sim/native_root_contract.py och EngineIR innehåller endast identitet, kind/version, source-bound modulväg och typad data. V3- och IR-gränserna validerar den generiska formen och NED-vägen utan PingApp-semantik. ICMP-root@2 ägs i inet_icmp_traffic_binding.py, dess source oracle granskar INET:s faktiska PingApp/IApp-kontrakt och GraphBindingContract binder adapterversion, källa, ägarskap och effekter. Adapterlivscykeln fryser source expectations före projektion och verifierar exakt emitterade settings. Den generella INI-renderaren känner endast till scope native-root-module och serialiserar typade settings; den har ingen PingApp- eller ICMP-semantik. Okänd app, saknad adapter, version-/motorglapp, fel parameter, konflikt/dubbel ägare och runnerägda settings avvisas fail-closed.
- **MASTERPROMPT §4.4 compile-manifest:** sim/compile_manifest.py producerar schemaVersion 1 med kanonisering sim-json-v1: UTF-8 JSON, sorterade objektfält, kompakt separatorformat, icke-finita tal avvisas och exakt en avslutande LF. Manifestet innehåller identitet/revision/hash för källan, motormål och inventariehash, modul-/adapterbindningar och ägarversioner, explicit stöd och sluten unsupported-regel, gate/interface-karta, source-bound native-root-konfiguration, NED lineage/submodule dependencies, verkliga adapterkanter och genererade NED/INI-hashar. Det säger CONFIGURATION_COMPILED_NATIVE_BEHAVIOR_NOT_ASSERTED_BY_COMPILE_MANIFEST; endast native assertions kan styrka trafik eller route-observationer.
- **Körnings- och replay-integrering:** run_scenario arkiverar exakt compile-manifest som compile-manifest.json och binder dess hash i run-manifest v3/r0-5. Independent verifier kontrollerar råfilshashar, run-manifesthash, arkiverad compile-manifesthash, exakt kanonisk byteform och en ny kompilering från samma källdokument/adapterplan. Compile-manifestet innehåller inget run-ID, så bindningen skapar ingen cirkulär hash.
- **Falsifierande native control:** en ny 14:e generella modellcase ändrar endast PingApp-count från tre till ett mot samma källa, mål, topologi, seed och tidsfönster. Den oberoende rådataverifieringen kräver exakt en PingApp-sändning och en mottagning. Releasekontraktet behåller fyra source-bound native-root-cases, sex construction-only ENGINE_TESTED-cases och lägger till denna kausala kontroll; den obligatoriska matrisen är 102 fall i 17 sviter. Beviset krävs på exakt slutlig SHA innan något native PASS hävdas.
- **Bakåtkompatibel v3-ingress:** tidigare giltiga `simulation.nativeRoot.icmpProbe` och `icmpProbes` deklareras som alias av versionsbundna ICMP-adaptern. Registry-dispatchen kontrollerar entydigt ägarskap och INET-version, adapter-normaliseringen får endast ändra de ägda fälten, och samma oberoende native-root source oracle validerar den kanoniska typed formen. Felaktiga/okända applikationer, blandad legacy/typed auktoritet, adapterlös app och runnerägda parametrar avvisas; källobjektet muteras inte.

### Krav för krav — MASTERPROMPT.md §6.1

| §6.1-krav och källa | Tillämpning | Implementation och falsifierande verifiering | Arkitekturstatus; körningsresultat i live PR |
|---|---|---|---|
| **1. Spårbar vision→förmåga→arkitektur→bevis-matris.** §6.1.1 omfattar modeller, portar/media/topologier, L2/L3, IPv4/IPv6, routing/switching, appkomposition, tid/fel, skala, vendor-gränser och versionering. | P1 kräver synliga gränser och bevis; framtida modeller får vara unsupported. IPv6/NDP är P2. | `docs/ENGINE_PROOF_COVERAGE.md`, capability-manifestet och compile-manifestet mappar stöd, ägare, versioner, gate/interface och beroenden. Negativa tester avvisar saknad/fel version/ägare och osupporterade kombinationer. | Arkitekturkartan finns; native/replay bedöms endast med exact-HEAD PR-evidens. |
| **2. Hela produktlivscykeln.** §6.1.2: UI/projekt, import/layout, scenarier/fel/prober, motor, observation/replay, säkerhet/licens och resurser. | P1 tillämpar v3, Linux UI, Save/Open, G5, verklig motor och evidensflöde; v1/v2-migrering är ej beställt. | Compiler/run/replay integrerar manifestet; G5-SIM täcker import och G5-DOC dokumenttransaktioner. Manifestet skiljer konfigurerad binding från observerat beteende. | Produktvägarna finns; Linux/Chromium/G5/native/replay-resultat är exact-HEAD och livespårade i PR. |
| **3. Adversariell gap- och beroendeanalys.** §6.1.3 kräver klassificering, kod-/testgrund, allvar, beroenden, falsifiering och korrigeringsstrategi. | P1 kräver fail-closed ägarskap, version, konflikter och verkliga kompositionsbevis. | `GraphBindingContract` och registry kontrollerar DAG, dubbel ägare, source oracle, adapterversion, effekter och konflikter; root apps går genom samma adapterplan. Regressioner avvisar okänd/adapterlös/felversionerad app, saknade facts, felaktiga/runnerägda parametrar och felbunden evidens. | Fail-closed-kontrakten är implementerade; native/replay-status är SHA-bunden i PR. |
| **4. Riktningsbeslut.** §6.1.4 väljer BEHÅLL/OMFORMA/ERSÄTT GRUNDEN utifrån reproducerbara motbevis. | P1: korrigera rotfel utan parallell motor eller försvagade grindar. | **BEHÅLL** NetworkDocument v3, EngineIR och enda OMNeT++/INET-vägen. **OMFORMA** root-appgränsen till adapterägd typed projection; **TILLFÖR** §4.4-manifestet. Generell `ini_renderer.py` har ingen PingApp-specialgren. | Riktningsbeslutet är implementerat; exakta beteenderesultat står i PR-evidensen. |
| **5. Varierade konkreta arkitekturprov.** §6.1.5 och §6 A–D kräver olika kompositioner, topologier, protokoll, positiva/negativa kausala fel, observation/replay och fail-closed. | P1 kräver representativa verkliga A–D-prov, inte varje framtida protokoll. | Coverage-kontraktet kräver 102 nativefall: 18 executable fact kinds och 17 suites; omfattar protokoll-/topologikombinationer och varierade adapterfästen. | PASS kräver alla obligatoriska råfall och independent replay på samma SHA. Två route-dumpfall och sex konstruktionstest förblir `ENGINE_TESTED` utan beteendeassertioner. |
| **6. Startkriterium före import-Fas A.** §6.1.6 kräver förenliga arkitekturgränser och korrigerade kritiska beroendefel före större bredd. | P1 prövar arkitekturberedskap; denna bedömning startar inte automatiskt en senare fas. | Root-appägarskap och §4.4-kompileringskontrakt finns. V3-ingress, explicit unsupported-gräns och dokumentationsrelation ≠ fysisk länk förblir fail-closed. | §6.1-status följer exact-HEAD-beslut i PR; P1 förblir `IN_PROGRESS` tills ägarbeslut. |

Den första Linux-körningen efter denna ändring (`50061270376` / `154332391726`, attempt 1 / `pull_request`, HEAD `7449210`) nådde det paketerade Chromium-flödet men föll när projektlistan inte visade en direkt sparad fixture efter reload. Rå launcher-logg `browser/launcher.log` visar att testinterceptorn fortsatte pausa den nya tomma valideringen efter reload; därför anropades projektlistans GET inte. Felet reproducerades lokalt före korrigeringen. Testharnessen håller nu bara det avsedda första anropet och kontrollerar att fler tomma valideringar passerar. Det lokala flödet passerade sedan Save/reload/projektlisteassertionen men stoppades före native-exekvering eftersom lokal INET-bibliotekshash inte motsvarade inventoryns pinnade artefakt. Det lokala försöket är inte ett native-resultat; den nya testharnessen måste verifieras i omkörda PR-workflows på slutlig SHA. Linux-felets Static-körning (`50061270418` / `154332393147`) föll endast vid den avsedda native/Linux-gaten; dess separata browser-smoke-jobb (`154332393859`) passerade.

På samma `74492102da23c1b1060340ad8bacf86b459526e2` föll Extended-dispatch `50061314057`, jobb `154332549610`, attempt 1 / `workflow_dispatch`: history-retaining-profilen hann 45 godkända native-körningar med replay innan CPython 3.13.5 kastade `SystemError: ../Objects/tupleobject.c:911: bad argument to internal function` under `dataclasses.fields()` från `_strict_ir_equal`. Cleanup och restart kördes inte. Råartefakt `17119768017` har GitHub-digest `sha256:6c19328408fc33173357e60175a103b57b5f710c0fdbca74415cff4caca01054`, även bekräftad som lokal ZIP-SHA-256 efter nedladdning. Den konkreta orsaken reproducerades: en parallell `gc.get_objects()`-snapshot tog temporärt referenser till en tuple medan CPython byggde den ur fältiteratorn och triggade samma `_PyTuple_Resize`-fel efter 5 226 iterationer. `tests/native_soak_acceptance.py` tar inte längre sådana samtidiga objektcensus-referenser; GC-generationräknare och övriga RSS/FD/worker-/tracemalloc-mått kvarstår, och en regression förbjuder object census. Detta korrigerar Extended-testets diagnostiska sampler, inte produktkompilatorn. Extended A/B/D är **FAIL på 744**; cleanup/restart och nya exact-HEAD-resultat behövs för att bedöma korrigeringen.

IPv6/NDP ligger kvar i P2. Frånvaro av BGP, DNS, NAT/ACL, QoS, framtida INET-versioner, full vendor-fidelitet eller Packet Tracer-paritet är inte P1-blockerare; unsupported kombinationer ska fortsatt fail-closed. Main-only-attestering är `NOT_RUN` utan legitim godkänd main-build; ruleset 29378914 förblir oförändrat. Även vid §6.1 PASS stannar P1 `IN_PROGRESS` tills ägaren uttryckligen godkänner fasövergången.

## Historisk adversariell bedömning — verifierad baslinje 25499ac, PARTIAL-beslut före korrigeringarna

### Beslut och tolkningsgräns

**§6.1: PARTIAL.** Produktkällan ändrades inte efter `25499ac`; `4fa9a97` och `a40facd` är dokumentationsrevisioner. På exakt `a40facd` passerade A–D, G5-SIM, G5-DOC, native replay, Static CI, Linux/Chromium, pinned native och Extended A/B/D inom sina angivna profiler. Kvar finns en konkret arkitekturavvikelse i den direkta native-root-vägen som gör att hela EngineIR/INI-kedjan inte är protokollneutral.

MASTERPROMPT.md §6.1 kräver en appomfattande arkitekturprövning och konkreta utbyggnadsgränser. Den säger uttryckligen att alla framtida protokoll, varje INET-modul, allt UI och full Packet Tracer-paritet inte behöver vara färdigimplementerade. Frånvaro av IPv6/NDP, BGP, DNS, NAT/ACL, QoS, framtida INET-versioner eller full vendor-fidelitet är därför **inte** orsaken till PARTIAL; dessa är korrekt avgränsade framtida eller `UNSUPPORTED` funktioner. Den bindande neutralitets-/adapterägarskapsbristen finns i native-root-ICMP-vägen. Därtill fann denna återgranskning att MASTERPROMPT.md §4.4:s uttryckliga `compile-manifest` saknas som separat kompilatorutdata: detta är en kvarvarande helarkitekturbrist, men fasregistrets P1-exit anger inte manifestet som ett eget villkor. Scope-skillnaden redovisas öppet och frånvaro av framtida protokoll görs inte till blockerare.

**Format-/fasnot:** Fasregistertabellens äldre formulering `import/migrering/Save/Open` står i spänning med ägarbeslutet om v3-only-ingress och inget v1/v2-importstöd eller automatisk migrering. Den styrande tolkningen för P1 är därför verifiering av v3-import, Save/Open och projektpersistens; framtida schemaväxling kräver ett separat ägarbeslut. Originalformuleringen har inte omtolkats till krav på v1/v2-stöd.

### Krav för krav — de sex bindande punkterna i §6.1

| Krav och källa | P1 eller framtida funktion | Produktkod och bevis | Status, begränsning och falsifiering |
|---|---|---|---|
| **1. Spårbar vision→förmåga→arkitektur→bevis-matris.** MASTERPROMPT.md §6.1.1 omfattar modeller, portar/media/topologier, L2/L3, IPv4/IPv6, routing/switching, protokoll-/appkomposition, tid/fel, skala, vendor-gränser och versionering. | **P1:** visa ansvar, faktisk kapabilitet och evidens. **Framtid:** protokoll eller modeller utan adapter/nativbevis ska förbli avvisade. | Denna matris, `docs/PROTOCOL_ARCHITECTURE.md`, `docs/ENGINE_PROOF_COVERAGE.md` och `capabilities/engine-proof-coverage-v1.json` kopplar källa, adapter, modell, versionsscope, tester och native-suiter. Versionerade kontrakt finns i `sim/protocol_contracts.py` och `sim/binding_registry.py`; unsupported modeller passerar inte `sim/execution_gate.py`. | **VERIFIED** som spårbar arkitekturbedömning och kapabilitetsgräns. Native-stöd är endast de namngivna profilerna i 18 faktatyper/17 sviter; upstream-närvaro eller registrering höjer inte status till beteendestöd. Motprov: ny icke-registrerad fakta, fel version eller fel modellkombination ska avvisas utan grafmutation. |
| **2. Hela produktens genomgående livscykel.** MASTERPROMPT.md §6.1.2: UI/projekt, import/layout, scenarier/fel/prober, motor, observation/replay, säkerhet/licens och resurser. | **P1:** kanonisk v3-kompilering, representativ UI/import, Save/Open, motorflöde, råbevis/replay och process-/projektåterhämtning. **Framtid:** ägarbeslutade schemaövergångar och ännu ej stödda funktioner. | Den normala grafvägen går från `NetworkDocument v3` via `sim/semantic_v3.py`, neutral graf-`EngineIR`, versionerade adaptrar, `sim/compiler.py`, körningstjänsten och separat evidensverifiering. Import/layout ligger i `sim/import_service.py`, `sim/import_v3.py` och `webapp/legacy/`; projektjournal, Save/Open/recovery i `sim/projects.py`; körning/evidens/observation i separata tjänster. Linuxpaketerad Chromium körde G5-DOC och G5-SIM. Den särskilda `simulation.nativeRoot.icmpProbe(s)`-vägen är undantaget: dess ICMP-appar passerar inte samma adapterägda appkontrakt. `GeneratedModel` returnerar NED/INI och modulnamn men ingen separat §4.4 compile-manifest; körningsmanifestet binder körning, källor och motor men saknar uttrycklig gate/interface-karta och beroendegraf. | **PARTIALLY_VERIFIED.** De tillämpliga UI-/projekt-/import-/native-/replayflödena passerade. Native-root-ICMP-grenen bryter neutral appägarskap. Compiler-manifestkravet i §4.4 är `MISSING` som separat utdata; det är inte ett falskt native-beteendepåstående och fasregistrets P1-exit namnger det inte separat. Framtida schemaövergångar är ägarbeslutade och ej ett P1-krav. |
| **3. Adversariell gap- och beroendeanalys.** MASTERPROMPT.md §6.1.3 kräver klassificering, kod-/testgrund, allvar, beroenden, falsifiering och korrigeringsstrategi. | **P1:** verifiera ägarskap, versionsmatchning, konflikt- och fail-closed-grindar. **Framtid:** oprövade kompositioner ska markeras `DESIGNED_UNPROVEN`, `BLOCKED` eller `UNSUPPORTED`, inte PASS. | `GraphBindingContract` anger versionsbundet faktaägarskap, DAG-beroenden, modellaktivering, INI/NED-claims, source-oracle och adapterägda runtime guards. Hela registret, även inaktiva poster, valideras för dangling/cyklisk DAG, dubbla ägare, överlappande settings, fel guard-shape och guard-/adapterversion. `sim/protocol_projection.py` isolerar adaptersteg och kontrollerar exakta källeffekter. `GeneratedModel` och `tools/run_scenario.py` ger däremot ingen separat compile-manifest med gate/interface-karta och beroenden enligt §4.4. | **PARTIALLY_VERIFIED.** Adapter-DAG och ägarskapskontrakt passerar, men root-ICMP-vägen går runt dem. Manifestutdata är `MISSING`; falsifiering: kompilera en blandad topologi och kontrollera att deterministisk maskinläsbar utdata binder källhash, modulbindningar, explicit stöd/ej-stöd, gate/interface-karta och verkliga beroenden. |
| **4. Riktningsbeslut.** MASTERPROMPT.md §6.1.4 kräver `BEHÅLL`/`OMFORMA`/`ERSÄTT GRUNDEN` utifrån reproducerbara motbevis. | **P1:** välja utifrån faktiska fel. | Bekräftade rotfel är korrigerade i `0503af4` (fsync/rollback/restart kunde exponera en ocommittad projektrevision), `3c02a96` (OSPF-specifik runtime guard flyttad från neutral grind till adapter) och `52a81e1` (guard måste versionsmatcha ägaradapter även när den är inaktiv). Den misstänkta IPv4-kontrollen i `sim/ini_renderer.py` reproducerades inte: generiska renderern skriver generiska IR-settings; IPv4 route-dumpens `cmdenv-express-mode=false` och source-oracle ägs av `sim/inet_ipv4_binding.py`. Den faktiska renderer-specialgrenen gäller i stället `nativeRoot.icmpProbe(s)` och är rotorsaken till den kvarvarande arkitekturgapen. Route dump styrker installerad route state, inte paketväg. §4.4-manifestet saknas som utdata men identifierades inte som ett felaktigt motorutfall. | **OMFORMA native-root-applikationsgränsen och kompilatorns utdata; BEHÅLL resten.** Flytta probe-ägarskap till en versionsbunden adaptercontract och låt den emittera generiska root-app/settings-effekter. Lägg per-kompileringsmanifest från validerad IR/adapterplan. Bevara nuvarande native-root-fall och assertions. Ingen evidens motiverar att ersätta v3/EngineIR eller lägga till en parallell motor. |
| **5. Konkreta varierade arkitekturprov.** MASTERPROMPT.md §6.1.5 hänvisar även till §6 A–D som minsta verkliga multiprotokollbevis och kräver positiva/negativa, varierade topologier/media, dynamik, oberoende motorverifiering, fail-closed och produktlivscykel. | **P1:** de representativa kompositionerna A–D och import-/browser-/storagevägen. **Framtid:** hela protokoll- eller modellfamiljer behöver inte färdigställas. | Pinned OMNeT++ 6.4.0 / INET 4.7.0 på exakt `a40facd` (native run 50019136773, jobb 154187812016): 101 obligatoriska fall i 17 sviter; 18 faktatyper. A täcker två-/tre-routerprofiler, saknad route, en-fakta-irrelevant ändring, korrekt reparation, fel next-hop/egress och rå route-observation. B täcker tvåswitch VLAN, fel tagg, ring/RSTP och ICMP-komposition. C täcker OSPF-path/nästlade routrar/area-mismatch, OSPF+ICMP, länkfel, återanslutning och trafikåterhämtning i de stödda profilerna. D täcker PPP/Ethernet, ICMP/TCP/UDP på samma topologi/host, DHCP T1/T2 och stationära WLAN-profiler med negativ kontroll. Importproven körde sex format-/ordningsprofiler i 12 kausala par; alla 132 råfiler hashmatchade manifest och replay. | **PARTIALLY_VERIFIED som bevis för neutral appägarskap.** De verkliga A–D-beteendena och replay är **PASS** inom namngivna profiler, men fyra native-root-PingApp-fall bevisar bara den smala specialvägen, inte generell adapterkomposition för root-appar. Två route-dumpfall förblir `ENGINE_TESTED`. Framtida WLAN-/DHCP-/vendor-bredd är inte blockerare. |
| **6. Startkriterium för efterföljande import-Fas A.** MASTERPROMPT.md §6.1.6 kräver dokumenterat förenliga centrala gränser och korrigerade kritiska beroendefel innan större bredd. | **P1:** fastställa beredskap och verifiera den integrerade importvägen. **Senare:** utöka import-/produktbredd endast via samma gränser. | G5-SIM/G5-DOC, projektjournal, import/layout och den vanliga grafadaptervägen är verifierade. `simulation.nativeRoot.icmpProbe(s)` kvarstår som protokollspecialfall i v3/EngineIR/INI; §4.4:s compile-manifest saknas som explicit produktutdata. | **PARTIAL tills root-app-egenskapen flyttas under adapterkontrakt; full §6.1-PASS kräver även att compile-manifestet implementeras eller att ägaren uttryckligen scope-klassificerar dess tillämplighet.** Inget import- eller protokollbreddarbete ska utgå från att dessa gränser redan är kompletta. |

### Konkret kvarstående arkitekturgap

| Kritisk del | Klassning och allvar | Exakt produktgrund | Beroenden och falsifiering | Riktning och nästa verifierbara åtgärd |
|---|---|---|---|---|
| Direkt native-root ICMP-appinmatning | `PARTIALLY_VERIFIED`; **hög arkitekturprioritet, ingen reproducerad felaktig paketobservation**. Det är en neutralitets-/ägarskapsbrist, inte ett vägran att implementera framtida protokoll. | `sim/v3_native_root.py` accepterar protokollspecifika `icmpProbe`/`icmpProbes`. `sim/native_root_contract.py` innehåller `NativeIcmpProbe`, hårdkodade `LinearNetwork`/`StandardHost`/`PingApp` identiteter och parameterkontroll. `sim/engine_ir.py` bär `EngineNativeRoot.icmp_probe(s)`. `sim/compiler.py` extraherar deras host-identiteter; `sim/ini_renderer.py` har en särskild gren som emitterar PingApp `typename`, `destAddr`, `count`, `startTime` och `sendInterval`. Dessa settings går inte genom `GraphBindingContract`, `protocol_projection.py`, `source_icmp_app_contract` eller `host_app_composition.py`. | Hela 101-fallsmatrisen och de fyra namngivna native-root-PingApp-fallen passerade, men de bevisar runtime-beteende för just denna gren, inte adapterägarskap. Riktad källkontroll och `tests/test_engine_proof_coverage.py`/`tests/test_inet_model_classification.py` lokaliserar affekten. Falsifiering: rendera samma native-root-profil och osoatta `EngineIR`/`EngineIni`-fingeravtryck; adapterlös ICMP-appemission ska ge tydligt `UNSUPPORTED`/`MISSING_BINDING`, eller adaptersteg ska fånga den i källorakel och effektverifiering. | **OMFORMA denna gräns.** Nästa tekniska ändring ska placera native-root appdeklaration och INI-effekter i ett versionsbundet ICMP-adapterkontrakt och låta neutral IR/renderare hantera endast generiska settings. Behåll `general-linear-native-icmp-positive`, reverse, conditional och dual-source native-case-ID:n, exakt scalar assertions, råmanifest och independent replay. Lägg regression som bevisar att `sim/ini_renderer.py` inte nämner `PingApp`/ICMP och att okända root-app-bindningar faller stängt. Kör därefter samtliga native/Static/Linux-grindar och Extended A/B/D på ny kod-HEAD. |
| §4.4 compile-manifest | `MISSING` som uttrycklig kompilatorutdata; det finns käll-/körningsproveniens, men den är inte den föreskrivna sammanhållna kompileringskartan. Ingen felaktig native-observation har reproducerats. | `GeneratedModel` i `sim/compiler.py` innehåller `network_type`, NED/INI, `module_names` och captureplaner. `tools/run_scenario.py` manifest innehåller käll-, NED-, INI-, motor- och produktmodulhashar/status, men inte en explicit gate/interface-karta eller adapterberoendediagram. `sim/model_catalogue.py` exponerar versionsbundna kapabiliteter separat, inte per kompilering. Den separata `_validate_runner_owned_result_options`-grenen känner igen INET:s IPv4 `RoutingTableRecorder` endast för att begränsa antal och förbjuda användarägd `logfile`-sökväg; detta är en runner-/evidensutdatagrind, inte IPv4-protokoll-lowering (`tests/three_router_ospf_acceptance.py` provar avvisandet). | §4.4 säger uttryckligen att kompilatorn ska skapa manifest med källhash, modulbindningar, stöd/ej-stöd, gate/interface-karta och verkliga beroenden. Fasregistrets P1-exit listar inte detta separat; det klassas därför som helarkitekturkrav att lösa inför ett fullständigt §6.1-PASS, inte som en extra native-/G5-felstatus. Falsifiera med deterministiskt manifest på blandade protokoll/media och verifiera negativt att okända kombinationer redovisas `UNSUPPORTED` utan att ändra källdokumentet. | **OMFORMA kompilatorns utdata**, behåll befintlig `NetworkDocument v3`/EngineIR-identitet och run-manifest. Lägg maskinläsbart per-kompileringsmanifest från validerad IR och adapterplan, med oberoende determinism-, stödstatus-, gate/interface- och beroendeassertioner. |

### §6 A–D och unsupported-fall — nativebevisens faktiska innebörd

| Bevis | Faktiskt native- och replayomfång | Begränsning |
|---|---|---|
| **A — Ethernet/IPv4/statisk routing** | Två- och tre-routertopologier; positiva paket, saknad route, exakt irrelevant källändring, korrekt route-reparation, fel next-hop och fel egress. Route-dumpens två modell-only-fall har separata manifests och oberoende replay. | De två route-dumpfallen bevisar endast att INET installerade/rapporterade route state. De uppgraderas inte från `ENGINE_TESTED` till scenariobeteende. |
| **B — VLAN/bryggning/STP/RSTP** | Tvåswitch VLAN och fel tagg; topologi med slinga där RSTP blockerar den redundanta vägen; blandad VLAN/RSTP/ICMP positiv och negativ trafik. | Ingen generell IOS CLI, bridge-familj eller annan STP-variant hävdas. |
| **C — dynamisk routing, tid och fel** | OSPF med tre routrar i verifierade profiler, neighbors/route/trafik, area-mismatch, fysiskt länkfel och återställning; oberoende raw replay. Den versionerade OSPF-guardens smala exception kräver exakt produktbibliotekshash och source-profile. | Guarden blockerar oprövad kombination före emission. Inte ett stödanspråk för alla OSPF-medium, alla same-state carrier-events eller vendor-beteenden. |
| **D — olikartad modell-/applikationsfamilj** | PPP/Ethernet och nested compounds; WLAN ad-hoc samt separat open single-BSS infrastructure; ICMP/TCP/UDP-appkomposition på samma värd/topologi; DHCPv4 DORA/T1/T2. | WLAN och DHCP gäller uttryckliga testprofiler. Full mobility/WPA/relay/general lease expiry är ej verifierade. |
| **Ostödd kapabilitet** | Okänd fakta, dangling/cyklisk adapter-DAG, dubbla/överlappande ägare, saknade beroenden, fel guard-/adapterversion, konflikter i modeller/portar/settings och icke-fysiska dokumentationsrelationer avvisas genom produktgrindar och negativa regressioner. | Avvisning är inte native-beteendebevis och markeras inte som fungerande protokollstöd. Felorsak bevaras; ingen automatisk reparation eller gissning sker. |

### P1 övriga exitvillkor och aktuella begränsningar

- **G5-SIM PASS på exakt `a40facd`, Linux-run 50019136825 / jobb 154187812039:** sex positiva/negativa produktprofiler omfattade separat CSV, XLSX och ODS, blandade format och varierad ordning/topologi. Tolv browserbaserade oberoende replaykontroller band produkt-`runId`, dokumentrevision, commit, engine identity och manifest; Save/Open kvitterades. Assertionerna passerade och 132 råfiler hashmatchade manifest. Positiva assertions var 4/4 eller 5/5; negativa assertions 5/5 med förväntad trafikförlust.
- **G5-DOC PASS på exakt `a40facd`:** paketerat Chromium i samma Linux-run körde Preview/Cancel, approval/Apply, provenance, stale-preview-avslag och Save/Open. Resultatet hade 47 element, 46 `DOCUMENTATION_ONLY`-relationer, 0 fakta och 15 zoner; inte motor-kompilerbart. Static CI körde 1 193 produktregressioner för disconnect, crash, fsync, replace, samtidighet, rollback och restart.
- **Extended A/B/D PASS på exakt `a40facd`, dispatch 50019160728 / jobb 154187905500:** OMNeT++ 6.4.0 / INET 4.7.0; 120 batch, 60 live, 30 samtidiga grupper/60 native-körningar, 600 simulerade sekunder, 251 run-records och 162 oberoende replayade runs. Separat cleanupkontroll replayade och raderade 30/30 körningar via produkt-API, lämnade noll körningshistorik/evidens och avslutade med noll workers/processgrupper. Separat färsk process körde `ci`-profilen och service-kill/restart med återhämtad `INTERRUPTED`-körning, reaped processgrupp och efterföljande `CUSTOM_ASSERTIONS_PASSED`-körning. I history-retaining-profilen växte RSS med kvarhållen historik/evidens; sista 61.4 s idle hade 0 workers/processgrupper och 4 FD, men total RSS-trend var cirka +8.2 MB/min. Cleanup-profilens RSS låg efter deletion över startnivå trots noll historia/evidens. Dessa bounded resultat bevisar varken långtidsplatå eller frånvaro av minnesläcka.
- **P1 teknisk exitmatris:** exact-HEAD Static, Linux/Chromium, pinned native, G5-profiler, A/B/D, import-replay, versions-/adapterbegränsningar och gratis icke-kommersiell omfattning verifierades på `a40facd`. Run-, job-, attempt-, event-, artifact- och digestinformation för den senaste dokumentations-HEAD finns i PR-beskrivningen; en senare SHA får endast sitt eget exact-HEAD-resultat. Main-only releaseattestering är `NOT_RUN` utan godkänd main-build och är inte emulerad.
- **Ruleset 29378914:** live `active`, strict checks och fyra obligatoriska Static/browser/native/Linux-kontexter; branch deletion, non-fast-forward och icke-linjär historik skyddas. Rulesetet kräver noll approvals och ingen CODEOWNERS-review; ingen administrativ regel ändrades. Detta redovisas, men är inte ett arkitekturfel och ersätter inte ägarens uttryckliga fasbeslut.
- **Begränsningar:** enda verifierade motorparet är OMNeT++ 6.4.0 / INET 4.7.0. IPv6/NDP väntar i P2 enligt fasregistret. BGP, DNS, NAT/ACL, QoS, framtida engine-versioner, full vendor-fidelitet och obegränsad Packet Tracer-paritet är framtida/unsupported. Extended A/B/D är bounded: profil B hade positiv RSS-lutning trots noll kvarvarande run-history/evidence, och behållen output i A/D bidrog separat; resultaten bevisar inte en långtidsplatå eller frånvaro av minnesläcka.
- **Rotfel i denna slutgranskning:** inga nya reproducerades; ingen produktkod eller testkod ändrades. De tre ovan nämnda korrigeringarna är tidigare commits i samma PR. Den riktade regressionskörningen på produktkod-HEAD `4fa9a97` passerade 208 tester. Slutliga Actions-körningar på den nya dokumentations-HEAD redovisas separat och får inte tillskrivas produktkod om den ändras.

**§6.1 slutbeslut: PARTIAL — behåll grunden, omforma native-root-appgränsen och uppfyll §4.4:s compile-manifestkontrakt innan hela arkitekturen bedöms förenlig med produktvisionen.** De ordinarie v3 grafadaptrarna, A–D-bevisen och G5-flödena passerar. Det bindande P1-neutralitetsgapet är ICMP-specialfallet i native-root-schema/EngineIR/compiler/INI. Därutöver är compile-manifestet ett explicit §4.4-krav som saknar separat produktutdata; fasregistret anger det inte som ett självständigt P1-exitvillkor, men frånvaron måste lösas eller uttryckligen scope-klassificeras innan full §6.1 PASS. Beslutet grundas inte på frånvaro av P2-/framtida funktioner, full Packet Tracer-paritet eller oprövade vendor-profiler.

**P1 förblir `IN_PROGRESS`.** Övriga fasregistrets tillämpliga tekniska exitvillkor passerade på `a40facd`; §6.1 är ändå `PARTIAL` på grund av root-appägarskapet. Nästa tekniska åtgärd är att flytta native-root-appdeklarationen under adapterkontrakt och därefter lägga till compile-manifestet från validerad IR/adapterplan, med determinism- och fail-closed-assertioner. Efter exact-HEAD-verifiering krävs fortfarande ägarens uttryckliga godkännande för fasövergång. Inget merge, Ready-markering eller main-ändring.

## Historisk adversariell bedömning — verifierad baslinje 25499ac (PARTIAL-beslut superseded)

Draft PR #6 är öppen, Draft och omergead på feature/p1-integrated-acceptance mot oförändrad main@15f470e85670546fb59a8fb57d0e173a073410f1. Vid återupptagning var produkt- och evidensbaslinjen 25499ac565a123d93d36e8e52d3f2a0638c0bad4. Resultat nedan är SHA-bundna; [live PR-checkar](https://github.com/Northsw-spec/Sim/pull/6/checks) visar kontroller efter senare commits.

### Produktrotfel som korrigerades

- 0503af4: verkligt directory-fsync-fel följt av rollbackfel kunde efter restart exponera en ocommittad revision. sim/projects.py fick per-projektlås, versionerad prepared/committed-journal och fail-closed återhämtning före Load/List.
- 3c02a96: den generella runtime-grinden kände till OSPF-typen, bibliotekshashen och ett protokollundantag. RuntimeCompositionGuard och den exakta återanslutningsprofilen flyttades till OSPF-adaptern; den gemensamma grinden utvärderar endast typade deklarationer.
- 52a81e1: registryt saknade jämförelse mellan guard-version och ägande adapterversion. Nu avvisas glapp också för vilande deklarationer.
- Adversariell återgranskning av sim/ini_renderer.py bekräftade inte den tidigare misstänkta IPv4-specialgrenen. Den generella renderaren skriver endast EngineIR-settings; cmdenv-express-mode=false och route-dumpens XML-källa ägs av versionsbundna sim/inet_ipv4_binding.py. Native route-dumpen bevisar installerad INET-route state, inte paketväg.
- Ingen ytterligare produktbugg reproducerades i de granskade registry-, DAG-, adaptereffekt-, EngineIR-, renderings- och native-evidensgränserna. Ingen protokollfunktion lades till.

### §6.1 vision → förmåga → arkitektur → bevis

Status gäller namngivna kontrakt och körningar nedan. PARTIAL markerar saknad verifiering av bredd eller framtida kompatibilitet, inte ett påstående att namngivna körningar misslyckades.

| Krav och källa | Produktägarskap / bevisväg | Verifiering på 25499ac | Status, återstående falsifiering och riktning |
|---|---|---|---|
| Enhets-/modulmodell, kapslade portar, media och topologi — MASTERPROMPT §6.1; G0–G3 | semantic_v3 → EngineIR → NED gate-/hierarkikontrakt; physical_bindings och versionerade port/channel-adaptrar | 101 obligatoriska native-fall omfattar Ethernet, PPP, EthernetHub, riktade gates, compound scopes och WLAN-profiler; 13 generella modellfall ingår | **PARTIAL**. Positivt inom katalogen; nya INET-modeller/gates/media kräver källgranskning och egen native-profil. Behåll neutral IR och utöka endast deklarativa adapters. |
| §6 A — IPv4, statiska rutter och ICMP — MASTERPROMPT §6 | inet_ipv4_binding.py och ICMP-adapter; native scenario + rådatareplay | 11 IPv4-fall: 9 beteendeassertade och 2 route-dump-observationer klassade ENGINE_TESTED. Saknad route, irrelevant ändring, reparation och felaktig next-hop/egress prövades | **PASS för namngivna profiler; §6.1 PARTIAL** för bredare router-/kompositionsscope. Bevara ENGINE_TESTED för loggobservationerna. |
| §6 B — switching, VLAN, RSTP/STP — MASTERPROMPT §6 | VLAN- och STP-adapters, source oracle och RSTP native suite | VLAN-tvåswitch-fall med felaktig tagg, ring som blockerar loop samt VLAN/RSTP/ICMP blandpositiv och negativ profil | **PASS för namngivna profiler; PARTIAL** för övrig switch-/bridge-fidelitet. Nya port-/VLAN-profiler behöver samtidiga native assertions. |
| §6 C — dynamisk routing, tid och fel | OSPF-adapter äger XML och versionsbunden reconnect-guard; neutral runtime-interactions evaluator | Tre OSPF-fall inklusive nested routers och area-mismatch; mixed OSPF/ICMP positiva/negativa fall; carrier/link failure och recovery finns i obligatorisk matris. Replay är SHA-bunden | **PASS för namngivna profiler; PARTIAL** för broadcast/andra OSPF-profiler och allmän multi-area/vendor-fidelitet. Den smala point-to-point-profilen ger inget generellt återhämtningsanspråk. |
| §6 D — annan modell-/applikationsfamilj | TCP/UDP, DHCP, WLAN och live bindings genom samma v3/EngineIR/INET-väg | Delad värd kör ICMP/TCP/UDP; OSPF+app och VLAN/RSTP+ICMP kombinationer; stationärt ad-hoc samt separat open infrastructure WLAN med negativ kanalprofil; DHCP T1/T2 | **PASS för namngivna profiler; PARTIAL** för mobilitet, WPA, roaming, relay och bredare modeller. Stöd för hela WLAN- eller DHCP-familjen görs inte anspråk på. |
| Adapterägarskap, DAG, modell-/faktaaktivering och konflikter — MASTERPROMPT §6.1 | protocol_contracts, binding_registry, protocol_projection, adapter_stage, source_contracts, adapter_effects | Vilande registreringar valideras; dangling/cyklisk DAG, dubbel ägare, settingsöverlapp, fel guard-shape/version och otillåten no-op avvisas. Aktiv ordning och IR/NED/INI är ordningsoberoende. 250-nods test-DAG mäter planneringsarkitekturen, inte protokollstöd | **PARTIAL**. Starka generella kontrakt och representativ verklig komposition; framtida adapterkombinationer saknar egna native-profiler. Behåll modellen och kräv källa + beteendebevis per ny adapter. |
| EngineIR, NED/INI, rendering och källfakta — MASTERPROMPT §§5–6 | neutral EngineIR/ir_validation, ned_renderer, ini_renderer; versionsbunden adapter-INI och NED source oracle | Renderer- och fingerprintregressioner, INET source checks och 101 fall. Kompilatorn har ingen IPv4-renderergrenkod; INI-kollisioner och felaktigt scope avvisas | **PARTIAL** för full bredd/versioner. Behåll gränsen; falsifiera ny emitterad effekt separat mot källoracle och verklig motor. |
| Import och dokumentrevisioner — STYRDOKUMENT §6; G5-SIM | import_v3/import_service/MappingView → explicit fysisk v3 → compiler → native runner → independent replay | 6 profiler, 12 run-par, separat CSV, XLSX, ODS, blandade och omkastade format/ordningar; revision 1, matchande run-ID/manifest, 132 råfiler med hashmatch och positiv/negativ oberoende replay | **PASS för denna uttryckliga G5-SIM-matris**. Inget påstående om automatisk godtycklig mappning. |
| Dokumentationsrelationer, Preview/Cancel/Apply, provenance, Save/Open, rollback/restart — G5-DOC | separat dokumentationsrelationstyp; projektjournal och atomisk Apply; paketerad Chromium | Preview/Cancel lämnade arbetsyta orörd; stale approval avvisades; Apply gav 47 element/46 relationer/0 fakta/15 zoner; relationerna var DOCUMENTATION_ONLY. Save/Open bevarade proveniens. Produktregressioner täcker disconnect, fsync, replace, samtidighet, rollback, crash och restart | **PASS för efterfrågad G5-DOC-matris**. Dokumentationsrelationer blir aldrig fysiska INET-länkar. |
| Proveniens, motorevidens, skala och resurslivscykel — MASTERPROMPT §6.1; STYRDOKUMENT §6 | run manifests, source provenance, raw file hashes, verify_evidence.py, runner/process groups, run journal och evidence store | Native 101-fall binds av commit, dokument-/scenarioidentitet och revision, motorhashar, manifest/råfiler samt exakt workflow-run/job/attempt (på a40: run 50019136773, jobb 154187812016). Fristående suite-fall kan ha `runId: null`; dessa beskrivs inte som produktservice-run-ID:n. G5-import/Extended-servicekörningar har unika produkt-`runId`. Extended-matrisen på tidigare verifierad kod-SHA körde 120 batch, 60 live, 30 grupper/60 native och 600 simulerade sekunder; cleanup B och restart D passerade. | **PASS för arkiverade profilerna och bounded skalan; PARTIAL** för obestämd långtidsplatå/läckagestatus. Hashmatchning är inte extern signatur eller stödbevis för oprövade scenarier. |
| Versioner, vendor-profiler och framtida protokoll — MASTERPROMPT §§6.1, 7 | exakt pin av INET 4.7.0 och bibliotekshash; unsupported gate; product-only adapter registry | Fel version och obunden deklaration avvisas. Ingen framtida INET-release eller IOS/FortiOS-emulering testas | **PARTIAL/BLOCKED utanför pinned scope**. Ingen Cisco-/vendor-fidelitet hävdas. IPv6/NDP är P2 och kräver ägarens fasbeslut; ingen implementering här. |

**Riktning:** BEHÅLL den gemensamma v3/EngineIR/native-grunden. OMFORMA enbart adaptergräns eller kontrakt när reproducerbart motbevis visar ett konkret fel. Ingen evidens på denna revision motiverar att ersätta grunden eller lägga till en parallell motor.

### Exact-head CI och motorevidens på 25499ac

| Kontroll | Resultat, körning, jobb och artefakt |
|---|---|
| Static CI | **PASS**, run 49948492671, attempt 1, pull_request; Python job 153954139154 körde 1 193 tester och browser smoke job 153954138801 passerade. Artifact 17068068920, 420 518 byte, registrerad digest och lokalt SHA-256 88029ff9dc6c84f775300badf68b2c30d1c0a802139b4b16ea3a34609c088bb5. |
| Linuxpaketering + Chromium + motor | **PASS**, run 49948492707, job 153954139525, attempt 1, pull_request. App artifact 17069270549, 241 585 174 byte, GitHub digest sha256:b93b3f562ff312b8fa7555ed8d0b02456a4927e3af6953dfe803c9e76d65f95d; arkivet laddades inte ned för lokal omhashning. Engine/browser proof artifact 17069865086, 3 070 603 byte, digest/local SHA-256 87f329d0b9b70dfc7863603693bdd6c442516fe05552fe2b69fd7fddaeb999b9. |
| Pinned native | **PASS**, run 49948492745, job 153954139349, attempt 1, pull_request. Manifestet innehöll 101 obligatoriska fall, 18 faktatyper och 17 suites. Råartefakt 17068714668, 53 563 155 byte, digest/local SHA-256 210a3569cadc8d73c03f40a7c03a043b5950f4803d06542d543ac42219d28242. Två route-dumpkontroller förblir ENGINE_TESTED; inga packet assertions tilldelas dem. |
| Extended A/B/D | **PASS**, run 49949089700, attempt 1, workflow_dispatch, exakt samma SHA. Native-jobb 153956142414; Extended-jobb 153956142809. Soak artifact 17070089701, 29 136 102 byte, digest/local SHA-256 b38da3bc0e3774b413e3a4663763b274bae39f23390e8e7e741d50c56b2501c6; råartefakt 17069871017, 53 582 039 byte, digest/local SHA-256 adb37404fa3d133401edd56a69e7e10a2eedf145d1559eb55764d20dc20d5bd4. ZIP CRC och manifestbundna råhashar passerade. |
| Main-only releaseattestering | **NOT_RUN**; rätteligen inte körd från PR-event. |

Motorn var OMNeT++ 6.4.0 / INET 4.7.0; laddad product libINET.so SHA-256 var 4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0. GitHubs registrerade digest och lokalt omhashad fil redovisas separat ovan.

### Extended A/B/D resursresultat och begränsningar

- A: 120 batch, 60 live, 30 grupper/60 native och 600 simulerade sekunder; 251 unika run-ID:n, 162 replay, 749 trafikassertioner (608 passing), 35 298 positiva paketsampel, 42 negativa/återhämtningsprov, 91 stabilitetskontroller. RSS start 39 071 744 B, sampelpeak 189 415 424 B, slut 180 932 608 B; slut-FD 4, workers/processgrupper 0. Avsiktligt behållen historik 2, evidens 616 497 B, soak-output 139 437 296 B. Idle 61,668 s; RSS lutning -2 961,8 B/min.
- B: separat process raderade 30/30 körningar via produkt-API; historik/evidens/output 0. RSS start 38 404 096 B och slut 75 366 400 B; idle 60,163 s med positiv lutning 222 304,5 B/min.
- D: färsk process återhämtade avbruten journal, reapade motorn och genomförde ny körning; 30 batch, 15 live, 10 grupper/20 native, 300 simulerade sekunder. RSS start 38 424 576 B, peak 108 613 632 B, slut 104 452 096 B; slut-FD 4, workers/processgrupper 0. Idle 60,644 s med lutning -2 948,5 B/min.

Bounded mätningar visar observerad RSS-tillväxt och uttryckligen behållen historik/output i A, rensning i B och recovery i D. De bevisar varken minnesplatå eller frånvaro av läcka. Inga run-historik- eller råbevisfiler rensades i denna arbetsomgång.

### P1-exitbedömning

- **PASS på 25499ac:** Static, Linux/browser, native 101-fallsmatris, G5-SIM och G5-DOC inom dokumenterade profiler samt full Extended A/B/D.
- **PARTIAL:** appomfattande §6.1-bredd och oberoende reviewer/CODEOWNERS-status. Alla framtida protokoll ska inte implementeras för P1; däremot får designad eller registrerad kapabilitet inte beskrivas som bevisat beteende.
- **NOT_RUN:** main-only releaseattestering, som kräver legitim godkänd main-build efter merge.
- Ruleset 29378914 är live verifierat active/strict, kräver fyra exakt namngivna Static/browser/native/Linux-kontexter och skyddar mot delete/non-fast-forward; det har noll required approving reviews och ingen verifierad CODEOWNERS-reviewer. Ingen regel ändrades utan uttrycklig auktorisation.
- P1 förblir IN_PROGRESS och §6.1 PARTIAL. Ingen fasövergång, Ready-markering, merge eller main-ändring görs av denna granskning. Nästa fas kräver uttryckligt ägarbeslut när samtliga tillämpliga villkor bedömts.

## Historisk granskning — produktkod 52a81e1 (ersatt av verifieringen på 25499ac)

Draft PR #6 är enda arbetsströmmen på `feature/p1-integrated-acceptance`, mot oförändrad `main@15f470e85670546fb59a8fb57d0e173a073410f1`. Mellanliggande produktcommits är `0503af4` (projekttransaktionsåterhämtning), `3c02a96` (adapterägt runtime-kompositionskontrakt) och `52a81e1` (versionsmatchning mellan guard och ägande adapter). Denna dokumentationsrevision följer i samma PR; den ärver inte checks från produktkoden. Slutlig dokumentations-HEAD och alla dess run-/artifact-ID:n ska rapporteras i live PR-beskrivningen efter omverifiering. P1 förblir `IN_PROGRESS`; §6.1 förblir `PARTIAL`.

### Reproducerad produktrotorsak och korrigering

Vid misslyckad projektpublicering kunde commit-directory `fsync` fallera och den efterföljande rollback-`os.replace` också fallera. Save rapporterade då fel och behöll en giltig `.bak`, men `AppState` återställde aldrig projekttransaktionen vid omstart. `load_project`/`list_projects` ignorerade backupen och exponerade den nya, ej committade revisionen. En verklig subprocess-krasch efter rename reproducerade samma återstartsgräns.

`sim/projects.py` använder nu per-projektlås, stabil backup och en versionerad `prepared`/`committed` journal. `AppState` återställer ofärdiga transaktioner vid uppstart innan projekten exponeras; vanlig Load/List återställer också under samma lås. En förberedd transaktion återställer föregående bytes eller tar bort en ofärdig första Save. En committad transaktion behåller den nya projektfilen och slutför backupstädning. Gamla slumpmässiga backupnamn hanteras vid en engångsskanning. Tvetydiga eller ogiltiga journaler/backuper bevaras och gör recovery fail-closed. Directory-skanning görs en gång vid uppstart, inte för varje projektåtkomst.

### Adapterägarskap och versionsgräns för runtime-komposition

Adversariell granskning reproducerade ett strukturellt fel i `sim/runtime_interactions.py`: den gemensamma grinden kände till OSPF-routertypen, OSPF-undantagets produktbibliotekshash och den konkreta återanslutningsprofilen. Det band generell komposition till en protokollspecialgren. Commit `3c02a96` flyttade den typade `RuntimeCompositionGuard`-deklarationen till `sim/protocol_contracts.py`, den verifierade point-to-point Ethernet/backbone-profilen till `sim/inet_ospfv2_binding.py` och lät den neutrala grinden endast utvärdera kontraktet. Commit `52a81e1` lade till ett fail-closed registryvillkor: varje guard måste ha samma INET-version som adaptern som äger den. `tests/test_protocol_architecture_layers.py` kontrollerar ägarskap, neutral gate, felaktiga deklarationer och versionsglapp. Ingen ny protokollsemantik tillkom. Det oförändrade native-beteendet måste fortfarande verifieras på den nya integrationsrevisionen; den statiska regressionen ensam är inte motorbevis.

### Spårbar §6.1-matris — granskad mot kod, tester och native-resultat

| §6.1-krav | Faktisk verifiering på produktkod `52a81e1` och bevarade tidigare native-resultat | Status och kvarstående gräns |
|---|---|---|
| Protokollneutralitet och adapterägarskap | IPv4 route-dumpens settings ägs av `inet_ipv4_binding.py`; generiska renderers saknar IPv4-specialfall. Runtime-kompositionens OSPF-profil ägs av OSPF-adaptern; neutral gate utvärderar den deklarerade profilen. | **PARTIAL**; gränser och riktade källtester finns, men generell bred adapterkomposition är inte native-verifierad. |
| Modell-/faktaaktivering och beroende-DAG | `activation_node_types` väljer exakt authored NED-typ; fact-DAG:s beroenden kontrolleras före modellaktivering. Registert verifierar vilande och aktiva deklarationer. | **PARTIAL**; verifierat IPv4/OSPF-omfång är inte bevis för andra modellfamiljer. |
| Adapterisolering, konflikt och versionering | Varje adapter får isolerad inventariekopia och källoracle; ordningen är deterministisk. Registryt avvisar dubbla ägarskap, fel guard-shape och guardversion som skiljer sig från ägaradaptern. Statiska kontrakt täcker 18 fact kinds / 17 suites. | **PARTIAL**; breda nya adapter-/versionskombinationer och framtida INET-uppgradering återstår. |
| EngineIR, NED och INI | Typad IR, source-oracle och emitterade effekter jämförs separat; generiska renderers är protokollneutrala och direkt felaktiga INI-scope avvisas. | **PARTIAL** för fullbredds-/kompatibilitetsmatris. |
| Import, provenance och native-observation | IPv4-sviten på `0503af4` hade 11 fall och 9 beteendefall plus 2 `ENGINE_TESTED` observationer. Linuxprofilen på `52a81e1` har ytterligare 12 CSV/XLSX/ODS-importkörningar med råreplay och manifestbundna native observationer. | **PASS för de namngivna profilerna**; bredare import-/protokollmatris är inte generell. En route dump är installerad route state, inte paketvägsbevis. |
| G5-SIM: format, MappingView, kausala kontroller, Save/Open, native, replay | Exact Linux-bevis på produktkod-HEAD `52a81e1`: fem MappingView-formatprofiler med varianterad ordning/topologi samt separat CSV/XLSX/ODS-tabellimport; samtliga positiva och kausala negativa fall har revision 1, matchande run-ID/manifest, verkligt native-utdata och oberoende replay. | **PASS för denna uttryckliga kravmatris på `52a81e1`; slutlig docs-HEAD måste köras på nytt.** Det är inte ett generellt stödanspråk för godtyckliga källfiler. |
| G5-DOC: Preview/Cancel, approval/Apply, proveniens, DOCUMENTATION_ONLY, Save/Open och recovery | Paketerat Chromium E2E på `52a81e1` kör verklig Preview/Cancel, avvisar föråldrad approval, godkänner Apply och kontrollerar 47 element/46 dokumentationsrelationer/0 fakta, provenance samt Save/Open. 1 193 produkttester inkluderar HTTP-disconnect, `fsync`, replace, rollback, samtidighet, processkrasch och restart. | **PASS för den efterfrågade matrisen på produktkod-HEAD `52a81e1`; slutlig docs-HEAD behöver omverifieras.** |
| Skala, livslängd, resursmått och oberoende granskning | A/B/D-workflow kör history retention, matchad cleanup och ny process. Ruleset 29378914 har strict checks och fyra contexts men saknar verifierad oberoende godkännare/CODEOWNERS-reviewer. | **NOT_RUN på slutlig docs-HEAD**; administrativ review kvarstår som blockerare. |

### Exact lokal verifiering på produktkod-HEAD `52a81e1`

| Kontroll | Resultat | Evidens |
|---|---|---|
| Hela Python-sviten | **PASS** | 1 193 tester på exakt `52a81e1`. |
| Scope- och adapterkontrakt | **PASS** | `audit_product_scope.py`; `audit_engine_coverage.py --mode static` → 18 fact kinds / 17 suites; JavaScript syntaxkontroll och `git diff --check`. |
| Verklig OMNeT++/INET | **PASS för den obligatoriska 101-fallsmatrisen på `52a81e1`** | Pinned-native run `49945072847`, job `153942693777`; artifact `17066768063` är lokalt omhashad och ZIP-validerad. Den slutliga docs-HEAD måste köras på nytt. |
| PR Static/Linux/native, paketerad browser och Extended A/B/D | **NOT_RUN för denna dokumentations-HEAD** | Pushas först efter denna redaktionella uppdatering; körningar på `52a81e1` eller äldre SHA är inte exakt-HEAD-verifiering. |

### G5-SIM: verifierat Linux-bevis på produktkod-HEAD `52a81e1`

Linux-workflow [run `49945072810`](https://github.com/Northsw-spec/Sim/actions/runs/49945072810), job `153942683446`, attempt 1, event `pull_request`, körde paketerad Chromium, OMNeT++ 6.4.0/INET 4.7.0 och oberoende replay mot exakt `52a81e1`. Engine-proof artifact `17065099675`, 3 070 898 byte, har GitHub-registrerad digest `sha256:da52ba3ea7a8ed56b5fb756e43f33a299e7048e6572837156b400017de4bd8a0`. ZIP:en laddades ned lokalt, SHA-256 räknades om till samma värde, ZIP-integriteten passerade och ingen ZIP-sökväg var absolut eller innehöll `..`/symlink. De tolv importkörningarnas 132 manifestbundna råfiler (15 823 821 byte) matchade alla SHA-256; samtliga manifest hade rätt run-ID, dokumentrevision 1, commit-SHA, OMNeT++/INET-versioner och laddad `libINET.so` SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`. Source-filerna matchade också importkvittona. Alla tolv replayrapporter var `CUSTOM_ASSERTIONS_PASSED`, `verified=true`, på samma run-ID/manifest/commit.

Pinned-native-workflow [run `49945072847`](https://github.com/Northsw-spec/Sim/actions/runs/49945072847), job `153942693777`, attempt 1, event `pull_request`, rapporterade PASS på samma produkt-HEAD. Artifact `17066768063`, 53 523 871 byte, har GitHub-digest `sha256:81eaedc9af572eba7deca1840a0049d5e18f30203d692ad87db1ffd37cc49a7b`; den lokala nedladdningen hade samma omhash och passerade ZIP-integritetskontroll. Inuti tar-arkivet hade `coverage-report.json` SHA-256 `2544eeaad4a0e9809fd9dbdaa7031fafd927508b4d51a3c92b5253892e0839dd`, status PASS, 101 nativefall, 18 faktakinds och 17 suites på exakt `52a81e1`. IPv4-suite-rapporten SHA-256 `0769d6e9aeb07e9c9e3d7122856fc4d0a2f7034b3543fbc5b785d0bb782491fa` visar 11 fall, 27/27 beteendeassertions och två separata `ENGINE_TESTED` modell-only route-dump-observationer; dessa ger ingen paketassertion.

| Källprofil | Topologi | Nåbar run-ID | Kausalt negativ run-ID |
|---|---|---|---|
| CSV-only MappingView | Routed Ethernet | `9f450ccf54b1464dbf000f4dd287b610` | `42538a1814204e7aaf1960138bd213d0` |
| XLSX-only MappingView | Ethernet + PPP | `94453283d38a4a5db3242658a75eecb9` | `49c13084b49540e0b012510c420c12c5` |
| ODS-only MappingView | Direkt PPP | `ac8156e7876b400e90f1844f9ee79c68` | `deca0c462b884825ad73688a2c3c3452` |
| CSV/XLSX/ODS MappingView | Routed Ethernet | `86ec32af58fe4e10bdbc0c667ac20d17` | `c05eafc0c5014a60ba373397d7a3f3fe` |
| XLSX/ODS/CSV MappingView | Routed Ethernet | `6c2bce26256c4dd3a10e3cd511cc59b8` | `b60ceb6b2ee5415ba9efd25b729cfc16` |
| CSV/XLSX/ODS tabular import | Routed Ethernet | `573d58e1f9574efcb8a5a3f9f4a30424` | `a6dd622178e1476884cb98ad49a82ed9` |

Varje par sparade och öppnade samma v3-dokumentrevision. Importproveniensens källhashar matchade de levererade filerna. De positiva fallen hade oberoende rådatabaserade paket/scalar-assertions (4 eller 5 enligt profilen); de negativa fallen hade 5/5 förväntade assertions och verifierade utebliven leverans/no-route med den avsedda källändringen. Tio routed fall hade dessutom route-snapshot-replay vars logghash, dokumentrevision, run-ID och route-förekomst matchade rå INET-`run.log`; de två direkt-PPP-fallen förväntades inte ha routertabell. Browserns UI-tidslinje markerades korrekt `packetDeliveryVerifiedByTimeline=false`; endast replayade råa OMNeT++-observationer används för beteendepåståendet. Två upprepade exports per tabular-importfall hade identiska 17-medlems SHA-kartor.

Detta artifact och dessa run-ID:n gäller `52a81e1`, inte den följande dokumentations-HEAD:n. Den slutliga integrationsrevisionen kräver ny Linux-workflow och ny raw-hash/replay-kontroll.

P1 är fortfarande **IN_PROGRESS**. §6.1 är **PARTIAL** eftersom bred adapter-/protokollkomposition, versionstöd, skala och oberoende review inte är helt verifierade. Inga IPv6/NDP-funktioner, fasbeslut, Ready-markeringar, merge eller main-ändringar.

## Historisk snapshot — adapterbeslut och falsifiering före `0503af4`

Startbaslinje `95d022133fedf09e2584bdae13e49cfe14a82d54`; samtliga tre obligatoriska PR-workflows rapporterade PASS enligt live GitHub: [Static](https://github.com/Northsw-spec/Sim/actions/runs/49831203922), [Linux](https://github.com/Northsw-spec/Sim/actions/runs/49831204164), [pinned native](https://github.com/Northsw-spec/Sim/actions/runs/49831203960). Extended A/B/D var inte körd på denna SHA. De rapporterade fem MappingView-profilerna (separat CSV/XLSX/ODS och två blandade; Ethernet, Ethernet+PPP och PPP) och dokumentationsgrafens Apply/Cancel/Save/Open ligger till grund för avgränsade G5-resultat, inte för generell acceptans av hela §6:s negativa matris. Artefaktinnehållet för denna baslinje har inte hämtats och återspelats i denna fortsättning.

**Reproducerat produktfel:** `compile_document()` accepterade den faktalösa direkta v3-fixturen med explicit Ipv4NetworkConfigurator.dumpRoutes=true utan cmdenv-express-mode=false, även med uttrycklig motstridig global express-mode=true. Rotorsak: endast faktabaserad schemaläggning, plus en oberoende källoracle som returnerade tomt resultat utan IPv4-fakta. Föregående beslut A:s riskhypotes var därmed verklig, men återinförande av specialfall i renderaren är inte nödvändigt.

**Beslut OMFORMA (avgränsat):** `GraphBindingContract.activation_node_types` är en versionsbunden exakt modellselector, API-katalogen redovisar den och IPv4 projekterar endast källbelagd observation när inga egna fakta finns. Fact-DAG:s beroenden kontrolleras först och kan inte uppfyllas av modellpresence. En modellaktiverad no-op tillåts endast när oberoende INI-oracle är tom, ägda fakta saknas och exakt modell finns; vanliga faktabindningars no-op-förbud står kvar. Typed IPv4 fortsätter att kräva sina explicita adresser/routes. Generella renderaren förblir protokollneutral. Oberoende source oracle och emittering kontrollerar loggkonflikt separat. Dubbla globala anspråk från olika adaptrar avvisas redan i registryt, även dormant; delad sammanslagning ska införas först vid faktiskt belagt behov, med separat källa och konfliktprov.

**Bevisplan:** nya källregressioner för modell-only true/false, explicit false/true, moduloverride, DAG-beroende, oberoende oracle som avvisar utebliven effekt och globalt ägarskapsöverlapp. IPv4-native-sviten kompletteras med två modell-only loggkontroller som avaktiverar adress-/routeautomatiken, håller effektiv loggning likadan och verifierar fysisk INET-route-dump i manifestbunden run.log. Dessa har inga paketassertioner och ska klassificeras ENGINE_TESTED. Tidigare nio IPv4-prov och oberoende replay bevaras. Lokala körningar och aktuella CI-resultat rapporteras på sina exakta SHA; ingen förtida PASS.

**Status:** P1 IN_PROGRESS, §6.1 PARTIAL. G5-SIM och G5-DOC PARTIAL på hela kravmatrisen med rapporterade avgränsade PASS på baslinjen. Ingen ändring av main, ruleset, PR-tillstånd eller fas.

### Integrerad Linuxgräns — relokerad motor på en vanlig absolut sökväg

På publicerad `492ef3b659b062b7e13a20cbcfe2a4c390f2c44b` passerade hela
IPv4-sviten elva native-fall och en separat råledger/replaykontroll. Lokalt
paket verifierade 373 källhashar och sex chunkhashar, men launcher
underkände återanvändning av en ny motor installerad via en absolut sökväg
som innehöll `..`: `pyvenv.cfg` hade relokerats med den icke-kanoniska
sökvägen medan browserharnessen öppnade den kanoniska.
Restore hade tidigare rapporterat framgång. Detta är inte ett INET-protokollfel.
`restore_engine.py` normaliserar nu först efter kontroll av den ursprungliga
sökvägens symlänkar; restore, relocation och reuse delar en identitet.
Efter runtime-provet verifieras slutligt relokerat träd innan RESTORE_VERIFIED,
och negativ regression avvisar symlink följd av `..` utan att kringgå grinden.
Full källsvit på `492ef3b` upptäckte även en andra hårdkodad gammal native-case-count;
testkontraktet uppdateras exakt för två nya obligatoriska ENGINE_TESTED-fall
(101 totalt; 9 observation-only). Inga äldre case har avlägsnats eller uppgraderats.

### §6.1 — spårbar appomfattande gap-matris, första sammanställda genomgång

Detta är en **begränsad käll- och beviskartläggning**, inte en ny native-PASS för hela arkitekturen. Utgångspunkt är den ovan förankrade GitHub-baslinjen, `capabilities/engine-proof-coverage-v1.json`, `docs/ENGINE_PROOF_COVERAGE.md` samt angivna produktgränser. Alla rader nedan är avgränsade; framtida förmåga är inte samma sak som installerat stöd.

| Vision/förmåga | Arkitektur / existerande bevisväg | Status och nästa falsifierande prov |
|---|---|---|
| Kanonisk enhets-/modulmodell, identitet, hierarki | `semantic_v3.py`, `engine_ir.py`, `v3_topology.py`, `ned_renderer.py`; native compound/general/directed suites | PARTIALLY_VERIFIED — medel: bevara modellen; testa kompatibla och inkompatibla nya kapslade gateformer utan schemaförgrening. |
| Fysisk/logisk media, interface/gates | `physical_bindings.py`, `interface_contracts.py`, `ir_connections.py`; Ethernet/PPP/compound/directed/hub och WLAN-prov | PARTIALLY_VERIFIED — hög: andra media och cross-group-kontrakt får inte gissas; testa explicita gate- och mediekonflikter, sedan faktisk motorbindning. |
| §6 A — IPv4/static/ICMP | `inet_ipv4_binding.py`, `inet_icmp_traffic_binding.py`, `run_v3_ipv4_integration.py`; nio tidigare motorfall, inklusive saknad route, irrelevant ändring och reparation, två modell-only loggkontroller tillkommer | PARTIALLY_VERIFIED — hög: källfyndet rättat; kör hela elvafallssviten och oberoende raw replay på samma rena commit; ingen generell packet-path-claim från route dump. |
| §6 B — L2/VLAN/RSTP | `inet_vlan_binding.py`, `inet_stp_binding.py`, `run_v3_mixed_integration.py`, `run_v3_stp_integration.py` | PARTIALLY_VERIFIED — hög: matchad isolering/slinga och verklig port-state; prova flera brygg-/VLAN-profiler utanför avgränsad matris. |
| §6 C — dynamisk routing/tid/fel | `inet_ospfv2_binding.py`, `inet_link_failure_binding.py`, `tests/ospf_carrier_acceptance.py`, `run_v3_fault_integration.py` | PARTIALLY_VERIFIED — hög: tre-router recovery på baslinjen; verifiera nya kombinationer med flera samtidiga kontrollerade händelser och observerad neighbor/route/paket. |
| §6 D — andra modellfamiljer | `inet_wlan_infrastructure_binding.py`, `inet_udp_echo_binding.py`, `inet_tcp_echo_binding.py`, `run_v3_multiapp_integration.py` | PARTIALLY_VERIFIED — hög: stationärt ad-hoc/open-BSS, TCP/UDP; mobilitet, WPA, andra applicerade modeller obestyrkta. Testa isolerade negativa modell-/app-kompositioner. |
| DHCPv4 och komposition | `inet_dhcp_binding.py`, `host_app_composition.py`, `runtime_interactions.py`; DORA/T1/T2 och två klienter i native-sviten | PARTIALLY_VERIFIED — hög: inte komplett lease-livscykel; test av relay/multiserver först efter verifierad källbindning. |
| Framtida IPv6/NDP, BGP, DNS/NAT/ACL och annan bredd | Gemensam versionsbunden fact-/model-DAG, `protocol_contracts.py`, `fact_schema.py` och kapabilitetsmatris | DESIGNED_UNPROVEN — hög: framtida funktioner ej verifierade; bevara unsupported-grind och kräv representativ adapterutbyggnad utan kärnombyggnad; P2 kräver ägarbeslut. Upstream-närvaro räcker inte. |
| Adapterägarskap, globala och lokala motoreffekter | `adapter_stage.py`, `adapter_effects.py`, `test_protocol_plan.py` | PARTIALLY_VERIFIED — hög: fakta/model-aktivering separerad; överlapp globalt avvisas, sammanslagning ej implementerad. Testa två verkliga kompatibla krav om behov uppstår, inte hypotetisk implementation. |
| Leverantörsprofiler och versionsbyte | `vendor_binding.py`, `ned_source_classification.py`, `inventory_context.py`, pinned manifest | PARTIALLY_VERIFIED — hög: ingen vendor-OS-emulering; verifiera fail-closed modell-/version mismatch, verklig nästa version och kompatibilitetsprov först vid uppgradering. |
| UI, projekt, layout, Save/Open | `webapp/legacy`, `projects.py`, `ui_lifecycle.py`, `tests/packaged_browser_acceptance.py` | PARTIALLY_VERIFIED — hög: browserprov på baslinjen; kontrollera revisionstamper, layoutinvarians och verklig omstart/disconnect under fler samtidiga användaråtgärder. |
| G5-DOC/G5-SIM | `import_v3.py`, `import_service.py`, `documented_graph_import_v3.py` och paketerad MappingView | PARTIALLY_VERIFIED — hög: avgränsade format-/topologiprofiler, skilda relationskategorier; kräv full §6-negativmatris (okända IP/VLAN/portar, fientliga arkiv, stale/layout-fel, godkännande, rollback, recovery). |
| Körning, pause/step, probes, observation, diagnos | `live_control.py`, `live_network.py`, `run_lifecycle.py`, `observed_timeline.py`, `verified_icmp_reply.py`, `diagnostics.py` | PARTIALLY_VERIFIED — hög: rå observation är inte hel session eller unik rotorsak; verklig live/felåterhämtning under flera protokoll, avvisad stale run och rådata-tamper. |
| Proveniens, replay, säkerhet och lagring | `run_evidence_store.py`, `scenario_provenance.py`, `tools/verify_evidence.py`, `storage_quota.py`, `tests/test_run_evidence.py` | PARTIALLY_VERIFIED — hög: käll-/hashgränser och negativa källtester; full avbrotts-/disk-/resurssvitsverifiering krävs. |
| Skala, samtidighet och livslängd | `run_v3_scale_integration.py`, `tests/native_soak_acceptance.py`; elva tidigare skalfall, bounded soak | PARTIALLY_VERIFIED — medel: Extended A/B/D på ny HEAD och matchad cleanup behövs; ingen minnesläckagefrihetsgaranti från begränsad mätning. |
| Linuxpaket, motor och gratis icke-kommersiell distribution | `tools/package_offline.py`, `third_party/sim_engine_linux_x86_64/restore_engine.py`, Linux/native workflows | PARTIALLY_VERIFIED — hög: exact-HEAD full/tunn paketgrind; main-only attestering efter ägarens godkännande. |
| Administrativ mergegrind | Ruleset 29378914 (live read 2026-12-16) och `ci_require_engine.py` | **PARTIAL** — live-regeln hade strict checks samt separata Native- och Linux-kontexter. Ingen oberoende reviewer/CODEOWNERS-ägare kunde verifieras, så reviewkrav ändrades inte. |

**Riktning:** BEHÅLL den gemensamma v3/EngineIR/native-grunden för hittills
verifierade profiler; OMFORMA den konkret falsifierade aktiveringsgränsen.
Ingen evidens mot att hela grunden behöver ersättas har påvisats här; den
ofullständiga matrisen ger samtidigt inte §6.1 PASS eller mandat för P2.

## Fortsättning i Draft PR #6 — baslinje och nya fynd

PR #6 är öppen som Draft på `feature/p1-integrated-acceptance`, bas `main@15f470e85670546fb59a8fb57d0e173a073410f1`. Vid fortsättningens live-kontroll var HEAD `8d5dd3650f17f98977db191185f313ec170b10c0`. På den SHA:n passerade Static CI [49668872755](https://github.com/Northsw-spec/Sim/actions/runs/49668872755), Linuxpaketering [49668872730](https://github.com/Northsw-spec/Sim/actions/runs/49668872730), pinned native [49668872725](https://github.com/Northsw-spec/Sim/actions/runs/49668872725) och Extended A/B/D [49668984322](https://github.com/Northsw-spec/Sim/actions/runs/49668984322). Detta är endast startbaslinjen; den verifierar inte senare ändringar. P1 `IN_PROGRESS`, §6.1 `PARTIAL`, G5-SIM/G5-DOC `PARTIAL`.

### Verifierat fail-open i direkt INI-rendering

En reproduktion med en direktkonstruerad `EngineIR` visade att `render_ini()` tidigare behandlade varje scope som varken `module` eller `pattern` som global och emitterade till exempel `cmdenv-express-mode = false` för `scope="bogus-scope"`. Den ordinarie compiler-kedjan fångade samma värde i IR-valideringen, men renderingsgränsen var själv fail-open för en skadad eller felaktigt anropad IR.

`EngineSetting.from_mapping()` avvisar nu scope utanför exakt `global`, `module` och `pattern`; `render_ini()` hanterar global scope explicit och avvisar övriga värden som `UNSUPPORTED_SCOPE`. Nya negativa regressioner täcker både inläsning och direkt rendering. Detta ändrar inte giltiga INI-nycklar eller prioritering.

Lokal verifiering på ändringsträdet baserat på `8d5dd36`: 117 kompilator-/adaptertester passerade och 78 import-, dokumentationsgraf- och project-service-tester passerade. Remote exact-HEAD-workflows ska läsas från live PR efter push. Dessa lokala tester är inte native- eller paketeringsbevis.

### Äldre beslut om INI-renderaren — ERSATT av versionsbundet adapterägarskap

Den exakta lokala INET 4.7.0-källan visar att `Ipv4NetworkConfigurator::computeConfiguration()` kör `dumpRoutes()` endast när dess booleska NED-parameter är sann. `dumpRoutes()` går igenom noderna och anropar `IIpv4RoutingTable::printRoutingTable()` på varje faktisk routingtable-implementation. Detta är en snapshot av installerad route state vid konfigurationstid, inte bara den genererade XML-konfigurationen. `EV_INFO` kräver normalt loggläge: OMNeT++ 6.4 Cmdenv har `cmdenv-express-mode=true` som standard och kopplar loggning under initialization till expressläget.

Detta var ett tidigare placeringsbeslut och är **ersatt**. `ini_renderer` är den generella serialiseraren och får inte känna till INET:s IPv4-modultyp eller `dumpRoutes`. `sim/inet_ipv4_binding.py` äger nu både källkontrollen och den adapterbundna globala logginställningen; det gäller såväl oberoende source oracle som emission. Exakt authored `Ipv4NetworkConfigurator` kan aktivera denna observation utan IPv4-fakta, men modellpresence uppfyller aldrig faktabaserade IPv4-beroenden. Den faktiska route dumpen verifierades i den rena 11-fallssviten och route-loggens hash replayades; detta är en observation av installerad route state, inte paketvägsbevis.

Auditerade INET-källhashar: `Ipv4NetworkConfigurator.cc` `1bf2a88043864ee0937c2cf1b0f2bf4d832d3b52ebe29b7232e44c1df12fffe0`; motsvarande NED `3c9d2ec38ad819cfb59c806a409d9ff9c477529e5ec3a5e378fc9d80c19ebb17`. OMNeT++ `cmdenv.cc` SHA-256 är `597f6ef0f7dc830c96a58b72a936c6793844aa6f1355f30dd05881b1f5c9d10d`. Källrevisionen `inet-4.7.0-dfe270b21f` och tidigare native-proveniens är dokumenterade; den nya loggregeln skapar inget IPv6/NDP-stöd. Denna smala placering är inte bevis för att hela §6.1 är verifierad; adapterkompositionens bredd återstår.

Den nya permanenta miljörensningspolicyn finns i `MASTERPROMPT.md` §8.2 och `STYRDOKUMENT.md` §8.1. Den gäller Codex egna temporärartefakter och ändrar inte Sim-produktens retention för originala råbevis.


## Historisk lokal produktkod-snapshot — `19c2f72fbcbbcfab6a81c1fc654d7b2c4fb33a99` (2026-12-15; superseded by live PR baseline)

PR #6 förblir Draft på `feature/p1-integrated-acceptance` mot oförändrad `main@15f470e85670546fb59a8fb57d0e173a073410f1`. Arbetsstartens live PR-HEAD var `772495a91b9e1733ca546af5aaeb1ea96109bef4`; `19c2f72` är lokal produktkod och saknar ännu egna GitHub Actions-resultat. Tidigare checks på `772495a9` räknas inte för denna kod. P1 `IN_PROGRESS`, §6.1 `PARTIAL`.

### Rotorsak: route dump fanns i INET men inte i råbevisets logg

`Ipv4NetworkConfigurator::dumpRoutes()` skriver den faktiska `IIpv4RoutingTable::printRoutingTable()`-tabellen genom `EV_INFO`. Den paketerade route-profilen bad om dumpen via explicit `dumpRoutes=true`, men Cmdenv express mode undertryckte diagnostic output. Testfixturen lade själv till `cmdenv-express-mode=false`, vilket dolde att den vanliga MappingView-importerade grafen inte emitterade denna override.

`sim/ini_renderer.py` kopplar nu uttrycklig boolesk `dumpRoutes=true` på den exakta INET IPv4-konfiguratorn till ett globalt `cmdenv-express-mode=false`. Ett authored läge som inte är en ensam global boolesk `false` ger `ROUTE_DUMP_REQUIRES_VERBOSE_LOGGING`; det går inte att tyst hävda snapshotbevis med undertryckt logg. `dumpRoutes=false` lämnar INI opåverkad. `tests/test_domain_compiler.py` täcker injektion, explicit giltig override, konflikter/fel scope och frånvaro av injektion för false; `tests/test_ir_validation_boundary.py` behåller IR-, NED- och INI-fingerprints med den avsiktliga INI-förändringen. `tests/packaged_browser_acceptance.py` använder inte längre en testfixtur-override.

Lösningen ändrar endast loggning för ett explicit begärt native snapshot. Den fabricerar inga rutter eller paket och använder ingen testinterposer. `.rt` innehåller förändringssignaler och är inte ett initialt routingtabellsfoto. `run.log` kontrolleras från manifestets SHA-256, med native modulägare, destination, prefix/netmask, next-hop och outgoing interface.

### Exakt lokal verifiering — produktkod `19c2f72`

| Kontroll | Resultat | Evidens |
|---|---|---|
| Full Python-svit | PASS | 1 176 tester, `unittest discover -s tests -q`. |
| Statiska grindar | PASS | Produktomfång; EngineIR source audit (18 fact kinds, 17 suites); first-party JS syntax; `git diff --check`. |
| Paketbygge | PASS | 373 källfiler; source SHA-256 `e717bf0e44533404be241c9e11ab2ed0e68cbdb5d69c364d650ff867dbebf83f`; full Linux-app SHA-256 `1612628b5476d93cd3358441ca6bf30c62ff7c9fcb8a5dffd31fe7cc172d4922`. Embedded chunks och 35 438 återställda motorposter verifierade. |
| Browser/native | PASS lokalt | Extraherad Linuxdistribution, Chromium `156.0.8078.79`, OMNeT++ `6.4.0`, INET `4.7.0`; `libINET.so` SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`. |
| Positiv/negativ import | PASS för profilen | API-/tabell- och MappingView-flöden; båda kausala riktningarna, fem produktbundna assertions per körning och oberoende replay. |
| G5-DOC | PARTIAL | 47 noder, 46 dokumentationsrelationer, 15 zoner; Preview/Cancel, Apply, Save/Open och oberoende semantisk källoracle. Full crash/disconnect/fsync/rollback/restart-matris ej genomförd. |
| GitHub workflows på `19c2f72` | NOT_RUN | Commits ännu ej pushed vid denna lokala snapshot. Tidigare gröna run IDs gäller `772495a9`, inte detta SHA. |
| Extended A/B/D / post-merge attestering | NOT_RUN | Ingen dispatch; releaseattestering är main-only. |
| Ruleset 29378914 | PARTIAL | Ej ändrat; native/Linux är inte separat administrativt obligatoriska checks. |

#### Import-run och native routing snapshot

| Profil | Run-ID | Manifest SHA-256 | Native route result |
|---|---|---|---|
| API/tabell positiv | `963f6d06472b432ebf69955bd2505e1e` | `2756b96f626a2a9003ffbf46675ad86e4202910d3f667cdfd2551f7d6cc0722e` | `192.168.2.0/24`, next-hop `192.168.60.2`, outgoing `eth1`, owner `RRoutera`; 5/5 assertions. |
| API/tabell negativ | `e9e61cff83874c09a41b4b296ee5afa2` | `bdbe22f3babdca1b239acbf24d171061db38027b50dd2c3914e49e5202d0f2b5` | Installerad route saknas; fem väntade negativa trafikassertions passerade. |
| MappingView positiv | `cde817a521f84c18bd44e71f6b550249` | `4fcaf566a0fb45a4b80bd36149a7ceee6b59337c6f8046d02d152e448de427f9` | Samma faktiska route och owner; 5/5 assertions. |
| MappingView negativ | `be33544e814e43e6ae9319e5adeb9114` | `ba3c9d8233d684b277b45aa53fc7c4a484e479b66e0858f467afad0dde9c32e0` | Installerad route saknas; fem väntade negativa assertions passerade. |

Alla fyra rapporter anger `CUSTOM_ASSERTIONS_PASSED` endast för de uttryckligen begärda importassertionerna; oberoende verifieraren band run-ID, dokumentrevision, manifest, källa och råfiler. En separat replay från kopior av alla sex paketerade körningsarkiv passerade. Grundläggande generisk/live-körning saknar fortfarande förväntningar och är korrekt `ENGINE_TESTED` med noll assertions.

G5-SIM förblir **PARTIAL**: den här testprofilen importerar `elements.csv`, `relations.xlsx` och `facts.ods` i kombination, och är inte bevis för varje format separat eller hela formatmatrisen. G5-DOC förblir **PARTIAL** tills avbrott, krasch, stale revision, samtidighet, rollback, I/O/fsync-fel och återstart verifierats end-to-end. Full native workflow, Extended A/B/D och slutliga PR-checkar återstår på remote HEAD. Ingen IPv6/NDP, fasövergång, merge eller `main`-ändring.

## Historisk verifierad dokumentations-HEAD — `81227bf9ab38c3729d97ae06910efd2dcbbc6e73` (2026-12-15)

Produktkodens senaste ändring är `4bc7e9091350d6666bcd5ede136a728099a7cff4`; tre efterföljande commits fram till testad HEAD ändrade endast dokumentation. Alla tre obligatoriska PR-workflows och en separat manuellt dispatchad Extended A/B/D-körning kördes på exakt `81227bf9ab38c3729d97ae06910efd2dcbbc6e73`. Denna statusuppdatering skapar en ny dokumentationsrevision; senare exact-HEAD-checkar syns i live [PR #6-checkarna](https://github.com/Northsw-spec/Sim/pull/6/checks).

| Kontroll | Exakt-HEAD-resultat |
|---|---|
| Static CI + Chrome-smoke | **PASS**, [49552909425](https://github.com/Northsw-spec/Sim/actions/runs/49552909425), attempt 1; Python-jobb 152571682580, 1 172 tester; browser-jobb 152571682249. Artifact [16884798166](https://github.com/Northsw-spec/Sim/actions/runs/49552909425/artifacts/16884798166), 420 520 byte, SHA-256 `54b70e922d049a44acf229c57d7c7fe73ee908538a8f762cbe706c66d51a1de7`. |
| Linuxpaketering | **PASS**, [49552909452](https://github.com/Northsw-spec/Sim/actions/runs/49552909452), attempt 1; distribuerad app + återställd INET + Chromium + replay. App-artefakt [16883679812](https://github.com/Northsw-spec/Sim/actions/runs/49552909452/artifacts/16883679812), 241 523 647 byte, SHA-256 `c0eccb4878a6536f9a8a3f65e4aea5078071a9db50e04f648ae905cf573d92a6`; motorbevis [16884269041](https://github.com/Northsw-spec/Sim/actions/runs/49552909452/artifacts/16884269041), 1 217 614 byte, SHA-256 `89ef1de203d4f538e24bc4b1d68f60016b70e8e446c4d425d852c18791cc0318`. |
| Pinned native | **PASS**, [49552909438](https://github.com/Northsw-spec/Sim/actions/runs/49552909438), attempt 1; native-jobb 152571755634, alla 44 steg godkända. Råartefakt [16885804579](https://github.com/Northsw-spec/Sim/actions/runs/49552909438/artifacts/16885804579), 51 342 882 byte, SHA-256 `c33c603d48018e21bca8dc89706fbd4241b21b1a4d57b578a9093871eaae2341`. |
| Extended A/B/D | **PASS**, [workflow_dispatch 49555591203](https://github.com/Northsw-spec/Sim/actions/runs/49555591203), attempt 1, exact same SHA; Extended-jobb 152581161026 och native-jobb 152581161449 båda PASS. Råartefakt [16891942748](https://github.com/Northsw-spec/Sim/actions/runs/49555591203/artifacts/16891942748), 29 048 468 byte, SHA-256 `2155d8668943ad69d5abe9059f3394057ceeaf36c69417b8adcf13300cd51fa6`. |
| Releaseattestering | **NOT_RUN**; begränsad till godkänd main-build. |
| Ruleset 29378914 | **PARTIAL**; native/Linux är inte separata obligatoriska kontexter. Rulesetet ändrades inte. |

### Produktkod, verifierad motor och G5 på samma testade HEAD

Native-jobbet verifierade OMNeT++ 6.4.0 / INET 4.7.0, källmetadata `inet-4.7.0-dfe270b21f`, och laddad produktbibliotekshash `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`. Carrier-/routingprovet rapporterade `wholeSignalIpv4Idempotence=VERIFIED`, `productIpv4ConnectedRouteIdempotence=VERIFIED`, `productIpv4ConfiguratorIdempotence=VERIFIED` och `ospfAssertions=PASS`; oberoende replay passerade. Same-state-signaler gav 0 onödiga route remove/add-operationer för oförändrade connected routes; opåverkade removals var 0 och multicast route add/remove 0/0. Riktiga carrier-, admin-, netmask-, prefix-, metric- och tie-priority-förändringar samt tre-router OSPF-grannskaps-, route- och pakethämtning prövades.

Linuxproofet verifierade den avgränsade G5-SIM-kedjan CSV/XLSX/ODS → explicit mappning → NetworkDocument v3 → Save/Open revision 1 → EngineIR → verklig OMNeT++/INET → manifestbundna råfiler → independent replay. Nåbar körning `7cf78ecefcc04a60a72d379a7420e9d7`, manifest-SHA `8cb24478239a09da794a6d129f5c41ddec06f4285455c521a4ae0ff45ecf145b`: 6/6 ping, 0 % förlust, en ARP-reply, 5/5 assertions. Kausal negativ körning `fa7d7d645b5a42f782a00bf86b508851`, manifest-SHA `606983a84c6a8345069e93b8ff64dbbeb7befd6cbd8f701db6575f75783e1a2d`: 6/0 ping, 100 % förlust, 0 ARP, 5/5 förväntade assertions. G5-SIM förblir **PARTIAL** eftersom hela importprofil-/beteendematrisen inte är täckt; G5-DOC är **PARTIAL** eftersom Apply/Cancel, avbrott, revisionskonflikt, fsync, rollback och återstart inte verifierats i en full adversariell matris.

### Extended A/B/D och råbeviskontroll

Körningen genomförde exakt 120 batch, 60 live-sessioner, 30 samtidighetsgrupper/60 native runs och 600 simulerade sekunder. A rapporterar 251 unika run-ID:n, 162 replayade körningar, 35 053 positiva paketsampel, 33 922 native events samt 749 trafikassertioner, varav 608 markeras passing. Råarkivet hade godkänd ZIP-CRC, 5 757 ZIP-poster, inga osäkra sökvägar/symlänkar; 249 manifest och alla 2 732 råfiler (113 244 334 byte) kontrollerades mot SHA-256, med exakt commit- och produktbibliotekshash och noll mismatch.

Rapport/CSV SHA-256: A `157bdd0fc1cdfdab79ddc2e9730de1bed4bc60064cb861da5c08289656fe1041` / `84540d644aecc19a750ed0a883b344237fd5a7b7a36da8c4d6f7a90deec5d9a0`; B `cfc5c694a13b6329b0281112ad9a3aa9307bb87e54d6bbb3535a3fe4b21256dd` / `b01d6c47a9c4226e41b9e7cf4a8e7f512436dc6e2aa381f437eef84ce8aaa461`; D `2dbe87bca52476c071f380e48470dcffcc05e4c1fd7f5d31bf919dafc2605604` / `b3fdd5ad5fe5e1e1ab86f0b53f236eeb3b68ef8d92b6b53f36308428b8371bd4`. B replayade och tog bort 30/30 med 0 kvarvarande körningshistorik/evidens; D upprepade profilen i separat process.

RSS i A: 38 817 792 byte start, 178 982 912 slut, 187 469 824 peak; tracemalloc 1 320 141 start, 6 519 576 slut och 92 900 379 peak. Slutprov: 0 workers, native processer/grupper, 4 app-FD; kvarhållen soak-output 139 247 104 byte, körningsevidens 615 966 byte. Idlefönstret var 61,671 s med −3 057,6 byte/min lutning. B:s RSS steg ändå 38 076 416 byte trots tom historik/evidens. Dessa bounded mätningar är inte bevis för minnesplatå eller läckagefrihet; RSS-tillväxten och avsiktligt kvarhållen output ska redovisas.

### Kvarstående grindar

PR-eventets Extended-steg är avsiktligt `skipped`; den separata manuella dispatchen ovan är det faktiska Extended-beviset. Releaseattestering är **NOT_RUN** tills legitim main-build finns. Ruleset 29378914 kräver bara `Python contracts and static checks (no engine claimed)` och `Real supported browser UI smoke (engine unavailable on purpose)`, båda GitHub Actions integration 15368. Rekommendera dessutom obligatoriska `Real OMNeT++/INET v3 integration (not an emulator)` och `Linux x86_64 app + pinned compiled INET (Debian 13)`; pending/skipped/cancelled/stale checks får inte räknas som godkända. Rulesetet ändrades inte. P1 är `IN_PROGRESS`, §6.1 `PARTIAL`; ingen automatisk fasövergång eller merge.



## Historisk verifieringssnapshot — produktkod-HEAD 4bc7e9091350d6666bcd5ede136a728099a7cff4 (2026-12-15)

Denna snapshot gäller produktkod-HEAD `4bc7e9091350d6666bcd5ede136a728099a7cff4`; dokumentationen uppdaterades separat efter kodändringarna och kan därför ha en annan HEAD-SHA. Exakta kontroller på aktuell dokumentations-HEAD framgår av live PR-checkarna. Draft PR #6 är öppen mot `main@15f470e85670546fb59a8fb57d0e173a073410f1`, branchen är `feature/p1-integrated-acceptance`. P1 är `IN_PROGRESS`, §6.1 `PARTIAL`; ingen merge eller ändring av `main`.

### Exact-HEAD-körningar och artefakter

| Kontroll | Resultat på `4bc7e9091350d6666bcd5ede136a728099a7cff4` |
|---|---|
| Static CI | **PASS**, [run 49548317325](https://github.com/Northsw-spec/Sim/actions/runs/49548317325), attempt 1. Static-jobbet körde 1 172 Python-tester; source-only Chrome-smoken passerade. Gate-steget bekräftade native- och Linux-PASS på samma PR-HEAD. Browser-artefakt [16882324141](https://github.com/Northsw-spec/Sim/actions/runs/49548317325/artifacts/16882324141), 420 524 byte, SHA-256 `dc6d8b1130e7342699b965c8f23f18f0d7c851489544aa78d2aa654320a4b501`. |
| Linuxpaketering | **PASS**, [run 49548317169](https://github.com/Northsw-spec/Sim/actions/runs/49548317169), attempt 1. Den distribuerade Debian 13-appen startades i Chromium 156.0.8078.149 med verklig återställd INET, native-run och oberoende replay. Apparkiv [16883561114](https://github.com/Northsw-spec/Sim/actions/runs/49548317169/artifacts/16883561114), 241 523 627 byte, SHA-256 `90e39b6ed2fc063eaef894ac68f4b33865f4395f78770bdd6083210fd3212c5a`; motorbevis [16884320342](https://github.com/Northsw-spec/Sim/actions/runs/49548317169/artifacts/16884320342), 1 217 331 byte, SHA-256 `078c16ae03305b5fc1537b86000ac172212ecfc26be724daf35ab59aea6feea4`. Motorbevisets ZIP-hash och CRC validerades lokalt. |
| Pinned native OMNeT++/INET | **PASS**, [run 49548317304](https://github.com/Northsw-spec/Sim/actions/runs/49548317304), attempt 1. Native-jobbets obligatoriska steg, råbeviskontroller och bounded soak passerade; eventjobbet för Extended A/B/D hoppades över på PR-event. Råartefakt [16885500517](https://github.com/Northsw-spec/Sim/actions/runs/49548317304/artifacts/16885500517), 51 307 107 byte, SHA-256 `d09fb09661afd3f11c171e8dccdba2ee926dfc8f8cf9d6a86d946e5bdd13aac8`. ZIP-CRC, artefakthash och inre tar.gz kunde kontrolleras; tar.gz SHA-256 `d330dc54b48af9cc556fb8b988bb47ce24ee1571f0f327a0badae1458bd9e947`, 4 745 tar-poster/3 400 filer. |
| Releaseattestering | **NOT_RUN**. Main-only OIDC/Sigstore-jobbet hoppades korrekt över i PR. |
| Extended A/B/D | **NOT_RUN på denna product-code-HEAD**. PR-jobbet hoppades över enligt workflowvillkoret; bounded 30/15/10-profilen nedan är inte Extended. |

Alla tre huvudworkflows är `pull_request`, attempt 1, och har exakt `4bc7e9091350d6666bcd5ede136a728099a7cff4` som fullständig `head_sha`. Linux- och native-jobben slutfördes före Static-gaten; Static-gatens logg bekräftar båda. Inga äldre körningar räknas för denna snapshot.

### Verklig motor, IPv4 och OSPF

Native restore verifierade OMNeT++ 6.4.0 och INET 4.7.0, källmetadata `inet-4.7.0-dfe270b21f`, med den laddade produktens korrigerade `libINET.so` SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`. Samma hash förekommer i Linuxens positive/negative G5-manifest och nativeproven.

Native carrier-/routingprovet rapporterade `wholeSignalIpv4Idempotence=VERIFIED`, `productIpv4ConnectedRouteIdempotence=VERIFIED`, `productIpv4ConfiguratorIdempotence=VERIFIED` och `ospfAssertions=PASS`; oberoende replay gav samma resultat. Oförändrade connected routes roterades inte vid same-state-signaler; opåverkade route-removals var 0 och same-carrier multicast route add/remove var 0/0. Jobbet provade även verkliga tillståndsförändringar och separat tre-router OSPF-grannskaps-, route- och pakethämtning. Resultatet gäller profilerna i råarkivet, inte generell OSPF-komposition.

### G5-SIM importkedja i den paketerade applikationen

Motorbevisets ZIP-SHA verifierades mot GitHubs artifact digest. För både positiva och kausala negativa CSV/XLSX/ODS-fall matchade källfilerna sina SHA-256-kvitton, det sparade/återöppnade `NetworkDocument v3` var byte-/JSON-identiskt med körningens dokument i arkivet (revision 1), de 11 manifestbundna råfilerna hade matchande hash, och independent replay band till `4bc7e9091350d6666bcd5ede136a728099a7cff4` med fem godkända assertioner.

| Fall | Run-ID / manifest-SHA-256 | Verkliga INET-resultat |
|---|---|---|
| Nåbar | `5569fb8c73734056978a98850c667456` / `3515aababe8b434b7616811bb396652cf1e0b2c5825370934b600deac5463e6d` | 6 ping skickade, 6 mottagna, 0 % förlust, en ARP-reply; `CUSTOM_ASSERTIONS_PASSED`. |
| Ej nåbar kontroll | `c97c46abdf79484486fb0d998ea54c6b` / `65dc08cb0df6f608b70fb5d8914ee41ab7031f7a9ef1729e5ea7f6e7195b4256` | 6 ping skickade, 0 mottagna, 100 % förlust, 0 ARP-reply; `CUSTOM_ASSERTIONS_PASSED` för den förväntade negativa profilen. |

Båda replays anger samma produktbibliotekshash, 11 råfiler och fem beteendeassertioner. Detta verifierar den avgränsade end-to-end-profilen med explicit mappning, Save/Open, verklig motor och replay. G5-SIM är fortfarande **PARTIAL** eftersom den bredare importprofil-/beteendematrisen inte är täckt. G5-DOC är **PARTIAL** eftersom den samlade fel-, Apply/Cancel-, revisionskonflikt-, fsync-, rollback- och återstartsacceptansen återstår.

### Korrigeringar och fel som fångades under denna audit

- Evidensverifieraren undantog tidigare alla filer med basnamnet `manifest.json`; ett nästlat manifest kunde därmed undgå hashning. Undantaget begränsas nu till rotmanifestet. Regressionen kräver hashning av nästlade manifest.
- Native-runnern hashade alla `EVIDENCE_SOURCE_FILES`, medan offlinepaketeraren endast inkluderar `tools/source_only_manifest.json`. Fyra acceptance-harnessar saknades i allowlisten, vilket gav korrekt Linux-FAIL på run 49542417974 och Static-gate-FAIL på 49542417962. Harnessarna lades till och en regression kräver att evidenskällor ingår i source-only-paketet. Nästa körning avslöjade att listan måste vara sorterad; 49545622196/49545622171 misslyckades på den regeln. Allowlisten sorterades och exact-HEAD-kontrollerna på 4bc7e9091350d6666bcd5ede136a728099a7cff4 passerade.
- NED-valideringen accepterade tidigare `1000ms` för ett `int @unit(s)` trots att OMNeT++ 6.4.0:s `cIntParImpl::intValue()`/ `cValue::intValueInUnit()` avvisar konverteringsfaktorn 0,001. Den korrekta negativa regressionsprofilen använder INET 4.7.0:s `Tcp.msl @unit(s)`; implementationen följer pinnad OMNeT-konverteringssemantik med exakt rationell faktor, heltalskontroll och signed-64-bit-gräns. `1000ms` avvisas, `1s` godtas. Helperns positiva enhetsprov för former som `1.5m`, `1KiB` och `1kbps` gäller endast källklassificering; den fulla EngineIR/INI-valideringen är avsiktligt snävare och avvisar vissa sådana värden. Detta arbete hävdar inte generell EngineIR-konvertering för alla pinnade NED-enheter.
- Isolerade ICMP- och link-fault-prober bevarar nu ursprungligt kanoniskt dokument och typat transformkvitto; verifieraren rekonstruerar kandidaten från samma pinnade transformkälla. Proveniens krävs från journal till manifest och replay. Fyrsökningar/harnessar som ingår i evidenskällorna är pinnade i offlinepaketet.
- Importpreview och MappingView avvisar nu svar från äldre `inspectionGeneration`; dubbla kompletta dokumentationsprofiler avvisas; UI:t exponerar inte längre unsupported `sourceIdentity`; importerade dokumentationsvärden behåller källcellens blad/rad/cell-attribution. Browser-regressionen bekräftar dessa negativa fall.
- Independent read-only adversarial review hittade de två återstående rotorsakerna: integer-unit false acceptance och de fyra utelämnade source-only harnessarna. G5-reviewen identifierade och verifierade stale-response-race, tvetydiga sexbladsprofiler, otillåtet `sourceIdentity` och ofullständig cellproveniens; Chromium-smoken täcker dessa förändringar.

### Bounded soak — resultat och tolkningsgräns

Native bounded-soak på exakt `4bc7e9091350d6666bcd5ede136a728099a7cff4` tog 159,017 s: 30 batch, 15 live-sessioner, 10 samtidighetsgrupper/20 native-körningar, 76 run-records, 45 replay och 300 simulerade sekunder i långscenariot. Den rapporterade 224 trafikassertioner (178 markerade som passing), 13 492 positiva paketsampel och 12 955 native events. RSS var 35 287 040 byte vid start, 68 296 704 vid slut och 68 337 664 high-water. Vid slutet fanns 0 native processgrupper, processer och workertrådar; retained run evidence var 618 898 byte och avsiktligt kvarhållen soak-output 42 948 928 byte. Rapportens SHA-256 är `89c10eb3672f0b18c587169f4846454bbbd5c17eef5e2ba4f1b313da2c431a0d`; resource CSV `47420f92ab65af32939cb0042998ff51048181de8d52a70563b7e9343b114876`. Tracemalloc och idle-serie saknas. Ökad RSS och kvarhållen körningsevidens är observerad; detta bevisar varken minnesplatå eller en läcka.

### Öppna grindar

Ruleset `29378914` är aktivt men kräver endast Static CI-kontexterna `Python contracts and static checks (no engine claimed)` och `Real supported browser UI smoke (engine unavailable on purpose)`, båda via integration 15368. Det kräver inte native eller Linux separat, så den administrativa merge-grinden är **PARTIAL/öppen**. Rekommenderad ruleset-konfiguration är att även kräva stabila jobbnamen `Real OMNeT++/INET v3 integration (not an emulator)` och `Linux x86_64 app + pinned compiled INET (Debian 13)` från GitHub Actions (integration 15368); pending, skipped, cancelled och stale-head checks ska inte godtas. Rulesetet ändrades inte.

Post-merge main-only OIDC/Sigstore release-attestering är **NOT_RUN** tills en legitim, godkänd main-build finns; inga PR-körningar fick `id-token: write`. Full G5-DOC, bred adapter-/protokollkomposition, längre minnesstabilitet, ruleset-enforcement och main-attestering återstår; den separata Extended A/B/D-körningen på exact SHA 812 är registrerad ovan. P1 förblir `IN_PROGRESS`, §6.1 `PARTIAL`; detta dokument medför ingen fasövergång eller merge.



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

## Historisk adversarial auditbaslinje — fbf557f (före senaste korrigeringar)

The prior exact-HEAD baseline was fbf557f52fff0ca0377ee814901c6e8dea1bfa70. Its Static CI failed only the README permanent-branch wording check (run [49511254777](https://github.com/Northsw-spec/Sim/actions/runs/49511254777)); packaged Chromium passed. Linux packaging passed in [49511254946](https://github.com/Northsw-spec/Sim/actions/runs/49511254946), and the pinned OMNeT++ 6.4.0 / INET 4.7.0 matrix passed in [49511254794](https://github.com/Northsw-spec/Sim/actions/runs/49511254794). The native raw archive is artifact 16865251693, SHA-256 127c57f52f852d8b780be9adcb58b1e20aa726e19c21ff1515bd3ce8d5bf49aa. None of that is evidence for later edits.

The fbf557f audit baseline had started the following code-level protections; later fixes and exact-head evidence are in the current snapshot at the start of this document:

- Generic NED parameter literals now check unit families for time, rate, and bytes. Other pinned NED dimensions accept only an explicit literal in the exact declared unit until conversions have a reviewed mapping. Integer conversions use exact rational arithmetic and reject fractional or out-of-range values.
- Raw evidence hashing excludes only the root manifest.json; nested manifests are hashed and must be listed.
- Source-bound ICMP/link-fault runs archive the canonical original NetworkDocument and a typed transform receipt inside the engine evidence. The pinned runner and independent verifier recreate the candidate from that source. Observation APIs require the run journal receipt to equal the independently replayed manifest receipt; recovered journal-only hash edits cannot establish source attribution. The pinned native workflow now runs both probe kinds through OMNeT++/INET and independent replay with status limited to ENGINE_TESTED.
- Import preview and MappingView discard responses from older inspection generations. The UI and backend reject workbooks containing two complete named source profiles. The UI no longer offers the v3-unsupported sourceIdentity mapping. Documentation imports record source cell references for zones, layout, interfaces, metadata, nodes, and links when those cells exist.

Those historical changes did not expand protocol coverage or imply native support from structural contracts. Current exact-HEAD results and remaining limits are in the snapshot at the start of this document and in the live [PR #6 checks](https://github.com/Northsw-spec/Sim/pull/6/checks). P1 remains IN_PROGRESS; §6.1 remains PARTIAL.

## Äldre verifieringssnapshot — IPv4-idempotens fca6c5d

Se [CURRENT_PHASE.md](CURRENT_PHASE.md) och [live PR-checkar](https://github.com/Northsw-spec/Sim/pull/6/checks) för aktuell revision. Tabellen nedan gäller enbart angiven SHA, inte senare commits.

**Produktkodrevision:** `cc6d7720c14a6e908b722f5133eb1a75d0ace0cf`; fullständig Static/Linux/native-körning på `fca6c5d4feeb4575b609e8dd9d0be41f3ce94826` i `feature/p1-integrated-acceptance`. Draft PR #6 → `main@15f470e85670546fb59a8fb57d0e173a073410f1`; P1 `IN_PROGRESS`, §6.1 `PARTIAL`.

| Kontroll | Resultat på `fca6c5d4feeb4575b609e8dd9d0be41f3ce94826` |
|---|---|
| Static CI + Chromium UI-smoke | **PASS**, [run 49497165197](https://github.com/Northsw-spec/Sim/actions/runs/49497165197); 1,160 Python-tester. Browserartefakt [16857719706](https://github.com/Northsw-spec/Sim/actions/runs/49497165197/artifacts/16857719706), 228,946 byte, `sha256:b2be20f1086c35d8d6b922102847d938b55f83f902bb225f9e54b1d7806efda2`. |
| Linux distribution + verklig INET + Chromium + replay | **PASS**, [run 49497165148](https://github.com/Northsw-spec/Sim/actions/runs/49497165148); apparkiv [16858476285](https://github.com/Northsw-spec/Sim/actions/runs/49497165148/artifacts/16858476285), 241,423,542 byte, `sha256:19c394352974e4503221dc669361a5b8587c5008f2c52481e903abdfa0e53d7d`; motorbevis [16859325229](https://github.com/Northsw-spec/Sim/actions/runs/49497165148/artifacts/16859325229). |
| Pinned native OMNeT++ 6.4.0 / INET 4.7.0 | **PASS**, [run 49497165155](https://github.com/Northsw-spec/Sim/actions/runs/49497165155); 99 fall och oberoende replay. Råarkiv [16859850134](https://github.com/Northsw-spec/Sim/actions/runs/49497165155/artifacts/16859850134), 50,968,725 byte, `sha256:7187aa5414823461b77bc68239687b3a9d0f5388b4b86be105a1aeb852e9eb65`. |
| IPv4-idempotens + OSPF-återhämtning | **PASS inom testade profiler**; native-steg 32/34. Produktbibliotek SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`; 15 negativa evidensmutationer avvisades. |
| Bounded native soak | **PASS**; 30 batch, 15 live, 10 grupper/20 native runs, 300-simulerat-sekunders scenario. RSS 35,254,272 start / 66,351,104 slut / 66,392,064 high-water; ingen idle-serie eller tracemalloc. Inte Extended A/B/D och inget läck- eller platåbevis. |
| Extended A/B/D | **NOT_RUN på denna SHA**; PR-jobbet `skipped` och dispatch av det separata `native-soak.yml` gav 404. Registrerade `pinned-v3-engine.yml` är den dokumenterade alternativa dispatch-vägen, se `tests/NATIVE_SOAK.md`. |
| Releaseattestering | **NOT_RUN**; PR-jobbet `skipped` enligt main-only-villkoret. |
| Ruleset 29378914 | **PARTIAL**; endast två Static CI-kontexter är administrativa krav. |

G5-DOC, full G5-SIM-importacceptans, bred §6.1-adapter-/protokolltäckning, Extended A/B/D, längre minnesstabilitet, ruleset-enforcement och main-attestering är fortfarande öppna. Ingen fasövergång eller merge.

## Historisk saneringsstatus — G2/G3 och interna v1/v2-kodvägar

Commit `95a58a66fb0885bd9c1da5d33a3a34d27bcaaa41` tog bort interna
NetworkDocument v1/v2-vägar för domän, semantic, migration, EngineIR och
compiler. Publika API:er, projektlagring och direkta `AppState`-anrop accepterar
endast v3. Alla tio G2/G3-katalogfall och fem reparationer använder direkta
v3-fixturer; separata beteendeassert-orakel, repair-delta, negativa kontroller
och råkällornas hashhistorik är bevarade i
[`G2_G3_SANITIZATION.md`](../tests/G2_G3_SANITIZATION.md).

**Föregående integrerade verifiering före sista resolverfixen: SHA
`79c84c3adc6c48044c31c336d0897c38392a40f9`, attempt 1.** Static CI
[run `49404746488`](https://github.com/Northsw-spec/Sim/actions/runs/49404746488)
passerade 1 158 Python-tester och Chromium browser smoke. Linuxpaketering
[run `49404746547`](https://github.com/Northsw-spec/Sim/actions/runs/49404746547)
passerade körning av den distribuerade appen i Chromium med verklig INET,
oberoende replay samt installationens integritets- och manipuleringskontroller.
Pinned native
[run `49404746537`](https://github.com/Northsw-spec/Sim/actions/runs/49404746537)
passerade den fulla matrisen med OMNeT++ 6.4.0 / INET 4.7.0, inklusive samtliga
10/10 G2/G3-fall och 5/5 reparationer samt oberoende replay av råobservationer.
Native-råarkiv: artifact `16816401277`, 52 434 862 byte,
`sha256:eaa2bded632b76577afbf514ac5cd8ae299370c778d8ecba0937fb358e75a6f7`.
Linuxpaketartifact `16815613461`, 241 209 289 byte,
`sha256:1ea737e610ab5946e1df04136fc1139d1d798e217f09fc4bb163c293dc270683`;
inre fullständigt arkiv SHA-256
`2344c30f42d6f1eaf3f8d0f770273a4d2ff82e6aedbda4db2bacd885b97e991c`.

Den separata manuella Extended-körningen `49404771020` (workflow_dispatch,
attempt 1, samma `79c84c3` SHA) har ännu inte avslutats; soak-jobbet är
`IN_PROGRESS`, därför redovisas A/B/D inte som godkänt på den revisionen.
En slutlig källgranskning efter den körningen hittade ännu en intern v1/v2-
dispatch i `sim/model_binding.py`: modelltyp-resolvern kunde läsa `modules` v1
eller `devices.binding` v2 innan adapterval. Dispatchen är nu borttagen och
resolvern fail-closed på andra versioner än heltalsvärdet 3; en ny negativ
regression täcker både modell- och extensionsresolvern med realistiska gamla
former. `sim/model_binding.py` har också lagts in i
`EVIDENCE_SOURCE_FILES`, och provenance-regressionen kräver att dess hash ingår
i nya native-manifest. Riktad lokal verifiering passerade 38 tester i
`tests.test_networkdocument_schema`, `tests.test_executable_dhcp_product`,
`tests.test_v3_scenario_provenance` och `tests.test_scenario_provenance`.
Körningarna ovan gäller SHA `79c84c3adc6c48044c31c336d0897c38392a40f9`, inte aktuell HEAD. Resolverfixen verifierades därefter på aktuell produktkodrevision `cc6d7720c14a6e908b722f5133eb1a75d0ace0cf`: Static CI passerade 1,160 Python-tester och pinned-native passerade 99 fall med råbevisreplay (se aktuell status ovan). P1 är fortsatt IN_PROGRESS och §6.1 PARTIAL.




## P1 – byggkontroll och bevisgrind den 14 december

- IPv4-relänkningen använder det ursprungliga fullständiga releaseobjektträdet. Verktyget relänkar först OSPF-kontrollen och kräver en byteidentisk kopia av den levererade `libINET.so` (`f8f85c034f92573bb11b16035348009459ab866030cc021c975a589ed5da31a7`). Efter kontrollen byggs en separat kandidat med båda korrigerade objekten. Den installerade motorn och alla dess hashpinnar behålls i detta ändringssteg.
- Det nya tvåportsprovet i verklig INET kontrollerar prioritet vid lika prefix, administrativt tillstånd, carrier, /32, nätmask och metrik. Föregående kandidat väljer fel port vid återställd carrier. Den justerade kandidaten behåller den opåverkade ruttens identitet och väljer samma port som originalet, även när en manuell rutt har samma prefix och metrik. Provet arkiverar native logg, rutthistorik och hashmanifest.
- Fysisk mediaupplösning använder paret NED-modell och gate. Ett isolerat registreringsprov återanvänder ett gatename i en separat modellägares adapter och bevarar den befintliga topologins genererade resultat. Motsägande media för samma modell och gate avvisas.
- Native-steget för installationsintegritet avvisade en omskriven `opp_env`-bytecodefil på `10b7d9d15821a25aef378fd34599897ae3ab05bb`, vilket också fällde den obligatoriska Static CI-grinden. Det nya direktprovet ärver nu samma `PYTHONDONTWRITEBYTECODE=1` som produktens runner. Linuxbygget och dess paketerade browser-/G5-flöde passerade på den mellanrevisionen. [Native](https://github.com/Northsw-spec/Sim/actions/runs/49266203061) · [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/49266203094) · [Linux](https://github.com/Northsw-spec/Sim/actions/runs/49266203071).
- Paketerat Chromium fick ett intermittent motorstartfel vid två samtidiga migrerade körningar. Det pinnade `opp_env` läser och skriver samma `.opp_env/state` vid uppstart. I ett kontrollerat prov läste en verklig andra start filen medan den var trunkerad och fick JSON-felet `Expecting value`. Produktens runner och extensionsbyggare låser den verifierade installationens aktiveringsskript under uppstart. Barnprocessen frigör låset före native-kommandot. Provet verifierar att nästa uppstart lyckas medan det första kommandot fortfarande pågår. Browserprovet sparar nu misslyckad körningsevidens före städning. [Linuxkörning](https://github.com/Northsw-spec/Sim/actions/runs/49269065862).
- Körningslistan projicerar statusfält under samma lås som journaluppdateringarna använder. Evidensexport går via öppna katalogbeskrivare, öppnar filer icke-blockerande och avvisar länkbyten och ersatta filer även när storleken är densamma.
- CI-grinden kräver hela API-svar, entydig workflow-/jobbidentitet och bevisartefakter bundna till senaste försök, run-ID och käll-SHA. Producentjobben kontrollerar att obligatoriska rapporter och replayfiler finns innan uppladdning. Artefaktmetadata visar vilken ZIP som ska verifieras. Råobservationernas innehåll verifieras genom separat replay.
- Browserprovet observerar båda tillfälliga DOM-stegen i dokumentationsillustrationen. En lokal Chromium-körning hann förbi steg två under en skärmbild. Det nya provet kontrollerar båda stegens ruttmarkeringar, kontroller och frånvaro av paketmarkörer innan slutbilden tas.
- Main-attesteringen väljer byggjobbets uppladdade artefakt-ID och kontrollerar exakt två revisionsbundna arkivnamn mot kontrollsumman från byggjobbet. Skrivbehörigheter för OIDC och attestering är begränsade till det separata main-jobbet. Kryptografisk releaseattestering väntar på en legitim main-körning.

[Ruleset 29378914](https://github.com/Northsw-spec/Sim/rules/29378914) kräver för närvarande två Static CI-kontexter från GitHub Actions (integration `15368`): `Python contracts and static checks (no engine claimed)` och `Real supported browser UI smoke (engine unavailable on purpose)`. Den administrativa grinden är därför öppen för native/Linux-bortfall. Rekommendationen är att samma GitHub Actions-app (integration ID `15368`) även kräver de stabila kontexterna `Real OMNeT++/INET v3 integration (not an emulator)` och `Linux x86_64 app + pinned compiled INET (Debian 13)`. Kör båda jobben på varje PR-head utan path-filter och tillåt endast senaste attempt med slutförd `success` på exakt PR-head. `pending`, `queued`, `skipped`, `cancelled`, saknad check/job/steg eller felaktig/utebliven råartefakt får inte räknas som godkänt; GitHub kan annars behandla vissa skippade checks som godkända. Ändra inte rulesetet utan ägarbeslut. Extended-jobbet och main-attesteringen ska inte bli obligatoriska PR-kontexter; PR-körningar ska aldrig få OIDC- eller attesteringens skrivbehörighet.

PR-koden styr definitionerna och kan ändra både workflow och kontrollskript. Ägaren behöver en skyldighet till oberoende granskning av workflow, grind och beviskod, eller ett obligatoriskt workflow vars källa skyddas separat från PR:n. Separata statuskontexter täcker oavsiktligt bortfall av arbetsflöden. Ruleset-grinden är öppen tills ett administrativt skydd för tillitsgränsen är verifierat.

## P1 – IPv4-ruttidempotens: integrerad produktverifiering på exakt HEAD

**Status:** produktintegrerad IPv4-idempotens är `VERIFIED` inom de listade native- och paketerade profilerna på produktkodrevision `cc6d7720c14a6e908b722f5133eb1a75d0ace0cf`. Static CI, Linuxpaketering och pinned native passerade på Sim-revision `fca6c5d4feeb4575b609e8dd9d0be41f3ce94826`. Detta verifierar inte hela P1: §6.1 är fortsatt `PARTIAL` och fasen `IN_PROGRESS`.

### Produktbinär och proveniens

- INET-källrevision `dfe270b21f38856874e3ba50ef964bd557e4bb99`; OMNeT++-källrevision `2cf25223fee7c2386f4c610f6fcb12d9585497ab`; Debian 13 och GCC 14.2.0.
- Relänkningen använde fullständig, hashkontrollerad releaseobjektmängd. OSPF-only-kontrollbygget återskapade tidigare levererad `libINET.so`-hash `f8f85c034f92573bb11b16035348009459ab866030cc021c975a589ed5da31a7` byte-identiskt. Kandidaten relänkade OSPF-, IPv4-routingtabell- och IPv4-konfiguratorobjekten; manifestet hashar 1,684 release-/länkobjekt.
- Noll-fuzz-patchar mot pinnad källa: `inet-4.7.0-ospfv2-carrier.patch`, `inet-4.7.0-ipv4-netmask-idempotence.patch` och `inet-4.7.0-ipv4-configurator-idempotence.patch`.
- Distribuerad `libINET.so`: SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`, 221,040,064 byte. Sexdelat motorarkiv: SHA-256 `caf2461099ea4d635221ab91a55e66b35cc5d62a0fdf57c119811567439d061b`, 233,607,808 byte. Linux-restore verifierade 35,438 filträdsobjekt och att OMNeT++ 6.4.0 / INET 4.7.0 laddades från distributionen.
- På revision `fca6c5d4feeb4575b609e8dd9d0be41f3ce94826` passerade Static CI [run 49497165197](https://github.com/Northsw-spec/Sim/actions/runs/49497165197), Linuxpaketering [run 49497165148](https://github.com/Northsw-spec/Sim/actions/runs/49497165148) och pinned native [run 49497165155](https://github.com/Northsw-spec/Sim/actions/runs/49497165155). Linux-app artifact [16858476285](https://github.com/Northsw-spec/Sim/actions/runs/49497165148/artifacts/16858476285), 241,423,542 byte, `sha256:19c394352974e4503221dc669361a5b8587c5008f2c52481e903abdfa0e53d7d`; motorbevis artifact 16859325229, `sha256:b0d462bc1b1282cf1560db1e39050282929459639e83655dc3e7fba73a4caee8`. Native-råarkiv artifact [16859850134](https://github.com/Northsw-spec/Sim/actions/runs/49497165155/artifacts/16859850134), 50,968,725 byte, `sha256:7187aa5414823461b77bc68239687b3a9d0f5388b4b86be105a1aeb852e9eb65`. Browserartefakt [16857719706](https://github.com/Northsw-spec/Sim/actions/runs/49497165197/artifacts/16857719706), `sha256:b2be20f1086c35d8d6b922102847d938b55f83f902bb225f9e54b1d7806efda2`.

### Same-state-signal och verkliga förändringar

Native-steg [34 i run 49497165155](https://github.com/Northsw-spec/Sim/actions/runs/49497165155) godkände `tests/ospf_carrier_acceptance.py` mot den riktiga återställda produktmotorn. Probe-koden förmedlar signalprov och observationsmarkörer; IPv4-route-implementationen är den kompilerade `libINET.so`.

- Råresultatet säger `wholeSignalIpv4Idempotence: VERIFIED`, `productIpv4ConnectedRouteIdempotence: VERIFIED` och `productIpv4ConfiguratorIdempotence: VERIFIED`. OSPF-assertioner och oberoende replay passerade.
- Samma-state-signaler skapade ingen onödig connected-route `+R/-R`-omsättning; `*I`-raderna är interfaceobservationer, opåverkade connected-route-removals 0 och multicast add/remove 0/0.
- Tvåportsprovet prövade carrier DOWN/UP, separat administrativ DOWN/UP, administrativ UP utan carrier, `/32`-hostmask, prefix-/nätmaskbyte, metrikhöjning/återställning, lika-prioritetsval och manuell lika-prefix-rutt. Ruttvalet följde pinnad INET-prioritet och opåverkad route-identitet bestod.
- Femton förfalskade eller inkonsekventa evidence-mutationer avvisades. Native-matrisen passerade 99 fall; tre-router OSPF-återhämtning godkändes.

### Native soak, G5 och gränser

Bounded soak körde 30 batch, 15 live, 10 samtidighetsgrupper/20 native runs och ett 300-simulerat-sekunders långt scenario: 76 run records, 45 replay och 224 trafikassertioner (178 rapporterade som passing), 13,490 positiva paketsampel, 12,944 native events. RSS start/slut var 35,254,272/66,351,104 byte, high-water 66,392,064; 180 resursprov. Slutprovet hade noll workers och native processgrupper; retained run evidence var 617,912 byte. Idle-serie och tracemalloc saknades; detta bevisar varken minnesplatå eller frånvaro av läcka. Rapport-SHA-256 `639753d9b839ab286fd75df7f0cf68b51d96f9e4654b4c61e4fe934f78f99599`; resursprovens SHA-256 `a22fc0797919d49436c47f652c31453e9be0d9fa43889e9f481957a295624039`.

Extended A/B/D **NOT_RUN på denna historiska revision**: PR-jobbet var `skipped`; dispatch av `native-soak.yml` gav 404. Detta utesluter inte den registrerade `pinned-v3-engine.yml`-vägen. Inga ändringar på `main` eller merge gjordes.

G5-SIM och G5-DOC är **PARTIAL** utanför de avgränsade profilerna: hela importkedjans revisions-/beteendeoracle och dokumentationsimportens kompletta adversariella Apply-/lagringsmatris har inte verifierats samlat. Ruleset 29378914 saknar separat obligatoriska native/Linux-checkar och lämnas oförändrat. Releaseattestering är **NOT_RUN** i PR och inväntar en legitim main-körning. Därför är P1 `IN_PROGRESS` och §6.1 `PARTIAL`.

## Avgränsade G5-profiler

Den paketerade importacceptansen använder samma versionsbundna custom-run-assertioner och replay som övriga Sim. Den explicita IPv4-källan ger sex ICMP-svar. Den matchade källan utelämnar en deklarerad statisk rutt och ger noll svar trots sex sändningar. INET:s IPv4-dump kontrolleras för destinationsinterface och installerad respektive utebliven rutt. PingApp och mottagarens ARP-skalär styrker profilen inom dessa observationsgränser. En fullständig paketväg ingår inte i provet.

Portlös XLSX-dokumentation provas via Preview, stängning före godkännande och oförändrad arbetsyta, ny import efter avbrytning, Save/Open och nekad start. Paketerat Chromium provar att stänga den färdiga dokumentationskandidaten, kontrollera att arbetsytans graf och sparade v3-projekt/layout är oförändrade samt att godkännande förblir avstängt när dialogen öppnas igen. Kandidaten måste byggas på nytt efter filrensning och ny inspektion innan Apply. Server- och lagringsproven injicerar fel under publicering samt skriv-, ersättnings- och synkfel i den verkliga projektlagringen. De kontrollerar att föregående projekt går att läsa med identisk layout, proveniens och dokumentrevision samt att parallella Save med samma revision har exakt en vinnare.

CI-resultat, råbevis och separata statusbeslut för G5-SIM och G5-DOC publiceras i [Draft PR #6](https://github.com/Northsw-spec/Sim/pull/6). Avsnitten nedan bevarar historiska observationer på respektive revision. Hela §6.1 är fortsatt **PARTIAL** och P1 är **IN_PROGRESS**.

### Senaste avgränsade G5-bevis

På den senast helt godkända paketerade körningen, SHA
`b68fb016c80be9872a1d4d0e9c917d4004c9e92e`, G5-SIM klarade två uttryckligen
mappade profiler efter Save/Open: en nåbar och en utan den nödvändiga statiska
routen. Varje profil tog in CSV, XLSX och ODS med explicita kolumn-/tabellval,
bevarade källhash och v3-proveniens, kördes på verklig OMNeT++/INET och
oberoende replayades. Fem scalar-/ARP-assertioner per profil verifierade
skickade och mottagna ICMP-ping, förlustgrad och ARP-svar; IPv4-dumpen prövade
även routens närvaro/frånvaro. Detta är **PASS för de två deklarerade
profilerna**, inte ett allmänt bevis för alla importer eller en fullständig
paketvägstidslinje (`packetDeliveryVerifiedByTimeline: false`). Linux-runnen
49403417405 på `9708294` stoppade tidigare i browserflödet innan tabulärimporten
nådde dessa assertioner; korrigerad Save/Open-panelhantering ska köras på ny
exact HEAD.

G5-DOC är fortfarande **PARTIAL**. Det nya paketerade motprovet passerade
avbrytning av en färdig kandidat, oförändrad arbetsyta och ny inspektion före
Apply, men Linux-runnen ovan föll när testet försökte välja ett sparat projekt
från en kollapsad panel. Därför räknas den körningen inte som full Save/Open-
acceptans. Testet öppnar nu panelen enbart när den är dold och kräver att den
blir synlig innan valet. Ny paketerad körning på exakt uppdaterad HEAD krävs.

## Exact-head-revalidering på dokument-HEAD 3ade6702279ca0fcf115335a50170198699dcb31

Produktkoden var oförändrad från c14295fa52bab435e2ab03a288df43ec308c8cce; 3ade670 ändrade endast fas- och soakdokument. Följande kontroller exekverades på exakt dokument-HEAD 3ade670 och passerade:

| Kontroll | Resultat | Bevis |
|---|---|---|
| Static CI: 1 193 tester, scope/source-audit och browser-smoke | **PASS** | [Run 49178155805](https://github.com/Northsw-spec/Sim/actions/runs/49178155805); browserartefakt 16702489989, SHA-256 765b9e28c7887dcf33bb3c8bc51e4ee2ac56935f259a9a9f76064c9b5d7c656d |
| Linux-paketering, paketerad Chromium, pinned-motor och replay | **PASS**; OIDC/Sigstore-attestering **SKIPPED** | [Run 49178155812](https://github.com/Northsw-spec/Sim/actions/runs/49178155812); paket 16702844319, SHA-256 58bfc19f4ffd440d4ba05fa9f6484b74791ff5935caa57a2f1ee3d4d62a503df; motor-/browserbevis 16702373426, SHA-256 470b00ba08170d5875903ea83918eb89ae78df545b4897356b0b60e86f8ea5a4 |
| Pinned OMNeT++/INET v3-matris och bounded soak | **PASS**, 39/39 steg och 17/17 rapporterade suite-resultat | [Run 49178155803](https://github.com/Northsw-spec/Sim/actions/runs/49178155803); råarkiv 16703367002, SHA-256 54f2d76f8fd26a6c35cd95df52048cd3f2a42accd576de572342eb16597590ef, 37 881 652 byte |
| Manuellt Extended A/B/D och native-matris | **PASS** på exakt 3ade670; båda workflow-jobben lyckades | [workflow_dispatch 49179214685](https://github.com/Northsw-spec/Sim/actions/runs/49179214685); A/B/D-arkiv 16705312096, SHA-256 97cc1d1c744f218aa118f635f2a05b408dc5729a27a49cf981acd842cd81fe94, 28 880 434 byte; native råarkiv 16704190477, SHA-256 12197e126fee83873a29d433ff363a11a1a74df36bef7189a8a9ed3518760cab, 37 878 469 byte |

Det PR-utlösta Extended-steget i run 49178155803 var **SKIPPED** eftersom det är manuellt; det räknas inte som godkänt. Workflow-dispatchen 49179214685 körde Extended och native-jobben på samma SHA, båda **PASS**. Linux-paketet körde verklig Chromium/motor/replay, men den importerade CSV/XLSX/ODS-runnen hade ENGINE_TESTED, expectationCount 0 och assertions 0; detta räcker inte för G5-SIM-beteendeacceptans.

Alla tre A/B/D-rapporter anger commitSha exakt 3ade6702279ca0fcf115335a50170198699dcb31, sourceTreeClean: true, OMNeT++ 6.4.0, INET 4.7.0 och inventariematchad libINET.so med SHA-256 f8f85c034f92573bb11b16035348009459ab866030cc021c975a589ed5da31a7. Alla tre evidence-hashes.sha256-manifest kontrollerades utan mismatch.

| Profil | Verifierat arbete | Väggtid | App-RSS start → peak → slut | Idle och slutläge |
|---|---|---:|---|---|
| A — extended | 120 batch, 60 live, 30 samtidighetsgrupper / 60 native runs, 600 simulerade sekunder / 16 816 händelser; 251 run-ID:n, 162 replayade, 749 trafikassertions / 609 godkända | 1 969,693 s | 37,10 → 177,92 → 169,83 MiB | 62,117 s; 178,14 → 178,12 MiB; 4 FD, 0 workers/native-processer/processgrupper; två recoveryposter; 137 011 059 byte evidence peak, 614 777 byte slutligen |
| B — matchad cleanup | 30 batch; samtliga 30 replayade och raderade via produkt-API; noll kvarvarande historik och körningsevidens | 265,060 s | 36,79 → 71,37 → 71,35 MiB | 60,210 s; 5 FD, 0 workers/native-processer/processgrupper, historik och evidens 0 |
| D — ny process/recovery | 30 batch, 15 live, 10 grupper / 20 native runs, 300 simulerade sekunder / 8 388 händelser; 76 run-ID:n, 45 replayade, 224 trafikassertions / 175 godkända | 570,608 s | 36,81 → 102,62 → 99,03 MiB | 60,828 s; 4 FD, 0 workers/native-processer/processgrupper; föregående journal INTERRUPTED, ny native-run CUSTOM_ASSERTIONS_PASSED |

SHA-256 för rapport / resurs-CSV i A/B/D-artefakten:

| Profil | Rapport | Resurs-CSV |
|---|---|---|
| A | 6e2b6ce10af17b8a2cc588cbab3f8e3c34069c8dda546f3073d46a70f5ce4075 | 772792f0ec9ca592c09269bdf6c3ad615f5fe6736bfc1f6851aaf843c0031163 |
| B | 7b84dfaa83968767c14629c9678750c075990cf85e7557aab170e13cf3e3bc14 | 9488232222808843d12d3a37875455d8abba06e602a71ab23518b9fe8689a52a |
| D | 3a70929ec084e1ff5a57695c354806a08417497ca779bf7c713374b12900cb06 | b0f88ab8553507e60261c396322f104c98b279ad4626e199d1198755fcb7517f |

**Minnesbedömning:** A-processens RSS ökade från 38 903 808 byte till 186 593 280 peak och 178 114 560 vid slutet; 62,117 sekunders idle gav en liten nedgång. B rensade produktens historik/evidens till noll, men RSS låg kvar på 74 813 440 byte jämfört med 38 584 320 vid start. D slutade på 103 890 944 byte mot 38 604 800 vid start. Tracemalloc-delta var A +5 309 852, B +3 335 047 och D +3 668 142 byte; detta täcker inte native-allokeringar eller fragmentering. RSS-tillväxt är observerad, men dessa korta jämförande prov bevisar varken en Sim-läcka eller läckagefrihet och visar inte en långtidsplatå.

A:s disconnect-after-stop-prov bevarade journal och hashad observation; slutliga soakresultat lämnade noll workers och native-processer. Det ursprungliga BrokenPipe-fyndet i [run 49158129345](https://github.com/Northsw-spec/Sim/actions/runs/49158129345) var förväntad klientfrånkoppling plus ett sekundärt produktfel där handlern försökte skriva ett felsvar efter bruten anslutning. sim/app.py fångar nu endast konkreta transportfrånkopplingar; disk- och applikationsfel behåller normal felhantering. Riktade tester täcker avbrott före, under och efter svarsskrivning.

Denna dokumentuppdatering lägger till mätningarna för 3ade670; ändringarna här påverkar inte Sim-produktkod. Efter denna commit måste Static, Linux, pinned native och manuellt Extended A/B/D åter köras på den nya exakta PR-headen. Live PR Checks och den uppdaterade PR-beskrivningen ska ange dessa nya resultat. Full §6.1 är **PARTIAL**, G5-DOC och G5-SIM är separat **PARTIAL**, och P1 förblir **IN_PROGRESS**.

**Aktiv ändring:** [Draft PR #6](https://github.com/Northsw-spec/Sim/pull/6), `feature/p1-integrated-acceptance` → `main`. Basen är `15f470e85670546fb59a8fb57d0e173a073410f1`. P1 är fortfarande `IN_PROGRESS`; denna rapport är avgränsad till verkligt verifierade produktflöden och kvarvarande hinder. Aktuell head och kontroller finns i [PR Checks](https://github.com/Northsw-spec/Sim/pull/6/checks).

## Aktuell slutgranskning – produktkod-head `c14295fa52bab435e2ab03a288df43ec308c8cce`

Vid kodgranskningen var Draft PR #6 öppen, omergad och på `feature/p1-integrated-acceptance`. Produktkodens slutliga ändringar i denna uppgift är `c14295fa52bab435e2ab03a288df43ec308c8cce`; dokumentationen uppdateras separat i samma PR. Exakt-head-körningarna för produktkoden nedan passerade. Dokumentändringarnas egen PR-head och dess exakta kontroller finns i PR-beskrivningen och live Checks; sektionen här behåller produktkodens reproducerbara soakmätningar.

| Kontroll | Resultat på `c14295f` | Bevis |
|---|---|---|
| Static CI: 1 193 Python-tester, scope/source-kontrakt och browser-smoke | **PASS** | [Run 49174309120](https://github.com/Northsw-spec/Sim/actions/runs/49174309120); browserartefakt 16700708669, SHA-256 `18766a6f20e9506708bb2c9aefe2e443b4ef0c978786f36e0766244f6b7ebadd` |
| Linux-paketering, paketerad Chromium, pinned-motor och replay | **PASS**; OIDC/Sigstore-attestering **SKIPPED** | [Run 49174309252](https://github.com/Northsw-spec/Sim/actions/runs/49174309252); Linux-arkiv 16701935193, SHA-256 `4126accafb004ded831c3accab851452149c552cfb528a21a5a0b0b4d896b3d4`; motor-/browserbevis 16701915400, SHA-256 `31c9d5f6e7551c681604947793b3ea37dd78ba2904a192f74d8397c48e648858` |
| Pinned OMNeT++/INET-matris och bounded soak | **PASS**, 39/39 workflow-steg och 17/17 rapporterade suite-resultat PASS | [Run 49174309135](https://github.com/Northsw-spec/Sim/actions/runs/49174309135); råbevis 16701663373, SHA-256 `9ae984399582295810eca042a619a3f292ddb46a68f2417dd0990b44c9fa2239`, 37 865 963 byte |
| Extended A/B/D, cleanup och ny-process-recovery | **PASS**, båda jobben på exakt `c14295f` | [Run 49174317510](https://github.com/Northsw-spec/Sim/actions/runs/49174317510); A/B/D-artefakt 16702508472, SHA-256 `03fe56facfc4815c2a3748f2751ad32eac851710baa897937bf91a164acac6bb`, 28 862 305 byte; native-råbevis 16701389555, SHA-256 `0d2bb4f2e8acf50abe1beea456d7bd512a5b9c997afe5afc3bb40af95ff3fb0c`, 37 912 080 byte |

Alla tre A/B/D-rapporter anger `commitSha` exakt `c14295fa52bab435e2ab03a288df43ec308c8cce`, `sourceTreeClean: true`, OMNeT++ 6.4.0, INET 4.7.0 samt `libINET.so` SHA-256 `f8f85c034f92573bb11b16035348009459ab866030cc021c975a589ed5da31a7`. De tre `evidence-hashes.sha256`-manifesten kontrollerades mot samtliga rapport- och CSV-filer utan mismatch.

| Profil | Verifierat arbete | Väggtid | App-RSS start → peak → slut | Idle / slutläge |
|---|---|---:|---|---|
| A — `extended` | 120 batch, 60 live, 30 grupper / 60 native runs, 600 simulerade sekunder / 16 816 händelser; 251 unika run-ID:n, 162 replayade, 749 trafikassertioner (608 godkända) | 1 183,682 s | 37,26 → 177,75 → 169,68 MiB | 61,279 s; RSS 169,70 → 169,68 MiB; lutning −3 106 B/min; 4 FD, 0 workers/processgrupper, 2 avsiktliga recoveryposter |
| B — matchad cleanup | 30 batch; 30/30 replay före autentiserad delete-API; slutlig historik 0 och körningsevidens 0 | 189,060 s | 36,79 → 65,52 → 65,50 MiB | 60,133 s; RSS 64,25 → 65,50 MiB; 5 FD, 0 workers/processgrupper, 0 historik/evidens |
| D — ny process/recovery (`ci`) | 30 batch, 15 live, 10 grupper / 20 native runs, 300 simulerade sekunder / 8 388 händelser; 76 unika run-ID:n, 45 replayade, 224 trafikassertioner (175 godkända) | 374,998 s | 36,63 → 100,23 → 96,19 MiB | 60,461 s; RSS 96,21 → 96,19 MiB; lutning −3 002 B/min; 4 FD, 0 workers/processgrupper, 2 recoveryposter |

SHA-256 för `soak-report.json` / `resource-samples.csv`:

| Profil | `soak-report.json` | `resource-samples.csv` |
|---|---|---|
| A — extended | `574effa0b2c6c77109416c5c88f31d3f65272bc099f5acb8dca1142cb01ee8be` | `79e23c3e4a064f364c80532e1a72e79b7d1f457e54b43db4c92f5a0ce018b15f` |
| B — cleanup | `6c1f425d50683351b7ba109425e5d46aea20790cb9934b7b6cf91b4d33a76e3c` | `33fe6a8d073435ef28b33e18c57ac15a5d64249b587ed35a65bf783697e7a528` |
| D — restart | `5e9a52931fb9b5cc6a2eb772f1b9856d49636463becaaa892f1af311f5dfe674` | `47b92a13b17a1c437844266e64793576058c101f0e655a3edd8f335fd3559648` |

D återtog journalen från avbruten process med status `INTERRUPTED`, reapade den gamla engine-processgruppen och slutförde därefter en ny native-körning med status `CUSTOM_ASSERTIONS_PASSED`. A och D behöll endast de två dokumenterade recoveryposterna och cirka 618 kB körningsevidens efter provet; vid A:s topp var 137 718 807 byte körningsevidens kvarhållen. B-kontrollen raderade alla 30 run-poster och körningsevidens genom produktens API. De negativa fallen omfattade klientfrånkoppling efter stopp, stopp under paus, kvotavslag, trunkerat manifest, dödad motorprocess, paus-timeout, förlorad styrkanal och omstart. Inga aktiva workers, native-processer eller processgrupper återstod i slutproverna.

**Minnesresultat:** A:s RSS låg 132,42 MiB över start efter arbetslasten medan kvarhållen soak-output ökade 139,674 MB; tracemalloc ökade 4,59 MiB. B slutade 28,71 MiB över start trots noll run-historik/evidens; tracemalloc ökade 3,14 MiB. D slutade 59,55 MiB över start medan evidensutdata ökade 42,869 MB; tracemalloc ökade 3,39 MiB. Idlefönstren var cirka 60 sekunder. Mätningen pekar inte ut alla native-allokeringar eller allocatorfragmentering. RSS-tillväxten är observerad; tillgänglig evidens bevisar varken Sim-minnesläcka eller läckagefrihet och visar inte en generell långtidsplatå.

### Arkitektur och transportfynd på produktkod-head

`sim/interface_contracts.py`/`sim/interface_registry.py` håller fysiska och logiska gränssnitt i ett versionsbundet deklarativt kontraktssystem. `sim/compiler.py` dispatchar source-validering genom adapterdeklarationer; den generiska kompilatorn känner inte till WLAN. Sorterad adaptervalidering ger samma felklassificering och EngineIR/NED/INI vid omordning. Isolerad andra logisk familj med annan bindningsform valideras utan ändring av kärnlagren. Index kan återanvändas i olika familjer men dubbletter inom identitetsscope, felaktiga värden, saknad ägare/fakta, resolverfel, registerkonflikter och olika källidentiteter som löser till samma native INET-interface avvisas fail-closed. Native-profilerna täcker Ethernet, PPP, EthernetHub, ad hoc-/infrastruktur-WLAN, OSPF och live; testfamiljen är inte ett produktprotokoll och har ingen native-behörighet.

Native liveinspektionens råbevis innehåller faktiskt observerade PPP/Ethernet-gränssnitt och den installerade IPv4-rutten `192.0.2.0/24 via 10.77.2.2` på `ppp0`; den negativa routingskontrollen visar att en icke-installerad rutt saknas. Oberoende replay godkände 3 assertions med 12 råfiler. Detta native-underlag gäller de avgränsade profilerna, inte en generell WLAN-/OSPF-/vendor-inspektör.

På den historiska `c14295f`-profilen markerade Linux-browserbeviset importerade CSV/XLSX/ODS-runs och migrerade projekt `ENGINE_TESTED`, med `expectationCount: 0`, `assertions: 0` och `packetDeliveryVerifiedByTimeline: false`. Den importerade topologin saknade då beteendeorakel. Detta är ersatt för de två avgränsade G5-SIM-profilerna av de senare fem-assertionsproven på `b68fb01`; det historiska resultatet gäller inte dessa senare profiler.

HTTP BrokenPipe-fyndet i äldre [Run 49158129345](https://github.com/Northsw-spec/Sim/actions/runs/49158129345) var en kombination: `disconnecting_stop` stängde klienten avsiktligt efter accepterat stopp, och serverns bredare I/O-felhantering försökte skriva ett andra felsvar efter transportfelet. `sim/app.py` fångar nu enbart de konkreta socket-frånkopplingsfelen i transportgränsen och låter disk-/applikationsfel gå sin normala väg. Riktade tester täcker avbrott före, under och efter svar; pinned-run 49174309135 innehåller inga `BrokenPipeError`, `ConnectionResetError` eller sekundära handler-tracebackar. Soak-loggarna behåller journal/evidens och avslutar med noll workers/processer.

### Separat G5-bedömning och kvarstående arkitekturgränser

- **G5-DOC — PARTIAL:** explicit dokumentationsimport, proveniens, portlösa dokumentationsrelationer och Save/Open finns i de provade profilerna. Ny importbredd byggdes inte.
- **G5-SIM — historiskt PARTIAL på `c14295f`:** den dåvarande importprofilen saknade semantiskt orakel. Se aktuell avgränsad profilstatus ovan; fem scalar-/ARP-assertioner och routingsdump tillkom senare på `b68fb01`.
- **Interface-blockeraren — VERIFIED inom prövade kontrakt:** deklarativ validering, uniqueness, ownership, ordningsoberoende, native-aliaskontroll och andra testfamiljen passerade source, browser och pinned native på `c14295f`.
- **Full §6.1 — PARTIAL:** adapter-/protokollbredd och kombinationer är inte generellt native-bevisade; dokument-/fysisk-exekveringsgränsen måste fortsätta prövas; G5-SIM saknade beteendeorakel i den äldre profilen; senare avgränsade profiler har scalar-/ARP-orakel men saknar full tidslinjeverifiering. En avgränsad test-only native-probe injicerar och replayar nu en same-state carrier-notifiering genom den verkliga signalkedjan och korrigerade produktbinären; generell same-state-injektion för användarscenarier är inte en produktkapabilitet. RSS observerades växa men läckagestatus är **INCONCLUSIVE**. Inga nya importprofiler eller ValueMaps lades till.

P1 förblir **IN_PROGRESS**. Denna dokumentuppdatering ändrar inte produktkod efter `c14295f`. PR:ens slutliga dokument-HEAD måste ändå ha egna Static/Linux/pinned- och Extended A/B/D-resultat; länkar och körningshashar uppdateras i samma Draft PR #6 efter dessa körningar.

**Historisk full CI-baslinje 2026-12-13:** `500302a9f58ec335a76882e976df3636bb6a5e8a` passerade [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/49040654866) (1 172 regressionstester och Chromium), [Linux-bygge med paketerat Chromium-prov](https://github.com/Northsw-spec/Sim/actions/runs/49040654832) och [riktiga pinned OMNeT++/INET-matrisen](https://github.com/Northsw-spec/Sim/actions/runs/49040654765). Artefakterna bevarades: [browser-smoke](https://github.com/Northsw-spec/Sim/actions/runs/49040654866/artifacts/16644178909) (2 532 194 byte), [Linux-distribution](https://github.com/Northsw-spec/Sim/actions/runs/49040654832/artifacts/16645032103) (241 397 318 byte), [Linux-motor/browser](https://github.com/Northsw-spec/Sim/actions/runs/49040654832/artifacts/16644643347) (873 436 byte) och [pinned native-råbevis](https://github.com/Northsw-spec/Sim/actions/runs/49040654765/artifacts/16645476231) (30 879 718 byte). Basens 97 obligatoriska fall förblir **90 beteendeassertade + 7 konstruktionstestade**; dessutom passerade **två separata beteendeassertade EthernetHub-fall** positivt/negativt via produktens verkliga motor och replay. Retention anges till 2027-01-11 UTC.

## Resultatstatus

> Tabellen nedan är en historisk snapshot från tidigare PR-heads. Den är inte
> aktuell status för NetworkDocument v1/v2-stöd; aktuell produktgräns är v3-only
> enligt saneringsstatusen överst och live-resultat i PR #6.

| Status | Område | Underlag och avgränsning |
|---|---|---|
| **PARTIAL** | Källimport till v3 | Testade explicita mappningar importerar element, länkar och fakta från CSV, XLSX och ODS; hash, blad, rader, celler och användarens exkluderingar bevaras. Importerad graf jämförs med källgrafen. G5-SIM-beteende saknar ännu packet/routing-assertions på den importerade topologin. |
| **PARTIAL** | V3-projekt, persistens och återläsning | Endast `NetworkDocument v3` accepteras. V1/v2-projektmigrering är pensionerad; äldre Save/Open-resultat hör till historiska profiler. Importens källtrohet, projektrevision och semantiskt native-beteende är separata grindar. |
| **VERIFIED** | Lagring, samtidighet och replay | Browserprovet avvisar korrupt projekt utan arbetsyteförlust, provar `503 LOCAL_IO_ERROR` och lyckad omförsökning, kör två samtidigt antagna native-runs med separata journaler och återspelar råbevis separat. Två samtidiga exporter jämför varje arkivmedlems SHA-256 med originalexporten. |
| **VERIFIED** | Process- och återhämtningsgränser | Source CI regressionsprov täcker säkra flertrådade launcher-anrop, arvda resursgränser, processgruppsavbrytning, återtag av avbrutna journaler, rollback vid `fsync`/valideringsfel, begränsningar och autentiserad evidensåtkomst. Produktlaunchers använder inte `preexec_fn`. |
| **VERIFIED** | §6 A–D, för de angivna profilerna | De avgränsade A–D-fallen körs genom v3 → EngineIR → verkliga INET → råbevis/replay. Det obligatoriska pinned-underlaget har 97 fall: **90 beteendeassertade och 7 konstruktionstestade (`ENGINE_TESTED`)**. De senare räknas inte som beteendebevis. |
| **PARTIAL** | Adapterutbyggnad | Registreringar för protokollfakta, beroenden, gate-/media- och kanalvillkor är dataägda; generisk komposition i kärnlagren är arkitekturtestad. **En ny fysisk EthernetHub-enhetsadapter har nu passerat positivt och negativt native med oberoende replay och källgranskade `ethg[]`-gates**, utan specialfall i centrala kompilatorlager. Övrig medie-/enhets- och protokollbredd saknar generell native-verifiering. |
| **PARTIAL** | Importbredd och långvarig användning | Importen är begränsad och explicit mappad; automatisk mappningsförslagstjänst, breda verkliga arbetsböcker och Chrome/Firefox saknas. Extended A/B/D mäts separat per exakt SHA; korta idlefönster ger ingen långtidsplatå. Browsergrinden kör Chromium. |
| **PARTIAL** | Upprepade OSPF-bärvågscykler | Nativeprovet kontrollerar två verkliga länk-ned/upp-cykler och högst en ny `Full`-grannövergång och ruttinstallation per cykel. INET:s ordinarie `setCarrier` skickar endast signal vid tillståndsändring; samma-tillstånds dubbelnotifiering kan inte skapas via den verifierade `ScenarioManager`-API:n. Källpatchens `DOWN_STATE`-vakt testas separat. |
| **BLOCKED** | Allmän vendor-fidelitet | Cisco/Juniper/Fortinet-beteende kan inte härledas från generiska INET-modeller. **Kommersiell distribution/licensiering ingår inte i produktomfattningen och är inte en P1-blockerare.** |
| **BLOCKED** | Ännu obundna protokoll/modeller | IPv6/NDP, BGP, godtyckliga INET-kompositioner och PDF-dokument får inte exekveras via dessa bevis. Okända källfakta bevaras eller avvisas, aldrig konverteras till fungerande topologi genom antaganden. |

## §6.1 – adversariell granskning före import

Den första riktade gränssnittskorrigeringen landade på `6407f9499f5282acd132406da5ab9ac05f0f5189`; den revisionens [Static/browser](https://github.com/Northsw-spec/Sim/actions/runs/49156938275), [Linux](https://github.com/Northsw-spec/Sim/actions/runs/49156938305) och [pinned native/bounded soak](https://github.com/Northsw-spec/Sim/actions/runs/49156938292) passerade då. Senare produktkod utökade prövningen med faktisk adapter-dispatch, registreringsordning, native-interface-aliaser och HTTP-frånkoppling; senaste produktkodhead och testbevis finns i avsnittet [Aktuell slutgranskning](#aktuell-slutgranskning--produktkod-head-c14295fa52bab435e2ab03a288df43ec308c8cce). Hela §6.1 är fortsatt **PARTIAL** och P1 **IN_PROGRESS**.

Tidigare krävde logiska index WLAN-grenar i både graf och exekvering. Nu sammanställer `sim/interface_contracts.py` de versionerade deklarationerna i `sim/interface_registry.py`. Shape anger exakta fält, typer, ägarskopad identitet, NED-gate och kabelbehörighet. Fysiska kontrakt behåller sina modell-, gate-, kanal- och parameterkrav. Logiska kontrakt anger ägare, faktakrav och INET-upplösning. Ad hoc och infrastruktur delar indexschema men kräver olika konfiguration. En okänd fysisk gatebindning kan bevaras för redigering men avvisas inför körning. Ingen dokumentmigration.

På den första gränssnittsrevisionen passerade lokalt 1 185 tester, inklusive dåvarande tester i `tests/test_interface_contracts.py`. Produktkod-head `0a24d3b` hade 1 192 tester; `c14295f` passerade sedan 1 193 tester i [Static CI 49174309120](https://github.com/Northsw-spec/Sim/actions/runs/49174309120). Testfamiljen med pool/slot registreras endast i testet; den kompilerade PPP-topologins NED förblir identisk. Fel typer, extrafält, dubbletter, alias, fel ägare, fel faktaversion, otillåten kabel och registerkonflikter avvisas av riktade tester. Testfamiljen har ingen native-behörighet i produkten. Native-proven omfattar Ethernet/PPP, hubb, båda WLAN-profiler, OSPF och live. De 97 historiska basfallen förblir 90 beteendeprov och 7 konstruktionsprov.

| Gräns | Bedömning och beslut | Motprov och beroende |
|---|---|---|
| v3, layout och lagring | PARTIALLY_VERIFIED, behåll | `sim/projects.py` lagrar ViewLayout separat. Det dåvarande, sedan pensionerade testet för dokumentationsimport sparade och öppnade Router-A och Switch-B utan portar. Historiskt bevis, inte en aktiv testfil. Både batch och live måste avvisa relationen före start. Layoutgeometri provas separat i `tests/documentation_overview_test.mjs`. |
| EngineIR och kablar | PARTIALLY_VERIFIED, behåll | `sim/compiler.py` duplicerade gatefamiljer utanför portregistret. Direktlänkar använder nu registrets media. `tests/test_compiler_layer_boundaries.py` provar motstridiga registreringar och EthernetHub. Gatebaserad uppslagning kan inte särskilja två medier med samma gatenamn. Sådan registrering stoppas. |
| Logiska interface | VERIFIED inom prövade kontrakt | Ny familj kräver registrering och egen modellkontroll. IPv4, association, liveinspektion och trafikstöd kräver separata adapterbevis. |
| Protokoll, motortid och observation | PARTIALLY_VERIFIED, behåll avgränsning | `sim/inet_ospfv2_binding.py` begränsar den verifierade OSPF-kompositionen till Ethernet. På `cc6d772` passerade same-state carrier-signal/replay och den produktintegrerade IPv4 connected-route/configurator-idempotensen i den listade profilen; bred OSPF- och adapterfidelitet är inte verifierad. `sim/live_network.py` profilerar Router/StandardHost med ethg/pppg. En körbar AP får ingen generell inspektionsrätt. |
| Körning, åtkomst och evidens | PARTIALLY_VERIFIED, behåll | `sim/app.py`, `sim/live_control.py` och `tools/verify_evidence.py` avgränsar start, styrning och replay. Testa fel token, tappad kanal, trunkerat manifest och omstart enligt live- och soakproven. Resursgränser utöver dessa laster är öppna. |

**G5-DOC** omfattar explicit dokumentationsimport med källceller och dokumentationsrelationer. **G5-SIM** avser separat den explicit mappade CSV/XLSX/ODS-kedjan i `tests/packaged_browser_acceptance.py`. Den äldre `c14295f`-profilens noll assertions var verkliga på den revisionen; senare bounded profiler verifierade fem scalar-/ARP-assertioner vardera samt IPv4-routingsdump och oberoende replay på `b68fb01` (se avsnittet ovan). `packetDeliveryVerifiedByTimeline: false` förblir en begränsning: testet gör inte anspråk på full paketvägstidslinje eller generell importacceptans. Aktuella exact-head-resultat anges i PR #6.

## Native soak och stabilitet

Extended A/B/D **PASS** på `827d7020935bd794549032834a292bc0ba938540` ([körning](https://github.com/Northsw-spec/Sim/actions/runs/49138879814), [rådata](https://github.com/Northsw-spec/Sim/actions/runs/49138879814/artifacts/16688437412)). A körde 120 batch, 60 live och 30 par. B raderade 30 av 30 efter replay. D upprepade CI-profilen i ny process. RSS ökade i A från 37,15 till 169,83 MiB och i B från 36,59 till 65,15 MiB trots tom historik. Ingen bevisad läcka eller långtidsplatå. Resultaten gäller enbart angiven revision.

`tests/native_soak_acceptance.py` kör genom appens riktiga körnings-API och återställd OMNeT++ 6.4.0 / INET 4.7.0. Det är ett acceptansprov av bounded varaktighet, inte ett påstående om obegränsad stabilitet eller generellt minnesläckage.

Den obligatoriska `ci`-profilen är inkopplad i pinned native-jobbet efter live engine-acceptansen. Den kör 30 batchruns, 15 pausade/live-sessioner, 10 samtidighetsgrupper med två riktiga native-runs per grupp och ett trafikscenario på 300 simulerade sekunder. Ett manuellt `workflow_dispatch`-jobb kör den utökade profilen: 120 batchruns, 60 live-sessioner, 30 två-runsgrupper och 600 simulerade sekunder, följt av 60 sekunders idle-mätning. Exakt HEAD, utökad rapport, replayresultat, artefaktlänk och SHA-256-värden redovisas i Draft PR #6; bevis från en annan commit uppfyller inte denna grind.

Den lokala pinned soak-körningen på produktkod-head `ca518fcd8a652e94e998b02fc482a98d8b0d8d04` passerade på verklig OMNeT++ 6.4.0 / INET 4.7.0. Den klockade 276,307 s totalt (batch 110,411 s; live 61,837 s; samtidighet 53,288 s), nådde 300,000 simulerade sekunder över 8 388 nativehändelser i långscenariot och replayade 45 lyckade körningar. Samtliga 76 run-ID:n var unika. Detta är en historisk baslinje, inte bevis för aktuell PR-head. Den källbundna rapporten var `/tmp/sim-native-soak-ca518fc/soak-report.json`; den aktiva PR-beskrivningen länkar aktuell exact-head-evidens och bevarade råbevis.

Samplingen varannan sekund noterade 214 resursprov. Appens RSS steg från 25 358 336 till 49 381 376 byte och toppade på 53 473 280 byte; processens high-water RSS var 53 968 896 byte. Öppna appfildeskriptorer började på 5, toppade på 10 och slutade på 4. Native processgrupper/processer och aktiva körningar var noll vid slutprov. Evidens-/utdataträdet växte med 41 939 469 byte, vilket omfattar avsiktligt kvarhållna körningsbevis och byggda extensions. Rapporten sparar kompletta tidsserier och anger inga godtyckliga minnesgränser. Den observerade RSS-ökningen betyder att denna korta historiska soak **inte bevisar minnesplatå eller utesluter läckage**. Extended-rapporten mäter dessutom faser och tiokörningsfönster, smaps, GC och tracemalloc, testharnessens rapportobjekt och en 60-sekunders idle-lutning. Den matchade cleanup-kontrollen använder autentiserad produktborttagning efter oberoende replay och den upprepade-process-kontrollen körs i en separat applikationsprocess. Mätvärdena skiljer kvarhållen historik och testharness-tillväxt; de är deskriptiva och bevisar inte i sig vare sig läckage eller läckagefrihet.

Negativ-/återhämtningsfallen provar aktiv och pausad stop, klientavbrott efter accepterad stop, kvotavvisning utan publicering av native-manifest, trunkerat manifest med avvisning och återställning, dödad motorkärnprocess, timeout, förlorad live-styrkanal samt avbruten app och återstart. Återstarten redovisar föregående run som `INTERRUPTED` och kräver en efterföljande lyckad native-körning; processgrupparensning kontrolleras för run-ägda resurser. Alla framgångsrika runs går genom oberoende replaykontroll; inspektions- och felraderna finns i rapporten separat från lyckade körningar.

Profiler, definitioner för mätvärden och tolkningsgränser dokumenteras i [tests/NATIVE_SOAK.md](../tests/NATIVE_SOAK.md). Exakt slutlig CI-head, workflow-run-länkar, rårapport, sample-CSV och bevarade native-artefakter redovisas i Draft PR #6 när jobben avslutats.

Resultat för den här revisionen är giltiga först när de relevanta jobben har exekverat och passerat på PR:ns exakta aktuella head. PR:ns checkar är auktoritativa; saknat, hoppat över eller rött relevant jobb är `BLOCKED`. Pinned-jobbets artefakt `v3-pinned-raw-evidence` bevarar råa `.sca`, `.vec`, `.vci`, `.rt`, `.elog`, körloggar, manifest och rapporter. Linux-jobbet sparar dessutom paketerat Chromium-bevis. Varje native-manifest innehåller källrevision, seed, motoridentitet, råfils-SHA-256 och replaystatus.

## §6 – varierade arkitekturprov

| Prov | Verklig produktkomposition och orakel | Resultatgräns |
|---|---|---|
| **A. Ethernet, IPv4, statiska rutter** | `tools/run_v3_ipv4_integration.py`: två- och tre-routertopologier, tre-interface-router, korrekt väg, saknad route, irrelevant ändring, reparation, fel next-hop och fel egress. Native PingApp-utdata jämförs med installerade ruttabeller; käll- och bevisidentitet replayas. |
| **B. VLAN, bryggning, RSTP** | `tools/run_v3_vlan_integration.py`: TCP-data över två switchar och negativ fel-taggsvariant med riktiga drop-räknare. `tools/run_v3_stp_integration.py`: tre-switch-ring och produktens kompilerade observer bekräftar tre noder, minst en discarding-port, två forwarding-länkar och sammanhängande loopfritt träd. |
| **C. OSPF och fysiskt fel** | `tests/three_router_ospf_acceptance.py`: tre routrar, faktiska OSPF-grannövergångar, R1:s `.rt`, ICMP före/under/efter avbrott och en extra andra ned/upp-cykel. Logg och ruttfilens SHA-256 måste stämma med det oberoende replay-manifestet. Upstreamhash och ostödd broadcast-profil avvisas före motorkörning. |
| **D. Breddprobe** | `tools/run_v3_wireless_integration.py` verifierar WLAN-när/avlägsen ICMP-fall. `tools/run_v3_multiapp_integration.py`, DHCP-, TCP-, UDP- och blandad native-svit kombinerar routing, applikationer och negativa kontroller. WLAN-resultatet gäller den angivna ad-hoc-profilen, inte AP-association eller generell Wi-Fi-fidelitet. |
| **Fail-closed-kontroll** | Oregistrerad namespaced media bevaras i dokumentet men stoppas som `NOT_SEMANTICALLY_BOUND`; okända fakta blir inte körbara. Medvetet obundna vendor-profiler och OSPF-sammansättningar får namngivna blockerare. |

Matrisens omfattning är de explicit listade profilerna, inte alla INET-moduler eller alla möjliga interoperabiliteter. `capabilities/engine-proof-coverage-v1.json` och `tools/audit_engine_coverage.py` håller den obligatoriska matrisen åtskild från tio referenskatalogfall och de separata OSPF-transitfallen. Historisk bas: 97 fall, varav sju konstruktionstester (`ENGINE_TESTED`) och 90 beteendefall. Infrastruktur-WLAN-tillägget nedan utökade kontraktet till 99 fall; de sju konstruktionsfallen är fortfarande inte beteendebevis.

## Infrastruktur-WLAN

Protokollregistret binder `network.wlan.infrastructure@1` till en station och en accesspunkt med varsitt explicit WLAN-index, unicast-MAC, band, kanalindex och gemensamt SSID. Stationen och AP:n har fixerade, författade positioner och använder en explicit `Ieee80211ScalarRadioMedium`. AP:n har dessutom en deklarerad Ethernetport och länk. IPv4-adresser och ICMP binds av befintliga adapterkontrakt. Modellen får ingen radiokabel och associationen bestäms under körningen.

Källgranskningen för pinnad INET 4.7.0 omfattar `inet/node/inet/WirelessHost.ned`, `inet/node/wireless/AccessPoint.ned` och `inet/linklayer/ieee80211/Ieee80211Interface.ned`. `Ieee80211AgentSta.cc` hanterar scanning, autentisering och association, medan `Ieee80211Primitives.msg` definierar bekräftelsekoderna i native-vektorn. INET:s IPv4-konfigurator delar in länkar efter SSID före körning. Det avgränsade profilkontraktet kräver därför ett gemensamt SSID, och negativkontrollen ändrar bara stationens kanalindex. Profilen täcker ett öppet, stationärt BSS i 2,4 GHz med en AP och en station. Flera BSS, roaming, WPA och rörlighet ingår inte.

`v3-wlan-infrastructure-evidence` tillför två obligatoriska beteendefall utöver basmatrisens 90 beteendefall och 7 konstruktionsfall. Provet kräver ICMP-svar samt INET:s vektor för godkänd scanning, autentisering och association på samma kanal. På skilda kanaler krävs skickade ping, noll svar, noll godkända bekräftelser och avvisade scanningbekräftelser. Råvektorer, skalärer, källfiler, manifest och filhashar bevaras i den pinnade körningens artefakt för replay. I den lokala rena körningen på `43cb842d1cbef1782109f7c917da28e3e298c14d` accepterade INET scanning, autentisering och association i turordning. Associationen bekräftades vid 0,42239250705 s och det kom nio svar på nio ping. Vid skilda kanaler kom noll svar på nio ping och 63 scanningbekräftelser avvisades. Båda råmanifesten passerade separat replay. Slutresultatet för PR:n följer [aktuella checks](https://github.com/Northsw-spec/Sim/pull/6/checks).

## Import, proveniens och återhämtning

Browserprovet i [tests/packaged_browser_acceptance.py](../tests/packaged_browser_acceptance.py) använder den paketerade applikationen i Chromium. Tre inlästa filer ger ett v3-dokument: CSV för element, XLSX för relationer och ODS för fakta. Provet sparar indatafilerna, inspektionstid och SHA-256 i `source-sha256.json`; importkvittona innehåller dokument-ID, källfil, källhash, blad, rad/cell, objektidentitet och explicit beslut. En separat `Notes`-flik och okänd kolumn kräver `EXCLUDED_BY_USER`. Den semantiska jämförelsen ignorerar endast importens provenance-fält och kräver oförändrade element, relationer, fakta, simuleringsparametrar och INET-inställningar. Layout skapas och sparas separat.

Source-only Chromium-smoken i Static CI driver även den dokumenterade XLSX-profilen. Dess 16 rapportomslagsblad och okända kolumner visas var för sig i förhandsgranskning och full import. Kandidatknappen förblir spärrad tills varje post uttryckligen exkluderats; kvittot anger besluten, medan originalarbetsboken och dess hash bevaras.

Historisk G5-profil (formatstöd sedan pensionerat): ett äldre testflöde läste
v1/v2-projekt och migrerade dem till v3. Det beskriver inte aktuell produkt-
funktion och migreringsvägen är borttagen. Nuvarande projekt, import, Save/Open
och körning använder endast `NetworkDocument v3`. Godkänd tabellimport kräver
fortsatt uttrycklig källmappning; dokumentationsrelationer skapar inte kablar.
Native-paketbeteende och oberoende replay redovisas separat från importens
källtrohet.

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

Det separata OSPF-provet bevarar varje körnings ursprungliga logg, `.rt`, scalars/vectors, manifest, seed, tidsstämplar och SHA-256. Det andra ned/upp-förloppet kräver två återetableringar av grannskapet och exakt sekvens av installera/ta bort/installera/ta bort/installera rutt. Fysisk återställning är därmed verifierad i den avgränsade profilen. Produkten exponerar ingen generisk användar-API för att tvinga fram en identisk `F_CARRIER=true`-signal; INET:s `setCarrier` undertrycker same-state-notifieringar och `ScenarioManager` avvisar same-state-återanslutning. Det separata tvåcykelprovet bevisar två verkliga återhämtningsförlopp. `tests/ospf_carrier_acceptance.py` använder i stället en avgränsad test-only probe som levererar same-state-signalen till riktig INET, verifierar hela signalmottagarkedjan och replayar råbevis. Den produktintegrerade route/configurator-idempotensen passerade på `cc6d7720c14a6e908b722f5133eb1a75d0ace0cf` enligt avsnittet ovan. Källpatchens `DOWN_STATE`-vakt är regressionstestad.

**Fastställt användningsomfång 2026-12-13:** Sim utvecklas som en **gratis, icke-kommersiell** produkt. Kommersiell licensiering, kommersiell användning och kommersiell distribution ligger utanför den beslutade produktplanen och **är inte P1-exitvillkor**. INET:s LGPLv3-notiser, motsvarande källträd och OMNeT++ Academic Public License 1.1 ska fortfarande följas; vid eventuell vidarespridning får relevanta skyldigheter kring modifierade bibliotek, källkod och användarens rättigheter att ersätta/relänka dessa inte ignoreras. Den nuvarande strikt hashpinnade INET-installationen saknar en allmän slutanvändarväg för extern ersättning; detta redovisas som ett känt paketeringsförhållande, inte som en beställd P1-funktion eller kommersiell blockerare. Framtida uppgraderingar av den pinnade motorn ska fortsatt återskapa och verifiera patch, verkligt laddad `libINET.so`, hashmanifest och paketerade segment.

## OSPF: levererad same-state carrier-signal och IPv4-idempotens

På exakt produktkodrevision `cc6d7720c14a6e908b722f5133eb1a75d0ace0cf` passerade native-steg 32, 34 och 39 i [pinned v3 engine run 49490305863](https://github.com/Northsw-spec/Sim/actions/runs/49490305863). Steg 34 körde `tests/ospf_carrier_acceptance.py` mot den återställda och verifierade INET 4.7.0-`libINET.so` med SHA-256 `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`, och därefter oberoende replay. Probe-biblioteket förmedlade endast signalprov och observationsmarkörer; route- och configurator-implementationen var produktens kompilerade `libINET.so`.

Råresultatet gav `ospfAssertions: PASS`, `wholeSignalIpv4Idempotence: VERIFIED`, `productIpv4ConnectedRouteIdempotence: VERIFIED` och `productIpv4ConfiguratorIdempotence: VERIFIED`. Same-state-injektionen skapade ingen onödig `+R/-R`-omsättning av oförändrade connected routes. Kvarvarande `*I`-rader är interfaceobservationer; opåverkade connected-route-removals var 0 och same-state multicast add/remove 0/0. Tvåportsprovet prövade carrier, separat administrativ status, /32, prefix/nätmask, metrik, tie-priority och manuell lika-prefix-rutt. Femton manipulerade evidence-varianter avvisades. Trefaldig OSPF-grannskaps-/rutt-/paketåterhämtning passerade separat i steg 32.

Detta verifierar de specificerade topologierna och inte generell OSPF-komposition, vendor-beteende eller full §6.1. Äldre rader nedan som anger route-churn och status PARTIAL avser den tidigare, oförändrade produktbinären före integreringen; de gäller inte den korrigerade produktmotorn på `cc6d7720c14a6e908b722f5133eb1a75d0ace0cf`.

## §6.1 – visionstäckning och nästa grind

| Visionens del | Status | Kod-/bevisgrund och nästa falsifierande prov |
|---|---|---|
| Kanonisk identitet, layout, projekt, persistens | **PARTIAL** | Nuvarande produktflöde accepterar endast `NetworkDocument v3`; v1/v2-inläsning och automatisk migration är pensionerade. Atomiskt projektlager och Save/Open har separata regressionsprov. Äldre avsnitt om formatmigration är historik, inte aktuellt stöd. |
| Interface, gates, kapsling och fysiska medier | **PARTIAL** | Kapslad NED-komposition, explicit Ethernet/PPP och den nya källgranskade EthernetHub-`ethg[]`-enhetsadaptern är positivt/negativt verifierade i avgränsade nativefall. Okänt medium bevaras men stoppas; utöka resterande medietyper separat. |
| L2, L3, routing och protokoll/applikationskomposition | **PARTIAL** | A–D och 97-fallsmatrisen påvisar varierad verklig trafik och fel. IPv6/NDP, BGP, bred OSPF, allmän AP/WLAN och andra kombinationer återstår. |
| Adapter-/kompilatorgräns | **PARTIAL** | Protokollkontraktets beroende-DAG och ordningsoberoende registrering testas; kärnlagren importerar inte konkreta adaptrar. Ny EthernetHub-enhetsadapter använder det deklarativa fysiska registret utan central kompilatorändring. Nästa nya protokoll/mediafamilj kräver fortsatt positiv och negativ native-verifiering. |
| UI, import, autentisering, Save/Open, inspektör och evidens | **PARTIAL** | Browser E2E provar befintliga profiler via autentiserade API:er och paketerad Chromium. Den importerade topologins native-körning har inget semantiskt paketleveransorakel; Chrome/Firefox och generell auto-mappning är inte verifierade. |
| Körning, avbrott, resurser, journal, replay | **VERIFIED för run/stop/restart och specificerade gränser** | Riktig motorprocess, processgrupp, bounded CPU/minne/filutdata, råbevis och replay. Live pause/step och inspektion av händelsegränsen följer provet för Cmdenv-bryggan nedan. |
| Scenarier, felinjektion och skalning | **PARTIAL** | Bounded-soakens äldre lokala körning på `ca518fcd8a652e94e998b02fc482a98d8b0d8d04` hade 30 batchruns, 15 livepass, 10 två-runsgrupper och 300 simulerade sekunder. Extended A/B/D körs separat och är commitbunden enligt aktuell rapport. Inget 500-run-garantipåstående görs; observerad värdsskalning är en mätpunkt. |
| Vendor-fidelitet och uppgradering | **PARTIAL/BLOCKED för bred vendor-fidelitet** | Generisk INET får inte påstå Cisco-/Juniper-/Fortinet-beteende. Kommersiell licensiering/distribution är uttryckligen exkluderad ur produktmålet. Komponenternas icke-kommersiella villkor bevaras; detta är inte en P1-utvecklingsgrind. |

### P1-exitbedömning

På produktkodrevision `cc6d7720c14a6e908b722f5133eb1a75d0ace0cf` är IPv4 route/configurator-idempotens verifierad inom de testade native-profilerna och det paketerade biblioteket; same-state, riktiga carrier-/admin-/netmask-/metrikförändringar, OSPF-återhämtning och oberoende replay passerade. Static, Linuxpaketering och pinned-native passerade på denna kodrevision. Den bounded native soakprofilen passerade men visar RSS-tillväxt och saknar idle-/tracemalloc-serie; den bevisar inte minnesplatå eller frånvaro av läcka. Extended A/B/D är NOT_RUN eftersom workflow-dispatchen gav 404 från default-branchen. G5-DOC och full G5-SIM-importacceptans, bred adapter-/protokollfidelitet, ruleset-enforcement och main-releaseattestering återstår. **Kommersiell licensiering/distribution är inte en P1-blockerare eftersom produkten är gratis och icke-kommersiell.** P1 förblir `IN_PROGRESS` och §6.1 `PARTIAL`; ingen automatisk fasövergång eller merge.

## Interaktiv motorstyrning

I produktens enda UI på `/` startar **Starta interaktivt** ett kanoniskt v3-dokument och pausar efter initiering före första händelsen. Den vanliga batchknappen använder fortsatt OMNeT++:s ordinarie sekventiella schemaläggare. För interaktiv körning väljer produktens runner den versionsbundna `SimLiveScheduler`. I den pinnade källan hämtar `src/cmdenv/cmdenv.cc` en händelse via `cSimulation::takeNextEvent()` och kör den med `executeEvent()`. Bryggan använder `cSequentialScheduler` för kön och läser `getEventNumber()`, `getSimTime()` och nästa möjliga meddelandes destinationsmodul på motortråden. Steg bekräftas vid nästa händelsegräns, eller när en avslutande händelse leder till att motorn slutför körningen.

HTTP styr bara en namngiven körning via dess privata kanal. Skrivning kräver appens vanliga lokala autentisering och en separat förmåga för körningen. Ett sekvensnummer förhindrar upprepning av gamla kommandon. HTTP kvitterar antagning, och motorn kvitterar utfallet. Befintliga väggklocks-, process- och resursgränser täcker även paus. Den interaktiva körningen är väggklockstaktad för att lämna tid åt kommandon. Blir klienten frånkopplad gäller den vanliga applivscykeln och 180 sekunders motorgräns. Linux behöver byggverktyg första gången bryggan byggs lokalt.

### IPv4 vid paus, kontrakt v1

På motortråden läser schemaläggaren direkt namngivna StandardHost och Router med genererade namn från EngineIR. Profilen omfattar upp till 16 noder och sammanlagt 128 gränssnitt och rutter. Klienten kan bara välja bland observationerna. Saknad tabell, tvetydig källidentitet eller överskriden profil ger UNSUPPORTED. Ogiltiga rådata avvisas. Ingen generell WLAN-, OSPF- eller leverantörsinspektion ingår.

INET 4.7.0 exponerar interfaceTable via IInterfaceTable och ipv4.routingTable via Ipv4RoutingTable. NetworkInterface::getNodeOutputGateId() ger nodens gate vars basnamn och index binds till dokumentets port. Loopback har inget dokumenterat port-ID. Modulväg, gränssnitts-ID, namn, getState(), hasCarrier(), MAC och findProtocolData<Ipv4InterfaceData>() ger OBSERVED. Administrativt önskemål hör till CONFIGURED. Ipv4Route ger destination, prefix, gateway, utgående gränssnitt, källförkortning (C för IFACENETMASK, S/S* för MANUAL) och metrik. Ospecificerad gateway visas som direkt. Inga rutter härleds ur dokumentet.

`native-control.tsv` har en rad per gräns. Efter de åtta köfälten följer `v1:runId:dokument-SHA256` och en nyttolast på högst 30 000 ASCII-byte. N anger modul, typ och antal I- och R-poster. I anger gränssnitt, R anger installerad rutt. Hela raden begränsas till 32 KiB. Schemaläggaren skriver journalen före atomiskt namnbyte. HTTP jämför raden med journalslutet och visar bara noder vid kvitterad paus. Under väntan och efter återupptagning är tidigare data STALE. Förseglad evidens kräver avslutad körning. Replay återskapar profilen från arkiverat dokument, kontrollerar startkommando, laddat bibliotek, råfilshashar, övergångar, tider och identiteter och räknar om SHA-256 för varje observerad rad utan LF och för dess avkodade noddata. Avbrott ger inget godkänt slutbevis.

Lokalt på `87f1808a302bac40b965d6d3ebfe6e38dcc73b08` observerades 192.0.2.0/24 via 10.77.2.2 på ppp0, källa S och metrik 0. I kontrollen saknades rutten. Händelse 1 vid 0,5 s tog ned Ethernet-bärvågen och tog bort 10.77.1.0/24 på routern. Värdens konfigurerade statiska rutt försvann också ur INET. Saknad IPv4-tabell gav UNSUPPORTED. HTTP-provet och paketerad Chromium 156 med nodbyte, steg, export och replay passerade. Dessa separata prov förändrar inte basens 90 beteendefall och 7 konstruktionsfall. Rådata finns i CI-artefaktens `v3-live-control-evidence/` med `live-report.json`, respektive körnings journal och manifest.

CI kör ett separat riktigt HTTP-prov för paus, steg, inspektion, återupptagning, stopp och kanalförlust. Bevisen ligger utanför den befintliga matrisen. Linux-jobbet övar samma produktkontroller i paketerad Chromium. Se [aktuella checks](https://github.com/Northsw-spec/Sim/pull/6/checks) för utfallet på PR-head.

Den lokala körningen på `eef8e11e122260473d22b65dbd0b99aef2bbb88b` verifierade steg 0 → 1 vid 1 s, paus på 9 händelser och slutförande på 58 händelser vid 6 s. Det ursprungliga PingApp-provet gav fyra av fyra ICMP-svar. Stopp och förlust av kanal provades med riktiga motorprocesser. Linuxpaketets Chromium-flöde passerade lokalt med råexport och replay. Senare revisioner måste passera sina egna jobb.
