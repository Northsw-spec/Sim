# Protokollarkitektur – kanoniskt produktkontrakt

**Beslut:** 2026-12-11, uppdaterat för v3-only-produktflödet 2026-12-14.
**Historisk PR #3-acceptansmatris:** siffrorna och migrationsbeskrivningarna
nedan är daterade arkitekturhistorik, inte nuvarande formatstöd. Publika och
interna dokumentflöden accepterar endast NetworkDocument v3; ingen v1/v2-
kompatibilitetscompiler eller migrator finns. Fas och verifierade checkpoints finns i
[CURRENT_PHASE.md](CURRENT_PHASE.md); aktiva PR:er hämtas live från GitHub. Den enda motorn är OMNeT++ 6.4.0 och
INET 4.7.0. Protokollfunktion kräver verklig native-acceptans på aktuell HEAD.

## Acceptansmatris för arkitekturarbetet i PR #3

Baslinjen `a46ac1f` hade 400 versionshanterade filer, 1 101 upptäckta
Python-tester, 17 bundna faktatyper och 95 obligatoriska native-fall i
16 sviter. Antalen beskriver omfattningen. Godkännande kräver körningar
på den revision som ska bedömas. Radmått för funktioner och klasser nedan
avser hela definitioner enligt Python AST.

| Prioritet och brist | Komponent och ändring | Testbevis | Status och kvarvarande begränsning |
|---|---|---|---|
| P0, blandade IR-kontrakt | `ir_validation.py` samordnar i 32 rader mot tidigare 409. `ir_connections.py` äger kopplingskontrollerna. | `test_ir_validation_boundary` låser IR-fingeravtryck, NED och INI mot fyra ursprungsmodeller samt felordning och sökvägar. | Lokalt godkänt för dessa modeller. Andra kombinationer kräver motorprov. |
| P0, saknad gruppanfader kunde ge `KeyError` | `_validate_groups` kontrollerar varje steg i föräldrakedjan. | Båda gruppordningarna ger `MISSING_REFERENCE`. | Rättat separat. |
| P1, upprepad NED-inventering | `ned_model_contracts.py` minskade från 854 till 370 rader. Deklarationer och arv ligger i `ned_declarations.py` och `ned_inheritance.py`. `host_app_composition.py` återanvänder ett lokalt index. | `test_ned_model_contracts` räknar genomgångar och kräver ny kontroll vid ändrad källa. | Lokalt godkänt. Indexet gäller bara under en validering. |
| P0, grafstruktur och porttillstånd blandades | `validate_v3` minskade från 379 till 22 rader. `v3_structure.py`, `v3_topology.py` och `v3_native_root.py` äger respektive kontroll. | `test_semantic_v3` prövar flera samtidiga fel, nästa dokument samt listor och objekt i fyra referensfält. | Lokalt godkänt. Nya faktatyper behöver egna versionskontrakt. |
| P1, katalogfel vid avvikande källhash | `model_catalogue.py` filtrerar före sidindelning och bygger bara sidans svar. `AppState` minskade från 610 till 515 rader. | `test_http_api` prövar filtrering, detalj och full täckning vid källavvikelse. | Rättat. Klassificeringsfilen läses fortfarande för varje anrop. |
| P1, kostnad för adapterisolering | `inventory_context.py` kopierar enbart godkända JSON-typer. `profile_adapter_pipeline.py` mäter CPU och Python-minne. | `test_inventory_context` och `test_adapter_stage_architecture` prövar cykler, alias, felaktiga typer samt mutation av kopia, original och delad baslinje. | Lokalt godkänt. Se `V3_SCALE_PROOF.md` för mätgränser. |
| P1, återstående produktacceptans | Fullständig motor- och UI-matris, därefter fortsatt modularisering enligt fasordningen. | GitHub Actions och oberoende granskning av råresultat för aktuell SHA. | Öppen. OSPFv3 @1 passerade sin begränsade nativegrind på exact HEAD `98b3715fb492e1d821c255b5c7bcf21248a9c547`. PR #7 har därefter lagt till en statisk UDP NAT-profil med eget obligatoriskt nativebevis. |

## Moduler och auktoritet

| Lager | Modul | Ansvar | Får inte göra |
|---|---|---|---|
| Källdomän | `sim/semantic_v3.py` | Validera explicit `NetworkDocument v3`, ägarskap och relationer | Tolka ett registrerat protokoll som automatiskt fungerande |
| Faktaschema | `sim/fact_schema.py` | Läs versionerad faktakatalog och validera typade datafält | Koppla mot en native-adapter eller härleda paket |
| Dokumentformatgräns | V3-only validator/compiler | Avvisar NetworkDocument v1/v2 före lagring och körning; framtida versionbyte kräver separat beslut | Migrera tyst äldre format |
| Motor-IR | `sim/engine_ir.py` | Typade identiteter, moduler, gates, länkar, INI-verkningar och stabil namngivning | Skapa IP, MAC, VLAN, portar eller kablar från layout |
| IR-validering | `sim/ir_validation.py` | Separata kontrakt för NED-gates, grupphierarki, källägarskap, anslutningar och INI-konflikter | Innehålla protokollsimulering eller grafmigrering |
| Register | `sim/protocol_contracts.py` | Datakontrakt, globalt effektägarskap, komplett beroendegraf, deterministisk ordning, maskinläsbar kapabilitetsbeskrivning | Innehålla protokollsemantik eller paketlogik |
| Produktregistrering | `sim/binding_registry.py` | Deklarera versionsbundna `GRAPH_BINDINGS` för v3-fakta | Implementera nätverksprotokoll eller dokumentversionslogik |
| Projektionsorkestrering | `sim/protocol_projection.py` | Samordna versionsbundna adapterberoenden och IR-sammansättning | Innehålla protokollspecifika specialfall |
| Faktaprognoser | `sim/source_contracts.py` | Frysa oberoende källorakel, exakt JSON- och IR-typjämförelse | Anropa adapterrenderare |
| Adaptereffekter | `sim/adapter_effects.py` | Validera emitterade NED-/INI-effekter och källägarskap | Välja protokoll eller exekvera motorn |
| Kompileringskontext | `sim/inventory_context.py` | En baslinje per fullständig adaptorschema-körning; separata INET-inventariekopior per adapter | Omdefiniera en adapters motorversion eller utfall |
| Adapterlivscykel | `sim/adapter_stage.py` | Frys och verifiera en adapters källeffekter, NED/INI och host-app-emission som en typad övergång | Schemalägga beroenden eller skapa simulerade paket |
| Runtime-komposition | `sim/protocol_contracts.py`, `sim/runtime_interactions.py` | Adapterägda versionsbundna guard-kontrakt; den neutrala grinden utvärderar bara händelse, endpoint-typ, verifierad motorhash och adapterägd profilpredikat | Hårdkoda en protokollidentitet eller undantagsprofil i den gemensamma grinden |
| Exekveringsgräns | `sim/execution_gate.py` | Kräv explicita exekverbara grupper, portar och motorbindningar | Uppfinna kabel- eller paketbeteende |
| Appkomposition | `sim/host_app_composition.py` | Tilldela verkliga INET `app[i]`-platser deterministiskt över olika protokoll | Acceptera dubbla parametrar eller outtalade appar |
| Protokolladaptrar | `sim/inet_*_binding.py` | Tolka uttryckliga versionsbundna fakta och emittera exakta källägda INET-effekter | Simulera egna datapaket, bypassa source oracle |
| Kompilationsorkestrering | `sim/compiler.py` | Välj källdomänens ingress, validera IR och sammanställ modeller | Innehålla NED-grupptraversering eller protokollspecifika specialfall |
| NED-rendering | `sim/ned_renderer.py` | Namn, verkliga compounds och explicita topologikopplingar från EngineIR | Rescanna hela grafen för varje grupp eller tillverka protokolleffekter |
| Literalformat | `sim/render_literals.py` | Gemensam, deterministisk sträng-/XML-/maprepresentation i NED/INI | Koppla mot en viss transport eller modell |
| INI-rendering | `sim/ini_renderer.py` | Sortera typade effekter, verifiera unika nycklar och OMNeT++-prioritet, skriva INI | Skapa NED-topologi eller tolka paket |
| Native captureplan | `sim/capture_planner.py` | Planera uttryckligen begärd Ethernet/WLAN-PCAP med källbundna portar | Simulera eller hitta på paketdata |
| Körning och bevis | `tools/run_scenario.py`, `tools/verify_evidence.py` | Verklig motor, käll- och binärhashar, originala scalars/vectors/PCAP, oberoende replay | Fabricera engine-händelser eller förväxla källtest med runtimebevis |

`sim/protocol_contracts.py` och `sim/protocol_projection.py` importerar
ingen konkret `inet_*_binding.py`-modul och inga produktregistreringar.
Kompilatorn ser enbart `EngineIR`, inte specifika protokollkontrakt.

Runtime-kompositionsbegränsningar deklareras på den versionsbundna adapter
som äger den berörda modellen. Den generella grinden får inte testa adapter-ID
eller protokollnamn. Ett uttryckligt undantag kräver både exakt verifierad
motorbibliotekshash och adapterägd källprofilvalidator; okänd eller
oförenlig kombination avvisas fortfarande före generering.

## Modellaktiverade settings (2026-12-16)

En versionsbunden adapter kan deklarera `activation_node_types` för exakta
explicit författade NED-typer när en motoreffekt även behövs utan typade
protokollfakta. Fact-DAG:s beroenden kontrolleras innan sådan modellaktivering;
en konfiguratormodul får aldrig ersätta ett saknat IPv4-faktaberoende. Samma
isolerade adaptersteg, source-oracle och ägarskapskontroller tillämpas.
En modell-only projektion får bli en verifierad no-op när source-oracle
kräver noll settings och inga ägda fakta finns. Faktabaserad no-op avvisas
fortsatt. Första konkreta fallet är explicit IPv4-route dump utan adressfakta.
Den generella INI-renderaren förblir helt protokollneutral. En modelselector
är inte bevis för stöd hos hela NED-typen eller ett protokoll.

## IPv4 route-dump: versionsbundet ägarskap

`cmdenv-express-mode=false` för INET:s faktiska `Ipv4NetworkConfigurator.dumpRoutes()`-logg ägs av `sim/inet_ipv4_binding.py`, både i dess emitter och oberoende source oracle. `sim/ini_renderer.py` känner bara till generiska `EngineIR`-settings och innehåller ingen IPv4-modul-/parameterkontroll. Den exakta authored IPv4-konfiguratorn kan aktivera denna observation utan IPv4-fakta; fact-DAG, adress-/routekrav och typed adaptervalidering förblir oförändrade. Inga modell-only-fall räknas som faktabeteende. På `0503af4` verifierades nio beteendefall samt två `ENGINE_TESTED` observationer med verkliga OMNeT++ 6.4.0/INET 4.7.0 och oberoende replay. Route dumpen bevisar installerad route state vid konfigurationstid, inte paketväg eller fullständig session.

## Runtime-kompositionsguards ägs av adapter (2026-12-17)

En adversariell granskning fann att en OSPF-specifik återanslutningsregel tidigare låg i `sim/runtime_interactions.py`: den gemensamma grinden kände till OSPF NED-typen, en tillåten patched-library-hash och det konkreta OSPF-profilundantaget. Detta bröt adapterägarskap och skapade en central protokollspecialgren.

I `3c02a96` flyttades den typade `RuntimeCompositionGuard`-deklarationen till `GraphBindingContract` i `sim/protocol_contracts.py`. OSPF-adaptern i `sim/inet_ospfv2_binding.py` äger sin versionsbundna profilpredicate, INET-version, endpoint-typ, event kind, förklaring och eventuella exakta bibliotekshash. `sim/runtime_interactions.py` är nu en neutral evaluator som inte känner till OSPF eller INET-typnamn. `52a81e1` lade till registryvalidering som kräver att varje guards INET-version matchar adaptern som deklarerar den; dormant registreringar valideras också. Hash/predicate måste deklareras tillsammans, guard-identiteter och scopes måste vara unika, och ett fel eller en icke-boolsk predicaterespons avvisas fail-closed. Källregressionen finns i `tests/test_protocol_architecture_layers.py`.

Detta är en strukturkorrigering, inte ny protokollfunktion. Denna begränsning gäller den tidigare OSPFv2-återanslutningsprofilen. Den kräver exakt verifierad produktbibliotekshash och explicit Ethernet samt point-to-point area `0.0.0.0` vid båda ändarna. Stock INET och den tidigare testade broadcastprofilen blockeras för just den OSPFv2-profilen. OSPFv3 @1 använder en separat stock-`Ospfv3Router`-adapter i PR #7. Den avgränsade profilen passerade exact-head native-grinden på `98b3715fb492e1d821c255b5c7bcf21248a9c547`; detta förändrar inte OSPFv2-profilens begränsningar.

## Aktuella arkitekturkorrektioner — native-root applications och compile-manifest

Den här sektionen dokumenterar produktarkitekturen efter native-root- och manifestkorrigeringarna i b339cb1, e0819ab och a3c3164. PR #6 är historisk och mergad. Fas och verifierade checkpoints finns i [CURRENT_PHASE.md](CURRENT_PHASE.md); live GitHub visar aktuell branch, PR och kontroller. Källtester eller resultat från tidigare SHA verifierar inte beteendet på nyare revisioner.

### Versionsbundet native-root-ägarskap

NativeRoot/EngineIR bär nu generiska NativeRootApplication-påståenden: identitet, application kind och schema-version, exakt source-bound modulväg samt typad data. V3- och IR-gränserna validerar den generiska formen och NED-vägen utan PingApp-semantik. GraphBindingContract äger applikationskind/version, källoracle, adapterversion, beroenden och tillåtna settings. ICMP-adaptern äger kind ICMP@2 för exakt INET 4.7.0; dess source oracle granskar StandardHost/IApp/PingApp inheritance, vektorslotten, parametrarnas typer/enheter och native-root-profilen.

Adapter-stage fryser den oberoende källförväntningen innan projektion och kräver exakt equality mellan oracle och adaptereffekter. Registry kontrollerar okända kind, saknad eller dubbel ägare, versionsglapp, felaktig DAG och konflikt. Runner-ägda settings kan inte emitteras av applikationsadaptern. Kvarvarande settings går till EngineIR som native-root-module scope; ini_renderer serialiserar generiska typade värden och innehåller inte PingApp-/ICMP-fall.

För bevarad källkompatibilitet äger samma deklarerade ICMP-adapter de historiska schema-v3-aliasen `icmpProbe` och `icmpProbes`. `binding_registry` väljer entydig ägare och kräver exakt adapterversion; adaptern kan endast normalisera sina egna fält till kanoniska ICMP@2 claims, varefter det oberoende root-app source oraclet körs igen. Skyddet mot ändring av opägt innehåll använder strikt typbevarande JSON-jämförelse (`1` och `true` är olika värden). Mix med typed applications, fel version, saknad/dubbel adapter och felaktig/runnerägd parameter avvisas innan kompilering. Normaliseringen kopierar källan och påverkar inte generell INI-rendering, EngineIR-semantik eller UI.

### Compile-manifest v1 och run-evidens

compile_document returnerar GeneratedModel med maskinläsbart manifest samt exakt kanoniska bytes. SchemaVersion 1 använder sim-json-v1 (UTF-8, lexikografiskt sorterade object keys, compact JSON, allow_nan=false och en trailing LF). Innehållet binds till NetworkDocument-identitet/revision/canonical hash, motormål och inventoryhash, genererade NED/INI SHA-256, adapter-/faktabindningar och versionerade ägare, konfigurerade root applications, explicit stöd och en sluten unsupportedregel, gate/interface-karta samt källhärledda NED-lineage, submodule- och adapterberoenden. Aktivering modelleras för båda v3-kinds `network.device` och `network.module`.

Manifestet rapporterar konfigurationen som kompilerad och nativebeteende som EJ ASSERTED BY COMPILE-MANIFEST. tools/run_scenario.py sparar compile-manifest.json som hashbunden råfil och binder dess SHA-256 i run-manifest v3/r0-5; inga run-ID:n ingår i compile-manifestet. tools/verify_evidence.py räknar om compile-manifest från samma källa och verifierad adapterplan, jämför exakt kanoniska bytes och kontrollerar den hashbundna råfilen under oberoende replay. Tampering, rebinding, fel source revision eller compile plan drift avvisas.

Produktkod-HEAD `173399b5f8180d6ea9fbd9334d3d119021bca356` passerade den fullständiga native-grinden med 117 fall i 20 sviter för 32 versionerade faktatyper. DNS-sviten verifierade A-svar och NXDOMAIN i pinned INET med oberoende replay. Exakta resultat finns i [pinned native](https://github.com/Northsw-spec/Sim/actions/runs/50401117988), [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/50401118093) och [Linuxpaketering](https://github.com/Northsw-spec/Sim/actions/runs/50401117970). Sex model-construction fall förblir `ENGINE_TESTED` utan beteendepåståenden. Dokumentationen gör inga påståenden om senare kodändringar eller generell DNS-konformitet.

## Historisk kompilationsstatus före native-root och compile-manifest-korrigering

Dokumenterad fullständig revisions-HEAD för produkt- och dokumentationsevidens är `a40facdfd35ec0c9886b20835ccd9d92b1f7441b`; produktkällan är oförändrad från `25499ac`. Static CI run 50019136738, Linux run 50019136825, pinned-native run 50019136773 och separat Extended A/B/D dispatch 50019160728 passerade attempt 1 med OMNeT++ 6.4.0 / INET 4.7.0. Extended omfattade 120 batch, 60 live, 30 samtidiga gruppprofiler med 60 native-körningar och 600 simulerade sekunder; cleanup och färsk-processkontroll kördes separat. Detta verifierar de registrerade profilerna, inte okända protokollkombinationer, vendor-profiler eller en annan INET-version. Slutbedömningen av §6.1 är **PARTIAL** av native-root ICMP/PingApp-data som ligger i `NativeRoot`/`EngineIR`/generell renderer i stället för en versionsbunden adapter. Dessutom saknas §4.4:s separata compile-manifest med gate/interface-karta och beroenden; befintliga run-manifest och kapabilitetskatalog täcker delar av proveniensen men uppfyller inte hela utdataformen. P1-fasregistret listar inte manifestet som eget exitvillkor, men det är öppet inför full arkitektur-PASS. Nästa tekniska steg är native-root-apprefaktor och per-kompileringsmanifest från validerad IR/adapterplan; bevara de fyra verifierade root-PingApp-fallen. P1 förblir `IN_PROGRESS`; fasövergång kräver ägarens uttryckliga godkännande efter ny exact-HEAD-verifiering. Senare SHA-resultat får endast återges från live [PR #6-checkarna](https://github.com/Northsw-spec/Sim/pull/6/checks) och PR-beskrivningens exact-HEAD-status.

```text
NetworkDocument v3
   |
   v
Validering av identiteter, graf, faktaversioner och källägarskap
   |
   v
EngineIR.from_graph(document)
   |
   v
Källkontrollerat GRAPH_BINDINGS (en ägare per faktaversion)
   |
   v
protocol_contracts: validate whole registry, dependencies and effect ownership
   |
   v
protocol_projection: fixed source oracles + isolated adapter outputs
   |
   v
host_app_composition: typed INET app slots
   |
   v
validate_engine_ir (pinned NED)
   |
   v
compiler: canonical NED/INI
   |
   v
run_scenario: one real OMNeT++/INET discrete event timeline
   |
   v
Source-pinned raw evidence and independent verifier
```

Två skilda adapters får bara dela `numApps/app[i]` genom den
uttryckliga, verifierade appkompositionen. Andra NED/INI-anspråk
är exklusiva. En källorakelutgång måste vara exakt lika med den
förväntade IR-effekten, även mellan `bool`, `int` och `float`.
Tidigare noder, kablar, inställningar, nätidentitet, seed och
källa får inte skrivas om av en senare adapter.

## Separat NED-renderare och skalbar gruppindelning

NED-generering ligger nu i `sim/ned_renderer.py` och delar endast
literalformat med INI via `sim/render_literals.py`. Kompilatorn tar endast kanonisk v3-källa och bygger EngineIR direkt.
NED-renderaren känner inte till paketprotokoll, INET-adaptrar eller PCAP.

Grupperade moduler, undergrupper och länkar indexeras **en gång** per
ägande compound. Den tidigare per-grupp-scanningen av hela nod- och
länkmängden är borttagen; uppdelningen har O(M+G+L) före själva
NED-utskriften i stället för O(G·(M+G+L)). Utmatningen använder
kanonisk, deterministisk sorteringsordning och v3-källbaserade namn och
byter inte nätverksmotor. Regressioner kräver stabil EngineIR/NED/INI för
semantiskt identiska v3-grafer.

## Separat INI- och native-capture-plan

`sim/ini_renderer.py` tar endast den färdiga typade IR:n,
det lösta NED-namnrymden och de begärda inspelningsflaggorna.
Först-matchande OMNeT++ 6.4.0 INI-prioritering och kollisioner
mellan två identiska emitterade INI-nycklar bevaras byte för byte.

`sim/capture_planner.py` väljer bara uttryckligen deklarerade
och versionbundet tillåtna Ethernet- och WLAN-gränssnitt, skapar
PCAP-deskriptorer och returnerar extra INI-rader.
Kompilatorn anropar planeringen; inga globala sidoeffekter,
ingen alternativ protokollsimulator och ingen egen motor.

Det gemensamma flödet är nu:

```text
NetworkDocument v3
    -> EngineIR och adapterprojektion
    -> gemensam slutvalidering
    -> ned_renderer (indexerade compound-scope)
    -> ini_renderer
         -> capture_planner (endast uttryckligt inspelningsläge)
    -> GeneratedModel -> kanonisk OMNeT++/INET runner
```

Ändringen ska godkännas genom exakt samma NED/INI-utmatning,
source-only-regressioner och fristående native engine-replay
på aktuell HEAD. Ändringen är inte bevis för fler protokoll.

## Typad EngineIR och separat exekveringsvalidering

`sim/engine_ir.py` innehåller nu det typade, versionsstyrda
IR-kontraktet och kanoniska NED-namngivningen. Den tidigare
omfattande valideringsalgoritmen ligger i `sim/ir_validation.py`
och `sim/ir_connections.py` med eget ansvar för NED-gränssnitt, hierarkier, anslutningar,
modelltyper och INI-ägarskapskonflikter. Det befintliga offentliga
`validate_engine_ir(plan, inventory, ...)` är en tunn
generell IR-valideringsgräns: alla nuvarande produktdokument är v3
och använder samma slutliga validatorkontrakt.

Denna uppdelning är strukturell, inte en lättnad av befintliga
blockeringar eller ett nytt bevis för protokollstöd. Även det
separerade validatorlagret versionsbinds till raw native replay
och medföljer produktens offlinekällpaket.

## Separat v3-domän och faktaschema

`semantic_v3.py` validerar den kanoniska grafen, medan `fact_schema.py`
tolkar deklarativa `kind@version`-kontrakt. NetworkDocument v1/v2-
konverteringen och dess compiler-portar är borttagna. Framtida schemaövergångar
kräver ett uttryckligt ägarbeslut, versionsbundet kontrakt och separata
regressioner; de ändrar inte den nuvarande v3-only-gränsen.

Faktakatalogens sökväg förblir dynamisk per validering. Testfixturer som
utökar schemat kan därför byta `FACT_SCHEMAS_PATH` utan en global,
svårstyrd cache. Kända/okända fakta, versioner och valideringsfel har samma
kontrakt. De två nya modulerna versionsbinds i både offlinepaketet
och den oberoende motorbevisproveniensen.

## Projektionsarkitektur med tydliga adaptergränser

Den protokollneutrala projektionsmodulen hade fyra skilda ansvar:
källorakel, kontroll av en adapters tillåtna IR-effekter,
preflight av exekverbara resurser och samordnad exekveringsordning.
Dessa delar är nu oberoende moduler med enkelriktade beroenden:

```text
NetworkDocument v3 -> execution_gate
                              |
protocol_contracts -> protocol_projection (orkestrering)
                              |
source_contracts -> adapter_effects -> EngineIR
                              |
                   OMNeT++/INET via compiler
```

`sim/source_contracts.py` gör källprognoserna innan en
renderer körs. `sim/adapter_effects.py` granskar att endast
redovisade förändringar släpps igenom. `sim/execution_gate.py`
validerar uttryckliga NED-/fysiska bindningar före
protokollplaneringen. `protocol_projection.py` är därmed i
huvudsak den deterministiska samordningen över adapterberoenden,
följd av en oförändrad slutlig IR-validering.
Offentliga anrop och historiska testimporter får kompatibilitetsalias.
Ingen ny motor eller simulering vid sidan av OMNeT++/INET.

## En gemensam, versionsbunden inventariebaslinje per kompilering

`PinnedInventoryContext` kapslar INET:s pinade deklarationsinventering.
Tidigare gjordes två stora kopior och tre fullständiga
kanoniska JSON-serialiseringar **per** protokolladapter.
Nu görs en baslinjekopia och en baslinjesignatur per
kompilering; varje adapter får fortfarande en egen arbetskopia,
och varje adapters och källinventeringens värden granskas efteråt.
Det minskar upprepade operationer över den stora INET-katalogen
utan att ändra adapter-API, beroendeordning eller källutmatning.

## Enskilda adaptersteg som typade tillståndsövergångar

`sim/adapter_stage.py` definierar nu `AdapterStageResult` med en
ny verifierad `EngineIR` och eventuellt frysta host-app-buntar.
`freeze_adapter_source_fields` tar samtliga document-only
källprognoser före första rendering, så en senare adapter inte
kan retroaktivt påverka tidigare orakel.
`apply_adapter_stage` hanterar varje adapters källa, egen isolerad
inventariekopia, in- och utgående IR, modellkontrakt och rapporterade
effekter. Beroende-DAG och slutlig host-app-sammanslagning
ligger fortsatt enbart i `protocol_projection.py`.

Kompileringen kan därmed behandlas som en serie deterministiska
`EngineIR -> EngineIR`-övergångar, i stället för en monolitisk
projektionsfunktion. Alla historiska testimporter och diagnostiska
felkoder behålls. Enheten är inte en egen motor; det är en
versionsbunden konfigurering av OMNeT++/INET.

## Gemensam faktarouting och skalbara effektuppslag

Host-app-kompositorn bygger nu ett direkt index från versionsbundna
`kind@version` till aktiv, källregistrerad adapter. Därmed traverseras
`NetworkDocument v3.facts` **en gång** för all host-app-inventering:
O(F+A·K) i stället för O(F·A), där F är fakta, A adaptrar och K
registrerade fact-kinds per adapter. Ordning och räknade app-platser
är fortfarande deterministiska, även när flera familjer delar host.

Effektvalideraren indexerar även `EngineNode` per identitet en gång
före kontroll av tillåtna INI-mål. Kostnaden för NED-typkontrollen
är nu O(N+S), inte O(N·S), för N noder och S emitterade inställningar.
Källa, slutlig INI och motorbeteende förblir oförändrade; det
är ingen utökad protokolltäckning utan bättre skalbarhet för
framtida breda register.

## Maskinläsbar produkttäckning i appen

Appens autentiserade `GET /api/capabilities` exponerar
`graphBindingContracts` för registrerade, versionsbundna v3-protokolladaptrar. Varje v3-post har deklarerade faktaversioner,
beroenden, NED/INI-ägarskap, host-app-flagga, produkttyper och
`REGISTERED_SOURCE_ADAPTER_NATIVE_PROOF_REQUIRED`. Fälten är
stabilt sorterade och kommer direkt från det verkliga registryt.

API:t ger GUI och importerare ett maskinläsbart underlag för
att skilja *känd, uttryckligen registrerad källfunktion* från
*upstream-modell finns* och från *observerat motorgodkänt utfall*.
Det är aldrig tillåtet att omvandla denna katalog till ett generellt
påstående att alla kombinationer fungerar.

Samma svar innehåller `graphFactSchemas` med faktaschemat för exakt de
registrerade faktaversionerna. YadiLab-inspektören använder det för att visa
en generell skapa-/ändra-väg för registrerade fakta som saknar en särskild
formpanel. Dedikerade paneler visas endast när samtliga faktaversioner de kan
skriva finns i bindningsregistret. Äldre eller oregistrerade fakta bevaras i
källan, får en tydlig varning och kan inte köras. Schemat möjliggör korrekt
källinmatning men utökar inte native-beviset.

## Obligatoriskt arbetsflöde för ett nytt viktigt protokoll

1. **Definiera versionerat källkontrakt:** välj entydiga
   `network.*@version`-fakta, dokumentera alla fält, äganden,
   referenser och gränser i `capabilities/fact-model-v3.json`.
   Tillåt inte härledning av saknad nätverkskonfiguration.
2. **Granska faktisk INET-modell:** kontrollera den installerade, pinnade
   NED-/C++-signaturen, nätverkstyp, gates, parameterdimensioner,
   protokollförutsättningar och naturliga begränsningar.
3. **Implementera endast en produktadapter:** en `sim/inet_<familj>_binding.py`
   med separat källorakel och verklig `EngineIR`-projektion.
   Deklarera `GraphBindingContract` i registerfilen med
   `kinds`, `requires`, parameterrättigheter, source contracts,
   appägarskap och produktens sammanställbara NED-typer.
4. **Verifiera register globalt:** namn, versioner, unika faktakinds,
   ägarskap, källa, callbacktyper, alla beroenden och cykelfrihet
   måste godkännas även om den nya adaptertypen inte används i
   det aktuella dokumentet.
5. **Bevisa realistiska kombinationer:** minst en positiv körning och
   en relevant negativ kontroll i produktens vanliga flöde.
   Visa att registreringsordningen inte påverkar NED/INI, att flera
   nätverksmoduler/hosts fungerar och att appkompositionen inte kolliderar.
   Specificera därför även en faktisk felkonfiguration eller blockerare.
6. **Knyt adapter och motortester till release:** uppdatera manifestet
   `engine-proof-coverage-v1.json`, protokollmodulernas
   versionshashar, `scenario_provenance.EVIDENCE_SOURCE_FILES`,
   offlinepaket, dokumentation och samtliga relevanta CI-grindar.
   Inget protokoll markeras körbart enbart för att dess källkod
   kan parsas eller dess NED-klass finns i distributionen.

## Utbyggbarhet för vanliga nätverksfunktioner

Nedan finns områden med begränsat eller framtida stöd. Registrerad källkod
eller ett NED-namn är inte ett påstående om native verifiering. DNS A/UDP
har en separat native-verifierad revision. Den avgränsade eBGPv4-profilen
passerade native-grind och oberoende replay på produktkod-HEAD
`5c5e3db618b7737751cbde7b38a0d62ba9df9d7f`. En efterföljande fail-closed
validering av peer-timers har en riktad regression. Historiska native- och exact-head-resultat finns i PR #6:s arkiv. Main och den aktuella PR:n måste bedömas med sina egna revisionsbundna kontroller.

| Produktområde | Nödvändigt arkitekturarbete | Särskilt viktigt bevis |
|---|---|---|
| Återstående DHCPv4-bredd | Lease-livstid/utgång, relay, flera servrar och flerklientbeteenden utöver de testade DORA-, T1-, T2- och dual-T1-fallen | Native lease-livscykel med oberoende tilldelnings-/routningstillstånd, inklusive de utökade profilerna |
| IPv6, SLAAC och DHCPv6 | Gränssnitt, prefix, NDP, routerannonsering, versionerade IPv6-fakta | Faktiskt tilldelade IPv6-adresser och NDP-paket |
| DNS | `dns-server@2` och `dns-query@1`, A-post med positivt svar eller NXDOMAIN på en direkt Ethernet-/IPv4-länk | Exact-HEAD native A- och NXDOMAIN-fall med kontrollerad råpaketreplay; recursion, cache, andra posttyper och TCP fallback ingår inte |
| ARP/NDP | Exponerade men inte fabricerade cache-/neighbor-observationer | Faktiska cachetillstånd, broadcast/unicast och timeouts |
| OSPFv3 @1, begränsad profil | Två `Ospfv3Router`-moduler, två `StandardHost`, en IPv6-configurator, tre direkta Ethernet-/64-länkar, explicita host-defaultvägar och typade process-/interfacefakta. Se [adapterkontraktet](TYPED_OSPFV3_BINDING.md) | Nativefallen för routing och area mismatch, OSPFv3 Hello/LSU-PCAP, ICMPv6-forwarding och oberoende replay passerade på exact HEAD `98b3715fb492e1d821c255b5c7bcf21248a9c547`. Detta verifierar endast den dokumenterade profilen och SHA:n | 
 | Resterande OSPFv2/v3-bredd | Fler områden, redistribution, flerroutersadjacens och omkonvergens utöver verifierade profiler | Negativa adjacensfall, faktisk route-installation och omkonvergens för varje uttryckligen stödd profil |
| BGPv4 @1, bounded native-profil | Exakt två direktanslutna eBGP-routrar på Ethernet-/30, ett explicit anslutet prefix per router och typade AS-nummer, router-ID:n och timers. INET 4.7.0 kräver router-ID lika med lokal peer-interfaceadress. Peers måste ha olika `connectRetryTime`-värden. | Native OPEN/UPDATE, ICMP före/under/efter peer-länkbortfall, route install/withdraw/reinstall och oberoende replay av INET-routingtabell passerade på produktkod-HEAD `5c5e3db`. iBGP, policyfilter, multipath, redistribution, alternativ failoverväg, IPv6/MP-BGP och generell RFC-konformitet ingår inte |
| RIPv2 @1, bounded direkt router-par | Två INET Router-moduler, direkt Ethernet-/30, en StandardHost på eget /24 per router, inga routerägda statiska rutter, och separata typade timer- och interfacefakta. | Positiv route learning och ICMP, kausal `NoRIP`-kontroll på peer-port samt oberoende replay av hashbunden `.rt`-fil. Se `docs/TYPED_RIPV2_BINDING.md`. Flerroutersnät, route-utgång och allmän RFC-konformitet ingår inte |
| RIPng @1, bounded direkt IPv6-router-par | Två INET Router-moduler, två StandardHost, en IPv6-configurator, tre direkta Ethernet-/64-länkar, explicita host-defaultvägar och typade timer-/interfacefakta. En versionsbunden SimRipng-modul använder INETs IPv6-routingtabell och UDP/IPv6 via Routerns applikationsplats. | Positiv RIPng route learning och ICMPv6, kausal `NoRIP`-kontroll på en peer-port samt oberoende replay av hashbundna native-PCAP-filer. Native-grinden kör båda fallen på samma exakta HEAD. Se `docs/TYPED_RIPNG_BINDING.md`. Flerroutersnät, route-utgång, RIPv2-kombination och allmän RFC-konformitet ingår inte |
| L2, VLAN, STP, LACP | Dynamiska trunks, loopar, aggregat, MAC-tabeller | Fysiska porttillstånd, broadcastkontroll och loopskydd |
| IPv4 statisk UDP-adressöversättning @1 | En `Router`, en direktansluten `StandardHost`, explicit adresserade inside/outside-interface och en address-wide UDP-map. Se [adapterkontraktet](TYPED_IPV4_NAT_BINDING.md) | Positiv request/reply med översatta adresser, bevarade portar och payload samt en matchad kontroll utan map. Hashbunden PCAP-replay, checksummor och tidsordning krävs. Stateful NAT, TCP, PAT, ACL och flera maps ingår inte |
| IPv4 UDP egress ACL @1 | En Router, två direktanslutna StandardHosts, en uttrycklig UDP-destinationsport med discard och bypass som standard. Se [adapterkontraktet](TYPED_IPV4_ACL_BINDING.md). | Native kräver deny, permit och kontroll utan policy med oberoende PCAP-replay. Resultat gäller endast exakt verifierad SHA. |
| Ytterligare NAT/PAT och ACL-profiler | Versionsbundna matchvillkor, ordning, åtgärder och state enligt separat faktakontrakt | Paket före/efter varje regel och relevanta blockeringsfall |
| QoS och köer | Klassificering, scheduler, shaping, ködimensioner | Observerad fördröjning, drop och fairness |
| Trådlöst | AP-anslutning, säkerhet, roaming och verkligt radiotillstånd | MAC-management, autentisering, handoff |
| Felsökning | Native paketfångst, tidslinje, exporterbar evidens | Reproducerbara och källbundna felrapporter |

**Bredd är inte wildcard-exekvering.** Protokoll och beteenden
som saknar godkänd adapter förblir redigerbara men får inte köras.
Ett blockerat protokollkombinationsfall är ett tydligt fel med
versionsbunden orsak, inte en anledning att gissa en anslutning.

## Deterministisk beroendeplanering för breda protokollregister

`sim/protocol_contracts.py` utför nu en gemensam
prioritetsköbaserad topologisk ordning, med explicita
beroende-ID:n och deterministisk alfabetisk brytning av
lika prioritet. Planeringen har (O((V+E)\log V)) som övre
kostnad för beroendegrafen i stället för att hitta nästa
valbara adapter genom upprepad avsökning av hela mängden.

- Registreringsfasen avvisar alla oregistrerade referenser och
  cykler, även bland familjer utan aktiva fakta.
- Körfasen aktiverar bara adaptrar som har uttryckligen skrivna
  `network.*@version`-fakta. En registrerad men icke vald
  förutsättning dras aldrig in automatiskt.
- Den befintliga kontrollen för exklusiva NED/INI-fälträttigheter
  kvarstår före varje körning. Komplexitetsförbättringen
  minskar inte source-oracle- eller effektgrindarna.
- `tests/test_protocol_architecture_layers.py` verifierar
  beroendeordning för 250 registrerade familjer, oberoende av
  registreringsordningen, och avvisar frånvarande källa.

Detta är kapacitet i källarkitekturen – inte ett löfte om att
250 protokoll redan är implementerade eller körbara i INET.

## Källgrafindexering och förutsägbar komplexitet

Grafprojektorn `EngineIR.from_graph` bygger source-only-index för
explicit deklarerade `network.gate`-ägare och återanvänder dem
när moduler och compoundgrupper projiceras. Den läser den kanoniska
grafens element i ett fast antal pass i stället för att skanna om
alla element per nätverksnod. `resolved_ned_names` cachar
varje deklarerad grupps kvalificerade NED-sökväg och ger ett
explicit fel för saknade föräldrar och cirkulära gruppkedjor.

`protocol_projection` använder ett grupp-ID-set för
källauktoritetskontroll utan kvadratisk sökning, och
`host_app_composition` indexerar typade app-inställningar per
host i en passage. Inga IP-adresser, gates, MAC, VLAN, länkar
eller protokollfakta har härletts av optimeringarna.

Den nya deterministiska skalkontrollen använder 1 500
explicit deklarerade noder och egna gitspärrade regressionstester.
Det är inte ett påstående om 1 500 simulerade INET-enheter.
Se `docs/V3_SCALE_PROOF.md` för exekveringsgränsen.

## Lokalt API – explicit transportgräns

`sim.app.SimRequestHandler` kontrollerar Host, Origin,
åtkomstnyckel, CSRF, JSON-storlek och form före produktdispatch.
`sim/app_routes.py` känner inte till HTTP-anslutningar, svarssockets
eller processägaridentiteter; den returnerar endast validerade
produktdata och HTTP-status för den redan autentiserade anroparen.
Alla dynamiska GET-/POST-sökvägar måste matchas helt, utan
prefixbaserade fallback-rutter. Okända rutter ger 404.

Autentiserade råevidensarkiv streamas separat som verkliga gzip-byte
från den befintliga verifierade körningslagringen. De får inte
konverteras till osignerade JSON-resultat eller av misstag
hanteras av import- och projektlogik.

Nya protokollapier ska anropa befintliga `AppState`- och
`NetworkDocument v3`-flöden via den här entydiga routningen,
inte skapa konkurrerande motor- eller dataformat. Nya rutter
måste testas både som ren produktdispatch och i en faktisk
lokal HTTP-server med autentisering, CSRF och felaktiga sökvägar.

## Kontinuerlig arkitekturacceptans

`tests/test_protocol_architecture_layers.py` provar registreringslager,
helregisterkontroll, inaktiva beroendecykler, callbackvalidering,
maskinläsbara kapabiliteter och NED/INI-identitet vid
registreringsomordning med verkliga produktfixturer.
`tests/test_protocol_plan.py` bevarar de omfattande negativa
källorakel- och IR-ägarskapskontrollerna.

Static CI och Linux/INET-workflows måste passera på samma HEAD,
inklusive de ursprungliga råevidensgrindarna. En okänd protokolltyp,
oauktoriserad effekt eller en inkompatibel protokollkombination
ska avslutas som ett tydligt fel – aldrig en tyst ändring av grafen.

## PIM-DM och PIM-SM

`network.routing.pim-dm@1` och `network.routing.pim-sm@1` går via en
versionsbunden INET 4.7.0-adapter. Den kräver INET:s `MulticastRouter`, som
aktiverar PIM och multicast-vidarebefordran i sin pinnade NED-profil.
Adaptern äger IPv4-interfacekonfiguration, PIM-SM:s gemensamma RP och
checksumläge.
Editorns PIM-portkontroller och typade UDP-multicastappar använder det
bundna faktaregistret. Åtta obligatoriska nativefall täcker Hello, leverans
över två routrar och motsvarande kontroller utan den andra PIM-routern.
Hashbundna Ethernet-PCAP-filer återspelas oberoende. PIM-SM-provet
verifierar även ett (*,G) Join till en direktansluten RP. State Refresh
avvisas på den pinnade motorn eftersom trafik med funktionen aktiverad
kraschar. Se [PIM-koppling](TYPED_PIM_BINDING.md) för profilens gränser.

## SCTP över IPv4

`network.service.sctp-echo@1` och `network.traffic.sctp-association@1` styr
INET 4.7.0:s inbyggda SCTP-server och klient. Serverns `echo`-fält är valfritt
och är på som standard. Den native kontrollen stänger därför av serverns eko
utan att ändra länken eller startvillkoren. Den verifierar skickade klientpaket
och att endast ekofallet ger mottagna svar. Redigeringen exponerar samma
serverbeteende för användaren.

`MASTERPROMPT.md` och `STYRDOKUMENT.md` förblir överordnade.


## MRP och redundanta Ethernet-ringar

`network.layer2.mrp@1` konfigurerar INET:s MRP på 3–50 EthernetSwitch-noder
med en fast manager och två ringlänkar per switch. Portarna kan anges med
referenser eller härledas från de två entydiga kablarna till andra
ringmedlemmar. Gemensam domän och återställningsprofil valideras före
generering. CFM, MRA och sammankopplade ringar ingår inte. Native-provet
kontrollerar ring- och porttillstånd vid avbrott och återställning samt en
obruten kontroll. Se [MRP-koppling](TYPED_MRP_BINDING.md).

## AODV på ad hoc-WLAN

`network.routing.aodv@1` binder en explicit IPv4-adresserad `AdhocHost`
med en aktiv `wlan0` till INET:s Aodv-app. Den använder värdens ordinarie
applikationsvektor tillsammans med andra typade appar. Native-grinden kräver
route discovery, svar och ICMP-leverans i ett direktpar samt en kontroll utan
AODV på destinationen. Se [adapterkontraktet](TYPED_AODV_BINDING.md).

## GPSR och DSDV på ad hoc-WLAN

Typade GPSR- och DSDV-fakta väljer respektive native INET-router. Bindningen
kräver en adresserad wlan0 och den befintliga stationära radiomodellen.
GPSR:s direkta grannval och DSDV:s direkta routeinstallation granskas mot
motorloggar med kausala kontrollfall. INET:s DSDV är ofullständig och
perimetertrafik för GPSR ingår inte i det avgränsade beviset. Se
[bindningskontraktet](TYPED_MANET_BINDING.md).
