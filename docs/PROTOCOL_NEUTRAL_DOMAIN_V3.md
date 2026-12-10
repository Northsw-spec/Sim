# Sim: protokollneutral domänmodell v3

Status: arkitekturkandidat i separat Draft-PR. Detta är inte ett påstående om generell INET-funktionsbredd.

## Kanonisk modell

`NetworkDocument` v3 har endast generella rotfält: `schemaVersion`, `id`, `revision`, `elements`, `relations`, `facts`, `simulation`, `inetOverrides` och valfri `provenance`. Nätverksprotokoll har inga speciallistor på dokumentroten. Alla referenser har stabila explicita ID:n och grafens objekt delar ett ID-utrymme.

- `elements`: typade resurser (`kind`, `properties`, valfritt `parentId`) som kan representera både fysiska enheter, portar, logiska interface, medier och protokollens resursobjekt. INET-specifika fält hålls i explicita `properties.binding` på de resurser som verkligen har en motorbindning.
- `relations`: namngivna, riktade relationer med två explicita ändpunkter och egna attribut. Flerpartsmedier modelleras som en resurs med flera relationer, inte som en påhittad kabel.
- `facts`: `{id, kind, kindVersion, ownerId?, data, references}`. `kindVersion` fryser varje faktatyp på ett specifikt schemakontrakt. Schemakatalogen `capabilities/fact-model-v3.json` registrerar respektive kontrakt som `kind@version`, datatyper, obligatoriska fält, ägartyper, referensroller, kardinaliteter och deklarativa unikhetskrav.

Nya faktatyper får egna namnutrymmen och deklarativa kontrakt utan ändringar i dokumentrotens kod. En ny adapter äger själv sin källkonfiguration och sina verkliga motorobservationer. Deklarerat schema ger **aldrig** automatiskt INET-stöd.

## Invarianter och säkerhet

1. Inga infererade IP-adresser, portar, kablar, VLAN, routes eller paketresultat. `viewLayout` är separat.
2. Allt ägarskap och alla referenser är explicit dokumenterade; okända eller borttagna ID:n, dubbla globala ID:n, cykliskt ägarskap även mellan protokollfakta och dubbla kabelanslutningar avvisas. Referensgrafen får däremot innehålla cykler där protokollet behöver det.
3. Det fysiska NED-gateregistret måste motsvara samtliga deklarerade INET-gates exakt. Nätverkets okända eller ännu ej bundna resurser behålls i dokumentet men hindrar exekvering tills verifierad adapter finns.
4. Faktatyper utan installerat/schema-matchande kontrakt får sparas som dokumentation. Inga sådana fakta får exekveras via ett annat protokolls adapter, även om basnamnet är lika och versionen skiljer.
5. V3-körning sammanställs via det separata versionsbundna registret i `sim/binding_registry.py`. IPv4/statisk route (`@1`), ICMP-trafikstimulus (`@2`), typad OSPFv2, RSTP samt INET-specifik VLAN-policy har nu källkodsimplementerade konfigurationsadaptrar, med faktisk INET-konfiguration, inte Python-simulerad routing. INET 4.7.0 är versionslåst. V2 och v3 sänks direkt till en gemensam normaliserad IPv4→INET-renderare; v3 går inte genom v2-adaptern. Den fysiska NED/INI-kompilatorn tar nu en typad protokollneutral EngineIR. V3 bygger IR direkt från grafresurserna; v1/v2 går in genom en isolerad kompatibilitetsport. Renderaren delar ett enda IPv4→INET-lowering-steg. V3 validerar fysisk topologi genom samma typade EngineIR-kontrakt som används för generering, utan att konstruera ett v1-dokument; en äldre formatprojektion finns kvar endast för explicit migrationsregression.
6. Den råa `inetOverrides`-vägen får inte konkurrera med en typad adapters ägarskap. Kontrollen av dubbel auktoritet sker i adaptern och är fail-closed.
7. Felsökningens gamla XML-reparationspolicy får inte felaktigt certifiera v3-dokument; en framtida generell kausal reparationsmodell kräver en egen acceptansgrind.

## Kompatibilitet och migration

V1 och v2 fortsätter att läsas enligt sina tidigare kontrakt. `migrate_v1_to_v3` och `migrate_v2_to_v3` bevarar topologi, namngivna binds och de sju befintliga familjerna av typade fakta. Den gamla v1/v2-modellen är inte den nya kanoniska datamodellen, utan en kompatibilitetsgräns. `POST /api/projects/migrate` med `targetVersion: 3` migrerar till v3; standard utan `targetVersion` är fortsatt v2 för befintligt UI.

API, projektlagring och körserver kan ta emot v3. `/v3` är en separat v3-native arbetsyta med graf-/faktaredigering, source-faithful projekt- och CSV/XLSX/ODS-import, explicita kolumnmappningar, atomisk validering och körinitiering. Den gamla v1/v2-redigeraren har egen kompatibilitetsgrind och har inte förvandlats till en v3-projektion.

## Testgrindar

- Källkod: migrationsprov från samtliga nio referensfixturer, samtliga befintliga familjer, ett externt deklarerat BGP-schemakontrakt, underkända referenser, cykler, dubbel ID/port, VLAN-konflikter, versionerade fakta och v2/v3-identisk typad NED/INI.
- Verklig motor: åttafallsmatrisen för IPv4/statisk routing kan köras med `python3 tools/run_typed_v2_integration.py --document-version 3 --engine-root <path> --output <path>`. Detta bevisar de avgränsade IPv4-scenarierna, inte IPv6, OSPF, VLAN eller bred INET-integrering.
- Innan arkitekturen får ett brett acceptansbeslut återstår typade och exekverade VLAN/STP, OSPF och minst en olikartad modellkategori genom **samma v3-kontrakt**, utan att centrala valideraren eller körservern byggs om protokoll för protokoll.

## Kända begränsningar

V3 är en robustare protokollneutral grund, inte en färdig täckning av hela INET. Schemakatalogen är en deklarativ representation, inte automatiserad upptäckt av alla upstream-parametrar. Användargränssnittets breda v3-användbarhet, djupare medie-/logikadapterprov och generell bevisad kausal feldiagnostik har separata produktgrindar. Äldre giltiga v2-dokument kan återanvända samma ID i olika objektsamlingar. Migreringen ger sådana kolliderande ID:n deterministiska, unika v3-identiteter och bevarar deras ursprung i `sourceIdentity` (samling och tidigare ID); alla explicita referenser skrivs om konsekvent. Modulers ursprungliga NED-identitet och länkarnas käll-ID bevaras vid legacyprojektion. En otillåten eller okänd källidentitet avvisas.


## Tillagd explicit ICMP-trafikfamilj @2 – 2026-12-06

`network.traffic.icmp@2` är en versionsbunden datamodell för ett INET PingApp-stimulus.
En explicit IPv4-destinationsadress, destinationsenhet, starttid och stopptid krävs.
V3-adaptern kontrollerar att adressen finns bland destinationens typade IPv4-fakta,
att tidsfönstret ligger inom simuleringens längd och att inga konkurrerande
`numApps` / `app[*]` overrides når källenheten. `@1` förblir dokument-only.
En **nionde faktisk motorprobe** är separat acceptanskrav. Inga motorpåståenden
gäller innan slutlig HEAD har PASS med råevidensreplay.


## Nya explicit typade familjer

V3-adaptrarna ligger under `sim/inet_*_binding.py` och är versionerade i
`sim/binding_registry.py`. Se `docs/TYPED_ICMP_BINDING.md`,
`docs/TYPED_OSPF_BINDING.md`, `docs/TYPED_STP_BINDING.md` och
`docs/TYPED_VLAN_BINDING.md`. Source-PASS eller grön Static CI betyder inte
protokoll-PASS. Verklig motoracceptans kräver samma exakta HEAD, pinned
INET/OMNeT, uppfyllda scenariorubriker och oberoende replay av råbevis.
Det äldre `network.layer2.vlan@1` och `network.routing.ospfv2@1`
är fortsatt dokument-only; nytillkomna protokollkontrakt är inte tyst
versionskompatibla med de äldre.

## Generell nästlad faktavalidering

`validate_v3` granskar nu deklarativt nästlade `array.items`,
`object.values`, numeriska intervall, `enum` samt begränsningar på antal
element och egenskaper. Felaktiga katalogdefinitioner avvisas innan en
protokolladapter anropas. Det gäller generellt även framtida okända
faktatyper om de har registrerade scheman. OSPF-arearanges får endast
innehålla strikta IPv4-prefix, gränssnittslägen och RSTP är uttryckliga
uppräkningar, och VLAN-policykartor kontrolleras elementvis. Adaptergränsen
måste fortfarande kontrollera portägarskap och faktisk INET-semantik.

## Reproducerbar NED-identitet utan bakåtkompatibilitetsbrott

Nativt författade `NetworkDocument v3` använder nu en
`canonical-v3`-policy för NED-nätverksnamnets hash. Samma enheter, relationer
och settings genererar identiska artefakter även när källans top-level-listor
ändrar ordning. Stabilt dokument-ID, revision och exakta setting-värden ingår
fortfarande i identiteten. Det gäller inte åtskilda semantiska förändringar.

Vid explicit migration v1→v3 eller v2→v3 lagras endast ett begränsat
`migrationMetadata` med `sourceSchemaVersion` och
`namingPolicy: legacy-ordered-v1`. Den historiska ordningskänsliga hashen
behålls då avsiktligt för kompatibilitet med äldre NED/INI-utdata och tester.
Metadatat är **inte ett säkerhetsbevis eller en användarbehörighet**, utan
versionsbunden namnkompatibilitet. Det ingår inte i motsvarande v1/v2-projektion.
Felaktiga eller okända metadatafält avvisas innan kompilering.

För verklig v3-native körning av skalmatrisen avlägsnas uttryckligen det
legacy-migreringsmetadata som sattes när en äldre fysisk topologi användes
som startfixtur; alla exekverbara IP- och trafiksemantiker är fortfarande
typade v3-fakta. Därmed verifierar motormatrisen även den kanoniska namnvägen.

## Fysiska media och leverantörsspecifik beteendeprofil

`network.device.properties.vendorProfile` är valfri, strikt versionsmärkt
dokumentdata. Det ändrar inte i sig hur INET simulerar enheten.
Exekvering kräver en explicit registrerad profil i `sim/vendor_binding.py`.
Endast `inet.generic@1` är i dagsläget körbar; Cisco/Fortinet-profilerna
är oförändrade dokument men blockerar motorstart. En separat versionerad
fysisk portadapter måste matcha NED-typ, gate och medium för varje
körbart gränssnitt. Detta frigör kärngrafen från antagandet att alla
framtida portfamiljer råkar heta `ethg`.

## Isolering av NED-inventarium mellan protokolladaptrar (2026-12-08)

`EngineIR` och källdokumentet djupkopierades redan före varje
`GraphBindingContract.renderer`, men kompilatorn lämnade tidigare det
gemensamma och föränderliga `inventory` direkt till adapterkoden.
En felaktigt implementerad adapter kunde därmed ändra en versionerad
NED-deklaration i inventariet som nästa adapter eller den centrala
`validate_engine_ir` skulle läsa.

Den protokollneutrala kompilatorn överlämnar nu en **djupkopierad
inventariekopia** per adapter, och avvisar alla mutationer genom att
jämföra kanoniska JSON-signaturer av kopian och det ursprungliga
inventariet efter renderingen. JSON används eftersom numeriskt
ekvivalenta Python-värden `True` och `1` måste betraktas som olika
typer för ett NED-faktakontrakt. Även det ursprungliga inventariet
kontrolleras oförändrat efter varje adapter.

Adversariella source-only-regressionstester manipulerar både
`inet.version` och ett nästlat numeriskt fält där `1` ersätts
med `True`; båda måste få `UNSAFE_BINDING_EFFECT` utan att
anroparens källgraf, `EngineIR` eller inventarium förändras.

Detta skyddar **källkompilatorns integrationsgräns**; det gör
inte Python-adaptrarna till en säker sandbox för godtycklig
fientlig plugin-kod. Rendererfunktionerna är fortfarande
source-kontrollerade och får inte laddas direkt från användardata.

Underlag:
- Python `copy.deepcopy`: https://docs.python.org/3/library/copy.html
- OMNeT++ NED-deklarationer och INI-parametrar:
  https://doc.omnetpp.org/manual/appendix-ned-ref
- INET 4.7 ApplicationLayerNodeBase:
  https://inet.omnetpp.org/docs/4.7/api/types/inet.node.base.ApplicationLayerNodeBase.html

Motor- och råevidensgrindar måste fortsätta verifieras
på exakt Git HEAD efter varje ändring.

## Typstrikt integritetskontroll av hela adaptergränsen (2026-12-08)

Källkompilatorn kräver att varje `GraphBindingContract` behåller
föregående adapters `EngineIR`-värden, topology och källfakta
oförändrade. Vanlig Python-dataclass-jämförelse är dock inte
typstrikt: `True == 1` och `1.0 == 1` är sanna även om
OMNeT++ NED skiljer på `bool`, `int` och `double`.

`sim/binding_registry.py` använder nu `_strict_ir_equal`
för identitet och simuleringskontrakt, anslutningar, tidigare
emitterade INI-inställningar, grupper, nodernas gate-storlek och
oföränderliga parameterfält. Jämförelsen vandrar rekursivt genom
dataclasses, mappar, tupler/listor och skalärer och kräver både
**samma exakta Python-typ och samma värde** i varje position.

Regressionstesterna prövar att en felaktig adapter försöker
byta `seed` från heltal till flyttal, en tidigare skriven
INI-port från `1` till `True` eller `1.0`, en fysisk
NED-nodparameter och gate-storlek från heltal till `True`
och ett kanalfält från `1` till `True`. Inget av dessa får
passera gränsen trots Pythons vanliga likhetsoperator.

Detta skyddar **källkompilatorns integration**, men styrker
inte att all verklig paketöverföring i OMNeT++/INET fungerar.
Riktig pinned motorverifiering och råevidens på exakt commit
krävs fortfarande separat.

Primärkällor:
- https://docs.python.org/3.12/library/stdtypes.html
- https://doc.omnetpp.org/manual/appendix-ned-ref

## Protokollneutral effektgrind och källbunden RSTP-semantik (2026-12-08)

Att ett `GraphBindingContract` är registrerat ger inte rätt att
påstå att ett nätverksfaktum har exekverbar semantik. Tidigare
kunde en källa med exempelvis en OSPF-area godta en adapter som
returnerade **oförändrad** `EngineIR`. Nu avvisas varje aktiv
icke-appadapter som inte ger någon faktisk ägd IR-effekt med
`MISSING_BINDING_EFFECT`. Ett tidigare test som avsiktligt
godkände en testregistrerad DNS-no-op har ändrats till att
**kräva avslag**. Kända lägre bevisnivåer får inte förväxlas
med körbar semantik. För host-appar finns sedan tidigare
striktare per-faktum-kontroller.

En andra, oberoende kontroll granskar **nodparametrarnas
exakta semantik**. Varje adapter med `node_parameter_claims`
måste registrera `node_source_contract`. Den generella
kompilatorn fryser källfaktumens förväntade nodfält innan
renderers körs och jämför de **nytillkomna** NED-fälten per
ursprungsnod med kontraktet, rekursivt typstrikt.
RSTP @1:s egen källprojektion kräver uttryckligen
`hasStp=True` och `spanningTreeProtocol="Rstp"`.
Avsaknad, fel värde, fel protokollvariant eller extra
otillåten parameter måste underkännas.

Detta skyddar en konkret falsifierbar del av semantikbindningen;
det är inte ett allmänt bevis för korrekt INET-protokollbeteende.
Exempelvis återstår att versionera och verifiera
**fullständiga source-to-INI-effekter** för IPv4, OSPF, VLAN
och ScenarioManager, inte bara att adaptern genererat en
icke-tom effekt. Native-replay på exakt HEAD krävs fortfarande.

Underlag:
- OMNeT++ NED parameter assignment: https://doc.omnetpp.org/manual/appendix-ned-ref
- INET 4.7.0 EthernetSwitch/RSTP: https://inet.omnetpp.org/docs/4.7/api/types/inet.node.ethernet.EthernetSwitch.html

## Fält-exakt källkontrakt för INI-adaptrar: 802.1Q VLAN (2026-12-08)

En annan felklass är att en korrekt registrerad adapter kan skriva
**felaktiga, men ägda, INI-värden**. Enbart känd inställningsväg
och icke-tom effekt bevisar inte rätt VLAN-ID, inkommande/
utgående filter eller taggmappning.

`GraphBindingContract.setting_source_contract` tillåter ett
separat versionsbundet kontrakt med samtliga förväntade
`EngineSetting`-effekter. Kontraktet beräknas och isoleras direkt
från originalets typade fakta och ursprungliga nodbindingar
**före** någon renderer körs. Den generella kompilatorn kräver
att varje INI-inställnings path, modulägare, scope, värdetyp,
värde och ordningsposition exakt motsvarar detta kontrakt.
Kontrollen ligger efter adapters befintliga ownership-guard,
men innan slutlig IR-komposition.

För `network.layer2.vlan.policy@1` granskas nu alla
`VlanPolicyLayer`-inställningar inklusive `inboundFilter`,
`outboundFilter` och den valfria `outboundMapper`. Adversariella
tester injicerar annan policytyp, förvanskad filterlista,
borttappad mappning och påhittad policyparameter; alla
måste underkännas som `INVALID_SETTING_SEMANTICS`.
Läsningen av data och grundvalidering för per-port-VLAN
återanvänder fortfarande samma små rena filter/mappnings-
hjälpfunktioner som adaptern; kontraktet kan därför inte
bevisa dessa hjälpfunktioners egen protokollkorrekthet.

Det generiska kontraktet möjliggör samma kontroll för fler
protokoll, men det har **ännu inte** införts för IPv4/XML,
OSPF/XML eller ScenarioManager/XML. Även efter sådana
source-only-kontroller krävs pinned OMNeT++/INET-körningar
och råevidens för protokollbeteende.

Underlag:
- INET 4.7.0 VLAN Policy: https://inet.omnetpp.org/docs/4.7/api/types/inet.linklayer.vlan.VlanPolicyLayer.html
- OMNeT++ NED konfigurationsregler: https://doc.omnetpp.org/manual/ch-config-sim

## Fält-exakt källkontrakt för ScenarioManager:s kabelhändelser (2026-12-08)

`network.fault.link-down@2` och `network.fault.link-up@1`
får nu egna källbundna INI-förväntningar via den generella
`setting_source_contract`-grinden, oberoende av hur
`project_v3_link_failure_to_ir` faktiskt renderar sin XML.

Varje event-ID, ägd fysisk länk, tidpunkt, exakt NED-modul
och gate-index samt kanaltyp vid återkoppling hämtas ur
ursprungsgrafen och `EngineIR`-förbindelserna **innan**
renderingen. En fryst förväntad `script`-inställning
jämförs exakt med emitterad ScenarioManager-konfiguration.
Adversariella source-only-tester injicerar förskjuten
händelsetid, fel fysiskt portindex, utebliven återkoppling,
annan kanaltyp och en påhittad extra kabelhändelse. Alla
måste underkännas som `INVALID_SETTING_SEMANTICS`.

Scenariots giltiga state transitions och händelsegränser
prövas fortfarande av den befintliga adaptervalideringen.
Denna extra grind verifierar att inget av de godkända
källfaktumen förvrängs eller tyst tappas under INI-lowering.
Det är inte ett bevis att fysisk reconnection/OSPF-routes
verkligen återställs; sådana påståenden kräver råa INET-
paket/scalars efter interventionen på exakt HEAD.

Underlag:
- OMNeT++ INI/XML-parameterregler: https://doc.omnetpp.org/manual/ch-config-sim
- INET 4.7.0 ScenarioManager NED:
  https://inet.omnetpp.org/docs/4.7/api/types/inet.common.scenario.ScenarioManager.html

## OSPFv2-källkontrakt för exakt XML-konfiguration (2026-12-08)

`network.routing.ospfv2.area@1`, routerinstanser i version @1/@2
och `network.routing.ospfv2.interface@1` projiceras nu även av ett
**separat källbundet förväntningskontrakt** `source_ospfv2_ini_contract`.
Den befintliga generella `setting_source_contract`-grinden fryser
förväntningen innan den registrerade OSPF-renderern exekveras och
kontrollerar sedan exakt XML-konfigurationens varje element och
attribut under `OSPFASConfig`. Källans deklarerade areor, adresser,
router-NED-sökvägar, gränssnittsnamn/-läge, routingkostnad,
routerprioritet och `RFC1583Compatible` måste bevaras. En extra
eller tappad router/port kan inte godkännas enbart därför att
XML-dokumentet fortfarande är syntaktiskt giltigt.

Adversariella source-only-regressionstester manipulerar routerväg,
portens area, interfacekostnad, portens förekomst, prioritet
och en påhittad router på både enkel- och multi-area-fixturer.
Samtliga förväntas underkännas med `INVALID_SETTING_SEMANTICS`.

Källkontraktet bygger en egen deklarativ XML-projektion från
ursprungsgrafens typer/fakta men återanvänder källans explicita
NED-namnresolution (enda auktoriteten för modulpaths). Kontraktets
strängjämförelse med rendererns XML är strängare än XML-semantik
(viss ordningskänslighet), vilket är avsiktligt för
**deterministisk och reproducerbar INI-generering**.

Denna source-only-kontroll garanterar varken faktisk OSPF
konvergens eller korrekt routeralgoritm; det är INET som kör
protokollet. Full native-körning och rå paketevidens krävs.

Officiella INET 4.7-källor:
- https://inet.omnetpp.org/docs/4.7/api/types/inet.routing.ospfv2.Ospfv2.html
- https://inet.omnetpp.org/docs/4.7/users-guide/ch-routing.html

## Fullständiga källbundna IPv4-/statiska-route-effekter (2026-12-08)

`network.ipv4.address@1` och `network.ipv4.static-route@1`
får ett separat versionsbundet källkontrakt med **samtliga INI-
effekter**. Den generella kontraktsfunktionen tar nu dessutom
ett *isolerat och pinnat NED-inventarium* som inparameter;
det gör att källkontrollen kan kräva verifierad NED gate-/
media-to-interface-mappning för Ethernet, PPP och WLAN utan
några generiska eller gissade `ethX`-namn. De tidigare
VLAN/OSPF/Scenario-kontrakten följer samma interface (men
kräver inte fysisk mappning själva).

`source_ipv4_ini_contract` läser endast ursprungliga typed
IPv4-fakta, ursprunglig `EngineIR` och inventariet.
Den anropar **inte** den ordinarie
`_ipv4_settings`-renderern. Källkontraktet kräver exakt
`addStaticRoutes=False` och `assignAddresses=True`
där inte dessa redan finns explicit med samma booleska typ,
exakt hänvisning till rätt versionerad, eventuellt nästlad
IPv4NetworkConfigurator på varje berörd enhet samt en
sammanhängande `config`-XML med **en explicit interface
per source-faktum** och en `route` per source-route.
Värd, NED-interface, IP-adress, nätmask, destination, next
hop, valfri output-interface och metric måste matcha
originalet exakt. Inga extra/uteblivna deklarationer tillåts.

Adversariella source-only-tester provar fel adress, fel mask,
borttappat interface, påhittad route, borttappad route,
fel gateway, fel referens till nätverkskonfiguratorn och
återaktivering av automatisk routing på Ethernet-, PPP-
och OSPF-fixturer. Fel måste ge
`INVALID_SETTING_SEMANTICS`, inte giltigt simuleringsresultat.

Det gemensamma fysiska interface-resolver-kontraktet och
NED-namnresolutionen är fortfarande delad auktoritet mellan
ordinarie lowering och källkontrollen. Dessa behöver
fortfarande testas med faktisk pinned INET på exakt HEAD
för att undvika två kodvägar med ett gemensamt fel. Kontrollens
syfte är att upptäcka avsiktlig/oavsiktlig **semantisk förlust
under adapterrenderering**, inte att bevisa hela
TCP/IP-stackens beteende.

Upstream:
- INET 4.7 Ipv4NetworkConfigurator:
  https://inet.omnetpp.org/docs/4.7/api/types/inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator.html
- INET 4.7 Network Autoconfiguration:
  https://inet.omnetpp.org/docs/4.7/users-guide/ch-network-autoconfig.html

## Fail-closed registreringsgrind för varje protokolladapter (2026-12-08)

Nu har varje installerad adapter som äger INI-/nodparameterfält
eller körbara host-applikationer ett deklarativt `source_contract`,
kontrollerat mot exakt ursprungskälla. `plan_graph_bindings`
underkänner nu redan vid **registrering**, även när just det
protokollet inte är aktivt, en adapter som:
- skriver INI-inställningar utan `setting_source_contract`;
- skriver `EngineNode.parameters` utan `node_source_contract`;
- emitterar host-appar utan `app_source_contract`;
- emitterar appar **och ytterligare icke-app-parametrar** utan
  separat kontrakt för de extra parametrarna;
- registrerar ett source-kontrakt utan motsvarande ägd effekt.

I de fall där en adapter deklarerar **inga** utmatningsfält alls
fångar den befintliga generella `MISSING_BINDING_EFFECT`-
grinden fortfarande en aktiv no-op. Registreringsgrinden
ger däremot inte i sig protokollcertifiering: ett registrerat
kontrakt måste fortfarande granskas mot official INET/NED-kod
och köras genom riktiga motorprov med råevidens på exakt SHA.

Adversariella source-only-regressionstester provar alla ovanstående
kontraktbrott och en positiv inventering av samtliga nuvarande
körbara protokolladaptrar. Detta är ett generellt skydd mot
att nya protokollimplementeringar återintroducerar tidigare
semantiska luckor.

## Viktig INET 4.7-rättelse: manuella routes måste vara aktiverade

`Ipv4NetworkConfigurator.addManualRoutes` är **separat från**
`addStaticRoutes`. INET 4.7:s NED-kontrakt beskriver att
`addManualRoutes` läser manuella `<route>` från `config`-XML
oberoende av automatisk generering. Den tidigare kompilatorn
krävde `addStaticRoutes=False` för att inte hitta på
Dijkstra-/shortest-path-routes, men underkände inte en explicit
`addManualRoutes=False` från NED- eller INI-konfiguration.
Då kunde en korrekt XML-källroute **ignoreras vid runtime**.

Både normal IPv4-lowering och den oberoende
`source_ipv4_ini_contract` kräver nu typstrikt:
`addStaticRoutes=False`, `assignAddresses=True` och
`addManualRoutes=True`. Identiska explicita NED-parametrar
är fortsatt tillåtna, men motsägande källauktoriteter i
NED-/module-/pattern-INI blockeras som
`DUPLICATE_SEMANTIC_AUTHORITY`; om inget explicit värde
finns emitteras inställningen. Det garanterar att inga
manuella routes tyst avaktiveras på kompilatornivå.

Adversariella source-only-tester provar dessa tre
konfliktsätt och falsifierar en registrerad IPv4-renderer
som emitterar `addManualRoutes=False`.
Faktisk korrekt route installation och vidarebefordran
måste fortfarande visas av pinned OMNeT++/INET-matrisen.

Primärkälla:
https://inet.omnetpp.org/docs/4.7/api/types/inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator.html

## Protokollneutral INI-auktoritet: exklusiva ägarskap (2026-12-08)

En deklarerad `setting_source_contract` garanterar att en adapter
emitterar sina egna källbundna fält exakt, men registrering av två
adaptrar som hävdar **samma INI-inställning** (eller prefix som kan
matcha samma inställning) skulle fortfarande skapa semantiskt
tvetydigt ägarskap. Den registreringsgrind som verifierar source
contracts underkänner därför nu också överlappande
`setting_claims`/`setting_prefixes` även när en av
protokollfamiljerna är inaktiv i det aktuella dokumentet.
Tomma INI-prefix får inte användas som ett sätt att registrera
hela parameterutrymmet.

Det enda uttryckliga undantaget är **flera värdar/applikationsadaptrar
som deklarerar både `numApps` och `app[`**. Dessa emitterar
provisoriska index och är redan föremål för en särskild
versionerad, källbunden per-faktum-verifiering och deterministisk
host-app-komposition, varför delad auktoritet där är avsiktlig
och separat reglerad. En annan adapter får däremot inte överta
`numApps` eller hela `app`-prefixet.

Adversariella source-only-regressionstester provar exakta
OSPF-/IPv4-parametrar, överlappande OSPF-/VLAN-prefix,
prefix som fångar host-app-namespace, främmande `numApps`
och ett tomt prefix. Detta gäller redan vid **registrering**,
innan någon nätverkshändelse eller INI-konfiguration körs.
Nya protokoll som faktiskt behöver samäga samma NED-parameter
kräver framöver en explicit deklarerad kompositionsmekanism,
inte överlappande godtyckliga adapter-effects.

OMNeT++ kan tillåta flera INI-patterns med ordningsberoende
företräde; den versionerade Sim-kompilatorn ska **inte**
förlita sig på den tysta företrädesregeln för källägda
protokolleffekter:
https://doc.omnetpp.org/manual/ch-config-sim

## Ägarkonflikter i NED-fält och kontrollerad adapterfelhantering (2026-12-08)

Den protokollneutrala registreringsgrinden prövar nu inte bara
överlappande INI-fält utan även **identiska NED-nodparameteranspråk**
mellan två source-controlled adaptrar, också när en familj är
inaktiv. RSTP äger `hasStp` och `spanningTreeProtocol`; en
framtida adapter kan inte hävda samma fält utan en uttryckligen
designad och versionsbunden nodkompositor. Att två adaptrar
har varsitt semantiskt source-kontrakt räcker inte för att de
ska få skriva till samma NED-nodparameter.

`_assert_adapter_effects` validerar nu dessutom **resultatets
runtimeform** innan några dataclassfält används: `settings`,
`nodes` och `groups` ska vara tupler; varje emitterad inställning
ska vara en `EngineSetting` med sträng-INI-väg; varje nod en
`EngineNode` med parameterkarta. En trasig renderer som
returnerar `None` eller felaktiga list-/dataclassvärden
underkänns därför med kontrollerad `UNSAFE_BINDING_EFFECT`
i stället för att falla på en oavsiktlig `AttributeError`.

Om en registrerad, source-kontrollerad renderer kastar ett
**oväntat Python-undantag**, normaliseras detta vid
adaptergränsen till `INVALID_BINDING_EXECUTION`; originalets
undantag behålls i Python exception chaining för utvecklarlogg.
Kända `DocumentError`-diagnoser och deras felkoder
passerar vidare oförändrade. Både dokumentet och `EngineIR`
överlämnas fortfarande som djupkopior, så en misslyckad
renderer kan inte mutera anroparens grunddata.

Tre adversariella unittest-metoder (med flera isolerade
felvarianter) provar dubbla NED-fältanspråk, trasiga
returtyper och bevarad kontra omslagen felklass. Detta
är en integrationsgrind för **inbyggd och granskad Python-kod**,
inte en sandbox för att köra fientliga Python-plugins.

Referenser:
- Python exception chaining: https://docs.python.org/3/tutorial/errors.html
- OMNeT++ NED/INI-konfiguration: https://doc.omnetpp.org/manual/ch-config-sim

## Felsäker NED-inventarieintegritet (2026-12-08)

En adapter körs på en djupkopierad version av det versionerade
NED-inventariet, och alla ändringar jämförs mot originalets
kanoniska JSON-innehåll. Integritetskontrollen måste även
hantera **korrupta objekt som inte kan serialiseras till JSON**:
`NaN`, cykliska listor och instanser av främmande Python-klasser
skulle tidigare kasta `ValueError` eller `TypeError`
direkt från `json.dumps` och därmed kringgå den avsedda
`UNSAFE_BINDING_EFFECT`-diagnosen.

Den kanoniska signaturfunktionen avvisar dessa typer som
`UNSAFE_BINDING_EFFECT` och bevarar grundundantaget via
Python exception chaining, utan att låta ändringen påverka
anroparens ursprungliga inventarium, källdokument eller IR.
Adversariella source-only-tester injicerar alla tre formerna
av icke-JSON-värden på en isolerad adapter, och kräver både
kontrollerad felklass och oförändrade ursprungsobjekt.

Referenser:
- Python `json.dumps(..., allow_nan=False)`:
  https://docs.python.org/3/library/json.html
- Python felhantering och exception chaining:
  https://docs.python.org/3/tutorial/errors.html

## Felsäker och formatstrikt källkontraktsgräns (2026-12-08)

De oberoende källkontrakten för **INI-inställningar, NED-nodparametrar
och INET-värdapplikationer** exekveras före respektive renderer och är
själva granskad Python-kod. Tidigare skyddades rendererns undantag,
men en felaktig källprojektion kunde lämna `None`, ett list-/map-
fält av fel typ, `NaN` eller ett cykliskt objekt, eller kasta
`TypeError`, och därmed ge ett oavsiktligt Python-undantag
i kompilatorns jämförelsemekanismer.

`_freeze_source_expectation` är nu en **generell,
protokollneutral verifieringsgrind** för dessa tre kategorier.
Den kräver rätt behållarform, `EngineSetting`-objekt för INI,
ägare-och-parameterkartor för NED-noder respektive en lista
över kompletta app-fältkartor per värd. Resultaten måste
kunna serialiseras som strikt JSON (utan NaN, Infinity,
cykliska objekt eller obekanta datatyper) och djupkopieras
innan någon renderer körs. Oväntade orakelundantag eller
ogiltiga resultat ger enhetlig
`INVALID_BINDING_SOURCE_CONTRACT`; uttryckliga
`DocumentError`-diagnoser behåller sina källbundna felkoder.

Adversariella source-only-regressionstester provar alla tre
kontraktfamiljer, felaktiga behållare, ovanliga icke-JSON-värden,
kastade programmeringsundantag och oförändrade anroparindata.
Detta ersätter inte native OMNeT++/INET-matrisen och
innebär inte tillåtelse att exekvera godtycklig Python-kod
från användare eller tredje part.

Python-referenser:
https://docs.python.org/3/library/json.html
https://docs.python.org/3/tutorial/errors.html

## JSON-nyckelaliasing får inte dölja ändrade protokollfakta (2026-12-08)

Python `json.dumps` kan serialisera exempelvis både `{"1": "x"}`
och `{1: "x"}` till **samma JSON-sträng**. Det kodar också Python-
tupler som JSON-arrayer. En tidigare verifieringsgrind jämförde
kanoniserad JSON för det pinnade NED-inventariet, vilket därför inte
var injektivt: en felaktig adapter kunde byta datatyp på en nästlad
inventarienyckel utan att signaturen ändrades. Samma godkännande av
objekt med numeriska nycklar fanns i de frysta INI-, nod- och
värdapp-källkontrakten.

`_require_exact_json_tree` verifierar nu **hela originalträdet**
rekursivt, efter att `json.dumps(..., allow_nan=False)` redan har
kontrollerat cykler, icke-serialiserbara objekt och ogiltiga numeriska
värden. Mapparnas nycklar måste vara **exakt strängar** och
JSON-arrayer måste vara riktiga listor (inte konverterade Python-
tupler). Övriga värden måste vara en av JSON:s explicita primitiva
datatyper. Grinden används både i källprojektionerna och när
kompilatorn verifierar att NED-inventariet är oförändrat efter
varje renderer. Respektive existerande felsignatur bevaras:
`INVALID_BINDING_SOURCE_CONTRACT` för källförväntningar,
`UNSAFE_BINDING_EFFECT` för muterat inventarium.

Adversariella source-only-regressionstester provar nästlade
heltals-/bool-/flyttalsnycklar och tuple-till-list-konvertering
hos INI-, node- och app-kontrakt samt verkligt byte av
inventarienyckeltyp på en isolerad adapter, utan påverkan på
anroparens ursprungsinventarium.

Officiell Pythonreferens:
https://docs.python.org/3/library/json.html

## Exklusiv parameterauktoritet mellan NED- och INI-kanaler (2026-12-08)

Två registrerade `GraphBindingContract`-adaptrar skyddades redan
mot överlappande INI-vägar eller NED-nodparametrar var för sig.
Men grinden saknade ett **korskanalstest**: en registrerad adapter
kunde deklarera `node_parameter_claims={"hasStp"}`, medan en annan
hade `setting_claims={"hasStp"}` eller ett matchande INI-prefix.
Båda source-oracles kunde passera, men en inställning av samma
parameter direkt i NED kan i OMNeT++ inte åsidosättas med en
senare INI-inställning. Det kan ge en **tyst verkningslös
protokollkonfiguration**.

`plan_graph_bindings` avvisar nu även dessa **korsvisa NED/INI-
anspråk**, oberoende av om protokollen för närvarande är aktiva.
Det gäller även när *en och samma adapter* försöker äga ett
fält i båda kanalerna. Namn och prefix valideras som icke-tomma
strängar redan innan någon uppsättning jämförs, så exempelvis
`node_parameter_claims={123}` inte kan orsaka okontrollerade
fel i senare `sorted`- eller prefixoperationer.

Adversariella source-only-regressionstester täcker främmande
INI-auktoritet över RSTP:s `hasStp` och
`spanningTreeProtocol`, host-apparnas `numApps`,
intern NED/INI-dubbelägning och felaktiga fältnamn.
Den positiva kontrollen säkerställer att de befintliga
protokolladaptrarna fortfarande kan planeras ihop.

Grinden är avsiktligt konservativ: en framtida legitim
användning av samma parameternamn på bevisligen skilda NED-
modultyper ska representeras med **typbegränsade
ägarskapskontrakt**, inte med tyst dubbelägning.

Officiell OMNeT++-källa:
https://doc.omnetpp.org/manual/ch-config-sim
(Assigning Module Parameters / precedence / entries with no effect).

## Tidsstyrda kabelfel i blandade grupp- och direktkabeltopologier (2026-12-08)

En tidigare alltför bred säkerhetsgrind i
`inet_link_failure_binding.py` blockerade **varje** tidsstyrd
länkhändelse om **någon fysisk relation var som helst i
dokumentet** var ansluten till en genererad `network.gate`
på en nästlad NED-grupp. Det gällde även när den faktiskt
felinjicerade kabeln var en helt fristående, direkt ansluten
länk med uttrycklig `ethg[index]`-bindning. Även
käll-/IR-jämförelsen av endpoint-gates kördes för alla
kablarnas källportar, inklusive orelaterade scalar
gruppgrindar som inte har något indexfält. Det var en
protokollneutral **kompositionsbrist**, inte en faktisk
gräns i ScenarioManagers hantering av den direkt adresserade
lokala kabeln.

Korrigeringen beräknar nu `affected_link_ids` från de
versionerade `network.fault.link-down@2` och
`network.fault.link-up@1`-fakta som faktiskt finns.
Endast de utpekade kabelrelationerna kontrolleras för
icke-stödda gruppgrindar och jämförs på källport/index
mot EngineIR. Övriga relationer behåller den generella
fysiska topologivalideringen, men kan inte längre slå ut
en giltig, separat ScenarioManager-adapter.

Två adversariella unittest-metoder provar en riktig
nested group-topologi med **cross-pod PPP-passager
och lokal Ethernet**: en 2s-lokal `disconnect`,
en separat 3s-lokal `connect` som återställer samma
kabel, bibehållen källa och korrekta låsta
NED-modulvägar. En direkt händelse på den genererade
gruppgränsens `network.gate` måste däremot fortsatt
nekas med `NOT_SEMANTICALLY_BOUND`.

Detta ger **source-/kompilatorbevis** för en
 tidigare blockerad kombination. Fysisk återhämtning
på just denna kombination behöver fortsatt egen
pinnad native-motorevidens innan den påstås verifierad.

Officiell INET 4.7.0 ScenarioManager-bindning:
https://inet.omnetpp.org/docs/4.7/api/types/inet.common.scenario.ScenarioManager.html

## Pinned-native acceptansprov för lokal länkhändelse i nested PPP-topologi (2026-12-08)

För att inte utge source-only-grinden ovan för ett verkligt
protokollbevis ingår nu också ett **kontrollerat motortest**
i `tools/run_v3_fault_integration.py`:

- `cross-pod-local-intact-baseline`: direkt Ethernet mellan
  `host-a` och `router` inne i en faktisk grupp, medan
  en orelaterad PPP-kabel passerar genom NED-gruppgrindar;
- `cross-pod-local-down-at-39s`: exakt samma dokument,
  seed, nätverksgrupper och ICMP-trafik med ett enda
  `network.fault.link-down@2` på **enbart** lokala Ethernet;
- `cross-pod-local-up-at-41s`: identiskt med föregående,
  förutom ett källägt `network.fault.link-up@1` på
  samma kabel vid 41 sekunders simtid.

ICMP-arbetslasten körs mellan 35 och 95 sekunder på den
samma 110s-tidsaxeln; `>=20` mottagna ping efter
återställning kan **inte** enbart förklaras av de cirka
fyra möjliga paketen före 39s-brottet. Positiva
loss/rx-rubriker kräver verklig observerad trafik och
kontrollerad länkstörning, inte enbart att ScenarioManager
XML innehåller `connect` eller att OMNeT++ avslutar med
exitkod noll. Alla tre fallen kräver separat
källbunden råevidens och `verify_evidence.py`-replay.
Suite-matrisen utökas därför från 8 till 11 verkliga
scenarier. **PASS får rapporteras först efter att det
pinnade native-jobbet faktiskt är färdigt på exakt HEAD.**

Native-provet gör inte anspråk på OSPF-link-up-konvergens:
routertypen är `inet.node.inet.Router`, inte
`inet.node.ospfv2.OspfRouter`. Den kända OSPF-
återhämtningsblockeringen i `runtime_interactions.py`
behålls oförändrad.

## Täckningsgrinden är uppdaterad till exakt 11 genomförda fault-scenarier (2026-12-08)

Första pinned-native-körningen av de tre nya
cross-pod-scenarierna (commit `9dd0a060`) hade
`completed/success` på hela det verkliga
`run_v3_fault_integration.py`-steget med 11
kontrollerade, återspelade fall. Den separata
**release-/källtäckningsgrinden** underkände emellertid
helhetsmatrisen med det exakta felet:
`required engine case count was reduced or inflated: v3-fault-evidence`.
Orsak: `capabilities/engine-proof-coverage-v1.json`
deklarerade fortfarande **8** fall trots att runnern
korrekt expanderats till **11**. Detta var ett
**versionsdrivet testkontraktsfel**, inte ett uppmätt
packet-drop- eller OMNeT++-fel.

Manifestet kräver nu **exakt 11** scenarier med alla
**7 namngivna positiva fel-/återställningsscenarier**
och alla **4 namngivna baslinjekontroller**. Tre
nyinförda obligatoriska namn är:
`cross-pod-local-intact-baseline`,
`cross-pod-local-down-at-39s` och
`cross-pod-local-up-at-41s`.
Det är inte ett generellt tillstånd att godta godtycklig
täckning: auditorn kontrollerar fortfarande **exakt antal**,
alla obligatoriska scenarionamn, källcommit,
originalmanifester och samtliga råfilers SHA-256 mot
den egna oberoende replayn.

En ny unittest skyddar både det explicita 11-fallskontraktet
och felaktiga listlängder. **Fullt native PASS gäller
fortfarande bara när hela nykompilerade matrisen passerat
på exakt den nya source-committen**, inte efter att enbart
source-only-testet är grönt.


## Förberedelse för INET:s nätverksnivåmoduler (2026-12-09)

INET 4.7 omfattar mer än appar och parametrar i befintliga hosts:
radio medium, fysisk miljö, IPv6-/L2-konfiguratorer, scenario-coordinators,
mobilitet, visualisering med mera kan behöva egna NED-submoduler på
nätverksnivå. Se den versionsbundna officiella dokumentationen:
https://inet.omnetpp.org/docs/4.7/users-guide/ch-networks.html

Tidigare kunde `GraphBindingContract` enbart tillföra INI-settings och
NED-parametrar på redan existerande moduler; att utöka ett protokoll eller
en miljö med en ny **faktastyrd nätverksmodul** krävde hårdkodad topologi i
en annan kodnivå eller en manuell rå NED-modul.

Nu finns `module_source_contract(document, base_ir, inventory)`. En adapter
kan deklarera en ordnad serie fullständiga `EngineNode`-kontrakt, härledda
från de typade originalfakta, *innan* någon adapter-renderer körs. Den
ordinarie renderern får sedan enbart **append** till befintligt node-prefix;
varje tillagd modul måste motsvara källprojektionen exakt (inklusive
NED-typ, NED-namn, parametrar, gateform, grupp och placering), annars
underkänns byggningen. Den existerande IR/NED-inventariegrinden tillämpas
på samtliga resultat. Inställningar och sammansättning fortsätter ha separata
ägarkontrakt. De gamla befintliga IPv4/OSPF/VLAN/STP/TCP/UDP/ICMP-
adapterbindningarna behöver ingen migrering.

Adversariella source-only tester provar både riktig INET 4.7-deklaration
för `Ieee80211ScalarRadioMedium` och felaktigt eller uteblivet emitterat
NED-objekt. **Detta är en arkitekturbyggsten, inte en färdig radio-medium-
produktadapter eller ett bevis på trådlös paketöverföring.** Nästa steg är
typerade modellfakta + source-orakel + native positiv/negativ INET-evidens
för varje ny familj. Nya protokoll blir aldrig automatiskt exekverbara
bara för att en NED-typ finns i inventariet.


**Tillägg till kontraktet:** källgenererade moduler valideras mot det
pinnade NED-inventariet *före renderer-körning*. De får också vara explicita
mål för sin egen adapters källverifierade INI-inställningar, exempelvis ett
infrastrukturobjekts parametrar. Existerande moduler utan matchande fakta
får däremot inte ändras via den genvägen.

## Komposition av härledda INET-delgrafer (2026-12-09)

NED-moduler kan även behöva faktastyrda gate-kopplingar. En andra
oberoende källa `connection_source_contract(document, base_ir, inventory)`
kan deklarera en ordnad serie `EngineConnection` i samma adapter som
`module_source_contract`. Kompilatorn tillåter enbart **append** av
nya, exakt källverifierade anslutningar. Ursprungliga kablar, riktning,
gruppscope och gates får aldrig ändras av en protokolladapter.

Moduler + anslutningar valideras tillsammans i `validate_engine_ir` före
rendering. Därmed kan framtida adaptrar bygga en egen explicit NED-delgraf
för exempelvis ett INET-kösystem utan ytterligare protokollvillkor i
runner/controller. Tester använder riktiga INET 4.7 NED-deklarationer
`ActivePacketSource` och `PassivePacketSink` samt en riktad gate-koppling.
En felaktigt riktad, borttappad eller extra anslutning avvisas innan NED
skrivs. Detta är **source-only arkitekturprov**, inte en ny verifierad
pakettrafikfunktion.

**Beroendeordning för härledda INET-moduler:** adapter A kan lägga till
moduler, och adapter B (med ett explicit `requires`-beroende) kan skapa
gate-kopplingar till dessa. Moduler och anslutningar beräknas mot föregående
**redan verifierade** IR, och källkontraktet fryses innan B:s egen renderer
körs. Ett tidigare globalt fryst tomt bastillstånd hade hindrat denna
viktiga komposition. Ett nytt source-only-test täcker båda modulerna
`ActivePacketSource` och `PassivePacketSink` samt efterföljande
riktad länk. Detta är inte en fullständig IP-stack eller en körd native
trafikmodell.

## Källbundna INI-kontrakt över genererade moduler (2026-12-09)

Ett tidigare arkitekturhinder var att alla `setting_source_contract` kördes
mot *ursprunglig* `EngineIR` innan någon adapter tillåtits tillföra moduler.
Det hindrade bland annat en protokollfamilj från att i samma vertikala bindning
(a) skapa en nätverksnivåmodul, (b) konfigurera dess INI-parametrar.

Nu fryses varje INI-source-orakel **direkt före sin egen renderer**, mot en
oberoende källhärledd och redan validerad `source_context` som innehåller:
(a) verifierade utdata från tidigare beroende-adaptrar, (b) den aktuella
adapterns exakta förhandsdeklarerade NED-moduler och anslutningar. Samtliga
originalfakta och motorns pinnade inventarium är fortsatt isolerade kopior.
App- och node-orakel som bara behöver originaldokumentet förbereds fortfarande
globalt före rendering. Protokollrenderern får inte skriva om sin egen
förväntade konfiguration eftersom oraklet redan är fryst.

Två nya adversariella tester använder den verkliga, pinnade INET 4.7-typen
`inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator` med parametern
`dumpRoutes`: både samma adapter och en explicit beroende efterföljande
adapter måste kunna konfigurera den härledda noden; en felaktig parameter
underkänns. Detta är **källkodskomposition**, inte en implementerad
IPv6/ND-bindning eller bevisad verklig IPv6-simulering.

## Gate-signaturer för nya INET-moduler (2026-12-09)

NED-deklarationsinventariet innehåller 1 274 typer men **inte** ett
fullständigt ärvt gate- och parameterträd. Att en modul är upptäckt ger
därför inte rätt att hitta på `out`-, `in`- eller `ethg`-portar.

Nya, faktagenererade `EngineNode` går nu genom
`validate_source_created_gate_signatures` innan deras renderer får köras:
funktionella input/output-gates måste ha en entydig versionsbunden signatur
med rätt riktning samt scalar-/vector-form i `DIRECTED_GATES`.
Fysiska vector-gates kräver motsvarande mediefamilj i `PHYSICAL_PORTS`.
Moduler helt utan portar, såsom en global IPv6-konfigurator, kan fortfarande
instansieras utan påhittade gates. Den generiska kompilatorn behöver inga
protokollvillkor.

Motprov: `ActivePacketSource.out` som falsk input, vector eller odeklarerad
`fakeGate` måste underkännas redan före adapter-rendering. Giltiga
`StandardHost.ethg[]` och `PacketMultiplexer.in[]/out` förblir tillåtna.
Detta gör inte automatisk universell NED-reflektion; fler familjer kräver
fler granskade upstream-signaturer och riktiga motorprov. Modulspecifika
parameterkontrakt och ärvda submoduler är ännu inte automatiskt indexerade.

## Källbundna NED-typer, arv och parametriska submoduler (2026-12-09)

Uppströms NED-inventarium listar deklarationer men innehåller inte tillräcklig
information för att själv bevisa ärvda parametrar eller att en parametrisk
submodultyp implementerar ett krävt `moduleinterface`. OMNeT++ tillämpar
såväl ärvda parameterdeklarationer som granskad `like`-typupplösning.
Referenser:
- https://doc.omnetpp.org/manual/appendix-ned-ref
- https://inet.omnetpp.org/docs/4.7/api/files/src-inet-networklayer-configurator-ipv6-Ipv6NetworkConfigurator.ned.html
- https://inet.omnetpp.org/docs/4.7/api/files/src-inet-networklayer-configurator-base-L3NetworkConfiguratorBase.ned.html
- https://inet.omnetpp.org/docs/4.7/api/files/src-inet-applications-common-SinkApp.ned.html

Ny `sim/ned_model_contracts.py` ger separata, källhash-pinnade,
**handgranskade delkontrakt** för utvalda INET 4.7-modeller:
`ModuleMixin → SimpleModule → L3NetworkConfiguratorBase →
Ipv6NetworkConfigurator`. Därmed kan ett nytt faktastyrt
`Ipv6NetworkConfigurator` få NED-parametrar kontrollerade även mot
basklassens `minLinkWeight` (double) och
`configureIsolatedNetworksSeparatly` (bool), inklusive typkontroll
för egna bool/XML-parametrar. Testerna avvisar bland annat bool som double,
int som bool, okända parameternamn, fel INET-version och ändrad
source-SHA. `ModuleMixin.displayStringTextFormat` kommer från basen.

Även parametrisk `SinkApp.sink: <> like IPassivePacketSink` har en källbunden
plats-/interface-matchning mot `PassivePacketSink`. En INET-typ
som bara råkar existera i det stora inventariet får INTE användas om
det inte finns explicit bevis för interfaceimplementeringen. Modellen
`PassivePacketSink` har i detta steg ett **ofullständigt
parameterärvningskontrakt**; funktionen vägrar därmed hävda att alla
dess effektiva parametrar är kartlagda.

Valideringen körs på källoraklens förväntade nod- och INI-effekter
**innan** den aktuella adapterns renderer anropas. Den omfattar enbart
identifierade/källgranskade NED-typer och ersätter inte OMNeT++:s
egen NED-parser eller native integrationsprov. Modellvalet och typningen
är ett fundament för kommande versionerade IPv6-, radio-, DHCP-
och QoS-adaptrar, inte en implementerad ny protokollfamilj.

**CI-korrigering:** den nya runtime-modulen `sim/ned_model_contracts.py`
ingår i den deterministiska source-only-/Linux-allowlisten. Negativtestet för
`+∞` kräver rätt, redan etablerade `INVALID_BINDING_SOURCE_CONTRACT`
(icke-JSON) i stället för NED-typningsfelet `INVALID_NED_PARAMETER`.

## Effektiva parametriska INET-submoduler: standardval och villkor (2026-12-09)

NED skiljer på (1) submodulens standardtyp, (2) uttryckligen satt
`slot.typename`, och (3) villkorlig frånvaro då exempelvis
`if typename != ""` är falskt. Ett tomt typval är **inte** generellt
liktydigt med en borttagen submodul; NED kan även ha
`@omittedTypename`-fallback. Det följer av OMNeT++ NED Reference:
https://doc.omnetpp.org/manual/appendix-ned-ref

`NedSubmoduleSlot` kodar nu den granskade slotens obligatoriska
`moduleinterface`, den faktiska default-typen (fullständigt
kvalificerad) samt dess explicit källgranskade presence-kontrakt.
`resolve_effective_submodule` ger ett fruset, versionsbundet resultat
med `present`, `selected_type` och ursprung (default/explicit).

- `inet.applications.common.SinkApp.sink` har standard
  `inet.queueing.sink.PassivePacketSink` utan
  `if typename != ""`. Ett tomt `sink.typename` är därmed inte
  ett godkänt sätt att välja bort den.
- `inet.applications.ipapp.IpApp.source` och `.sink` har
  `if typename != ""`. De får uttryckligen utelämnas vid ett
  tomt typval. Andra `IpApp`-submoduler (`tagger`, `io`,
  `measurementRecorder` med flera) är ännu **inte** fullständigt
  modellerade och görs inte automatiskt bindbara.
- Ett fält som `sink.scheduleForAbsoluteTime` kan nu valideras
  mot den valda submodultypens **direkt källgranskade** bool-parameter,
  även om dess övriga, ärvda parametrar saknar fullständig
  kartläggning. En okänd ärvd parameter ger
  `INCOMPLETE_NED_CONTRACT`, inte ett falskt antagande om dess typ.
- Ett fält som `source.clockModule` under en medvetet utebliven
  `IpApp.source` ger `ABSENT_NED_SUBMODULE` **före renderer**.
  Typval från tidigare verifierade adapterinställningar är synliga
  för senare beroendeadapters källkontrakt.

Officiella INET 4.7 NED-deklarationer:
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-applications-common-SinkApp.ned.html
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-applications-ipapp-IpApp.ned.html
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-queueing-sink-PassivePacketSink.ned.html

Detta är källkodssignaturer och komposition av **granskade delmängder**;
ingen generell NED-utvärderare, ingen automatisk omvandling av
`@omittedTypename` och ingen ny native-protokollfunktion.

## Källbundna statiska submoduler i befintliga INET-compounds (2026-12-09)

`NedTypeContract.static_submodules` och den gemensamma
`resolve_effective_submodule` kan nu skilja mellan ett statiskt
NED-barn och ett parametriskt `like`-barn. För en statisk submodul är
`io.typename` **inte** ett tillåtet sätt att byta klass. Den är
oberoende av `typename`-val och kan ändå ha konfigurerbara parametrar.

Det första källgranskade fallet är
`inet.applications.ipapp.IpApp.io: IpSocketIo`. Modellen
`IpSocketIo` (ärver `SimpleModule`) är explicit pinnad till upstream
NED-SHA och tillåter bland annat de deklarerade parametrarna
`io.protocol` (sträng) och `io.stopOperationTimeout`
(en tidsenhetsbärande duration, inte ett godtyckligt tal eller sträng).
Tester täcker positiva fall och avvisar försök att ersätta det statiska
barnets typ eller skriva fel typ. Granskat i:
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-applications-ipapp-IpApp.ned.html
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-applications-ipapp-IpSocketIo.ned.html

Befintliga NED-compound-typer kan ha ytterligare ärvda, villkorliga
och vektoriserade submoduler; de är fortfarande inte fullt kartlagda.
Denna modell lägger till generella representationer för **kända**
statiska/parametriska delmängder utan att gissa resterande internstruktur.

## Kompilatorns registrygräns för nya INET-adaptrar (2026-12-09)

Tidigare gick det att injicera en test-/extensionadapter i
`project_v3_network(..., bindings=...)`, men inte i
`compile_document`. Det avbröt kedjan innan den riktiga NED-/INI-
textkompileringen och gjorde protokolladapterutveckling beroende av
globala `GRAPH_BINDINGS`-ändringar bara för att prova outputen.

Nu kan **betrodd Python-kod** skicka ett explicit v3-registry genom
`compile_document(..., bindings=...)` vidare till
`project_v3_for_engine` och dess existerande projektion. Med
`bindings=None` används oförändrat det vanliga produktregistret;
v1/v2-dokument får inte en tyst ignorerad registry-parameter.

Ett nytt source-only integrationstest bygger nu en riktig NED-instans
av `inet.applications.ipapp.IpApp` och genererar INI-värden
`io.protocol = "udp"` och `source.typename = ""` från den
versionsbundna adapterkedjan. Det kontrollerar faktiskt full compiler-
output och att produkten *utan* testadaptern fortsatt nekar nya
otillgängliga faktaslag.

Detta är **inte** ett plugin-API för okontrollerad runtime-kod,
och innebär inte att IpApp-kompositionen är native-verifierad i denna
topologi. Syftet är en generell testbar väg för kommande INET-familjer.

## Källbundet NED-`@omittedTypename` och effektiva direkta barn (2026-12-09)

Ett nytt källgranskat `NedInterfaceContract` kopplar
`inet.queueing.contract.IPacketFlow` (upstream NED-SHA
`048694cf...`) till dess `@omittedTypename(OmittedPacketFlow)` med
kontrollerad NED-källhash `f89c1312...`. Den senare typen deklareras
explicit som implementerande `IPacketFlow` men **inte** som en komplett
parameterhierarki, eftersom dess `Module`-bas inte är kartlagd.

Därmed upplöses `IpApp.tagger`,
`IpApp.measurementStarter` och `IpApp.measurementRecorder` med NED
`<default("")> like IPacketFlow` korrekt till en
`OmittedPacketFlow` i **NED-konstruktionsfasen**. Den kan ta bort sig
själv under motorinitialiseringen och förbli genomkopplad, vilket inte
är samma sak som `IpApp.source`/`sink` med villkoret
`if typename != ""`: de barnen instansieras över huvud taget inte
vid en tom explicit typename.

Den rena, deterministiska funktionen `resolve_reviewed_submodules`
returnerar ett entydigt första hierarkisteg (inklusive explicit
`complete`-flagga). För `IpApp` har alla **sex direkta** NED-barn
granskats (`source`, `sink`, `tagger`,
`measurementStarter`, `measurementRecorder`, `io`). Den
här flaggan garanterar varken rekursivt fullständiga descendants eller
något stöd för INI-wildcards, dynamiska komponenter, eller alla NED-typer.

Integrations- och motprov testar att `OmittedPacketFlow` väljs vid
tom `tagger.typename`, att `source.typename=""` verkligen ger
frånvaro, att ändrad interface-/fallback-SHA underkänns och att en
källbunden adapter kan generera den korrekta typen av NED/INI-konfiguration
genom den befintliga kompilatorn. Runtime-omkopplingen för
`OmittedPacketFlow` behöver fortfarande separat native-engine-prov.

Granskade officiella INET 4.7-källor:
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-queueing-contract-IPacketFlow.ned.html
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-queueing-common-OmittedPacketFlow.ned.html
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-applications-ipapp-IpApp.ned.html
OMNeT++ NED-semantik:
https://doc.omnetpp.org/manual/appendix-ned-ref

## Ärvda NED-submodulvektorer (2026-12-09)

`NedVectorSlotContract` och
`resolve_reviewed_vector_submodules` kan nu upplösa en explicit
submodulvektor med källhash-bunden klasskedja i den pinnade motorn.
Första granskade exemplet är `StandardHost.app[numApps]`, vars NED
faktiskt deklareras på förfadern `ApplicationLayerNodeBase`
(`app[numApps]: <> like IApp`). Både ägare, förfader och
`IApp`-gränssnitt måste ha exakt känd upstream-NED-SHA.

Upplösaren kontrollerar att `numApps` är ett ändligt,
icke-negativt *heltal* inom sin begränsning, att exakt varje index
`0..numApps-1` har en explicit modulvariant, och att varje vald
typ har en tidigare **källgranskad** `IApp`-implementering. För
denna första version stöds exempelvis `IpApp` och `SinkApp`
(den senare är explicit granskad som `like IApp`). Kort NED-typnamn
godtas bara om det är unikt i **hela** inventariet; vid namnkonflikt
avvisas det hellre än att gissa. Nollängdsvektorer stöds.

Denna funktion beräknar ett rent, deterministiskt strukturbeslut
och ändrar inte den native-verifierade standardkompositorn för
`StandardHost.app[*]`. Den är ännu inte en generell INI-selector,
hanterar inte mönster-/default-prioritet och hävdar inte full
transitiv NED-arvsupplösning. Integration med den etablerade
host-app-kompositorn kräver särskilda regressions- och native-prov.

Källor: 
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-node-base-ApplicationLayerNodeBase.ned.html
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-node-inet-StandardHost.ned.html
https://inet.omnetpp.org/docs/4.7/users-guide/ch-network-nodes.html

## Källbundna NED-appvektorer i slutlig applikationskomposition (2026-12-09)

Efter att alla explicita protokolladaptrar körts och
`compose_host_app_bundles` har bestämt de slutliga
`app[0..numApps-1]`-indexen, anropas nu
`validate_composed_host_app_vectors`. Den **kontrollerar utan att
ändra IR eller INI** att varje slutligt appindex har en granskad,
versionerad `IApp`-implementering och att `numApps` motsvarar
precis de från källfakta härledda applikationsinstanserna.

NED-vektorkontrakt finns nu för både `StandardHost.app[]` och
`AdhocHost.app[]`. För den senare fastställer pinnade NED-SHA
förloppet `AdhocHost → WirelessHost → StandardHost →
ApplicationLayerNodeBase`, där vektorn deklareras.

Följande fem befintliga, native-testade INET-applikationsmodeller har
tillförts som direkt källgranskade typkontrakt (inte godkänd komplett
parameterhärkomst): `PingApp`, `UdpBasicApp`, `UdpEchoApp`,
`TcpSessionApp` och `TcpEchoApp`. Den sista implementerar
`IApp` via den nu deklarerade föräldern `TcpServerHostApp`.
Alla är bundna till de **exakta** INET 4.7 NED-deklarationernas
källhashar. `IpApp`/`SinkApp` från de tidigare arkitekturtesterna
förblir tillgängliga i den granskade typupplösaren, utan att bli nya
automatiska produktfakta.

Nya regressionsfall använder etablerade produktdokument med 1, 2 och
3 applikationsfamiljer samt upprepade ICMP-prober, och avvisar
saknad `numApps`/`app[i].typename`, otillåten typ, fel versionerat
app-/host-/interface-NED-inventarium och fiktiva typshortnames.
Detta skapar ingen ny applikationsrenderare och omfördelar inga index.
Befintliga native ICMP/UDP/TCP/multiapp-tester utgör motorns
separata integrationsbevis. En källa med en framtida appfamilj behöver
fortfarande eget explicit registrerat fact-binding-kontrakt och verkliga
motorprov.

Referenser:
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-node-base-ApplicationLayerNodeBase.ned.html
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-applications-pingapp-PingApp.ned.html
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-applications-tcpapp-TcpEchoApp.ned.html
https://inet.omnetpp.org/docs/4.7/api/files/src-inet-applications-udpapp-UdpBasicApp.ned.html

## Automatiskt NEDXML-strukturindex för hela installerade INET (2026-12-09)

NED-förklaringar, basklasser, `like`-gränssnitt, parametrar, portar
och deklarerade direkta submoduler finns redan i OMNeT++:s egen
NED-parser. Att skriva in alla dessa strukturuppgifter manuellt
skulle bli mycket dyrt och snabbt felaktigt. Det tidigare
`tools/inventory_inet.py` lagrar bara 1 274 uppströmsdeklarationer
och källhashar. Nästa arkitektursteg är därför att exportera ett
**separat, bredare, maskinläsbart uppströmsindex** ur det faktiska
OMNeT++ 6.4.0-NEDXML-AST:et:

`tools/inventory_ned_ast.py` kör det **pinnade native**
`opp_nedtool convert --xml --merge --srcloc` mot den återställda
INET 4.7.0-källan, utan att modifiera en enda NED-fil.
XML-formatet och parsern kommer från OMNeT++ självt
(`doc/etc/ned2.dtd` och `src/nedxml/opp_nedtool.cc`).
Indexet rapporterar tydligt `DISCOVERED_AST_NOT_EXECUTABLE`,
exakta deklarationsfiler och SHA, grundmodultyper, direkt
deklarerade parametrar med NED-typ, gate-form/riktning,
`like`-gränssnitt, direkta submoduler inklusive eventuella
storleks- och villkorsuttryck, och egenskaper som
`@omittedTypename`.

Alla deklarationer jämförs med befintliga signerade INET-inventariet,
men avvikelser markeras som **inventariemiss** och görs inte
till påståenden om stöd. Vissa NED-typer kan vara lokala/inre;
denna första version säger uttryckligen `topLevelDeclarationsParsed`
och hävdar inte att den täcker eller tolkar alla inre typer, nedärvda
överlagringar, villkor eller uttryck.

Pinned-native CI gör ett automatiskt prov av ett fåtal
källgranskade signaturer (bl.a. `ApplicationLayerNodeBase.app[numApps]`,
`PingApp like IApp`, sex direkta `IpApp`-submoduler och
`IPacketFlow.@omittedTypename`). Indexfilen hamnar i samma
artefaktarkiv som övriga native-bevis, men är tydligt separerad från
raw packet-/eventlogbevis. Dessa signaturkontroller är inte
protokollexekvering.

Källor: 
https://docs.omnetpp.org/6.4/nedxml-api/nedxml-api-index
https://github.com/omnetpp/omnetpp/blob/omnetpp-6.4.0/src/nedxml/opp_nedtool.cc
https://doc.omnetpp.org/manual/appendix-ned-ref

## Automatiserad kontroll av källgranskade NED-kontrakt (2026-12-09)

Efter native-exporten av INET:s NEDXML kör CI nu
`tools/audit_ned_contracts.py --index ... --output ...` på **exakt samma**
versionspinnade index som skapades av OMNeT++ 6.4.0. Kontrollen läser
direkt de redan granskade `NED_CONTRACTS`,
`NED_INTERFACE_CONTRACTS` och `NED_VECTOR_CONTRACTS` i
`sim/ned_model_contracts.py`; ingen parallell, manuellt synkad kopia
av dessa kontrakt har introducerats.

Källjämförelsen underkänner avvikande eller saknad SHA-kopplad typ,
direkt deklarerat arv eller `like`-gränssnitt, granskade egna
parametertyper, de deklarerat kompletta direkta submodullistorna,
parametriska submodulers `like`-typ, standard-typename och
`typename != ""`-vakt, fasta submoduler, ärvningskedjor och
`app[numApps]`-vektor samt `@omittedTypename`-fallback.
Adversariella source-only-regressioner provar separata manipulerade
varianter för dessa kontraktsfamiljer. Den maskinläsbara rapporten
`v3-ned-ast-evidence/reviewed-contract-audit.json` ingår i
native-CI:s råartefaktarkiv även om senare steg misslyckas.

Detta är **källformsvalidering, inte motorbevis**. Den bevisar inte
NED-importupplösning generellt (kortnamn i AST jämförs mot
versions-/källhashpinnade granskade referenser), utvärderar inte
nedärvda effektiva parametrar eller NED-uttryck och aktiverar inga
nya adapter-/protokollbindningar. Enheter som bara upptäckts i
bredindexet förblir `DISCOVERED_AST_NOT_EXECUTABLE`. Avvikelser i
det bredare, ännu ogranskade inventariet redovisas men gör inte
ett redan granskats kontrakt automatiskt körbart eller obrukbart.

### NED-`network` och komplett inventarieparitet

Den verifierade NEDXML-exporten visade inledningsvis 11 deklarationer med
källmatchningsavvikelse. Samtliga var verkliga INET-`network`-typer: native
OMNeT++ representerar dem som `compound-module` med `@isNetwork`-markör,
medan inventariets NED-källskanning klassificerar nyckelordet `network`
separat. AST-indexet skiljer nu denna särskilda NED-nätverksdeklaration från
en vanlig sammansatt modul och behandlar explicit `@isNetwork(false)`
som icke-nätverk. Dubbel eller okänd markör underkänns.

Den native-bundna exporten kräver nu **dubbelriktad paritet**: ingen
AST-deklaration får vara käll-/typ-/hash-omatchad och ingen deklaration i
det pinnade inventariet får saknas i AST. Inverterade saknader,
dubbelregistrering och manipulerade nätverksmarkörer täcks av source-only
falsifikationstester. Pariteten är endast **källinventariebevis** och
aktiverar inga av de inventerade NED-typerna som körbara adaptrar.

Referens: [OMNeT++ NED Reference](https://doc.omnetpp.org/manual/appendix-ned-ref)
om nätverksdeklarationens `@isNetwork`-semantik.

## Källbegränsad NED-importupplösning och granskad parameterärvning (2026-12-09)

NEDXML-indexet behåller nu ordagrant varje källfils `<import import-spec=...>`
på respektive deklaration. Auditor `tools/audit_ned_contracts.py` använder
`tools/ned_reference_resolution.py` för att verifiera **vanliga, statiska**
NED-referenser mot verkliga källimporter: ärvda föräldrar, deklarerade
`like`-gränssnitt, fasta direkta submodultyper och granskade
submodulvektorers gränssnitt. Fully-qualified referenser kräver en exakt
deklaration; enkla namn prövas mot explicita importer, NED-wildcards
(`*` inom ett paketsegment, `**` även över punkter) och sedan det
egna paketet. Tvetydiga, ogiltiga och osynliga referenser underkänns i
stället för att jämföras efter enbart sista namnledet. **Inre NED-typer
omfattas ännu inte** av top-level-indexet och får inte tyst kvalificeras.

**Viktig skillnad:** `<default("Foo")> like IModule` är ett parametriskt
typename-uttryck. Enligt OMNeT++ 6.4:s NED-semantik löses den typens
**strängvärde** genom kandidattypens implementerade gränssnitt,
oberoende av importerna i den deklarerande NED-filen. Därför
görs ingen falsk importbaserad upplösning av dessa strängvärden:
auditen behåller endast den redan handgranskade literaljämförelsen.
Generell validering av deras entydiga interfacematchning återstår.

För `NedTypeContract.complete_parameter_inheritance=True` följer samma
auditor nu endast *helt granskade* typföräldrakedjor och projicerar
de **deklarerade parametertyperna** över kedjan. Otippade nya typade
parametrar, typkonflikter, ogranskade föräldrar och otypade
parameteröverlagringar utan ärvd deklaration blir kontraktsfel.
Projektionen sparas i rapportens `reviewedEffectiveParameterTypes`;
det är **inte** ett bevis för beräknade NED-standardvärden,
`@unit`, parametrisk typename-tilldelning, prioritetsordning
av instansparametrar, skapade moduler eller körda nätverk.

Verifieringskällor:
- https://doc.omnetpp.org/manual/ch-ned-lang#name-resolution-imports
- https://doc.omnetpp.org/manual/appendix-ned-ref
- https://docs.omnetpp.org/6.4/nedxml-api/

## Explicit granskad parametrisk NED-typename och `@omittedTypename` (2026-12-09)

NEDXML-kontraktsauditen kontrollerar nu mer än enbart textlikhet för
handgranskade parametriska typename-defaults. Ny
`tools/ned_parametric_types.py` gör för varje icke-tom, explicit
granskad literal följande kontroller:

- Den namngivna upstream-modulen finns exakt i det pinnade
  NEDXML-indexet, med förväntat **unikt** kortnamn eller exakt FQN.
- Den valda modulen har positiv inventariematch och rätt käll-SHA
  mot befintlig `NED_CONTRACTS`.
- Den kräva NED-moduleinterfacen finns och är inventariematchad.
- Modulen implementerar gränssnittet direkt eller via en kedja av
  explicit granskade, källhashpinnade modulföräldrar.
- För tomma ovillkorliga typename-defaults kontrolleras att det redan
  handgranskade gränssnittets `@omittedTypename` pekar på en
  unik hashpinnad fallback som faktiskt uppfyller gränssnittet.

Denna extra kontroll körs med **verklig native NEDXML** efter exporten,
inte via regex på NED-källtext. Maskinläsbara delresultat skrivs till
`verifiedReviewedLikeSelections` i auditrapporten. Negativa
source-only-regressionstester provar falsk interfaceimplementering,
fel hash, dubbeltydiga kandidatnamn, okänd kandidat, bruten
modulföräldra-kedja och manipulerad fallback.

**Avgränsning:** Detta certifierar endast de redan granskade
literalvalen och deras källdeklarationer. OMNeT++ kan göra
parametrisk typupplösning genom gränssnitt och uppsättning tillgängliga
moduler; generella dynamiska typename-uttryck, samtliga kompatibla
uppströmskandidater, instansspecifika overrides och faktisk skapad
runtime-modul omfattas inte. En kompilations-/source-audit-PASS
är fortfarande inte nytt native packet/event-bevis eller en
automatiskt tillåten ny Sim-adapter.

## Inre NED-typer och skuggade referenser (2026-12-09)

NEDXML:s `<types>` i en `compound-module` inventeras nu som
`innerTypes[]` på **ägande top-level-deklaration**, med namn, slag,
ägarbundet kvalificerat namn och status
`DISCOVERED_AST_NOT_EXECUTABLE`. Ny sammanräkning
`innerTypeDeclarationsParsed` hålls separat från de befintliga
top-level-deklarationernas inventarieparitet. Dubbelnamn, ytterligare
nestlingsnivåer och oväntade AST-noder underkänns i denna avsiktligt
snäva NED-källinventering.

Detta stänger en risk i `tools/ned_reference_resolution.py`:
för **vanliga, enkla** NED-typreferenser har den egna samt
förfädernas inre typer högre namnupplösningsprioritet än
`import` och paketets top-level-deklarationer. En tidigare
auditor kunde därför acceptera en importerad top-level-modul med
samma enkla namn som en faktisk inre typ. Den verifierade
källupplösningen granskar nu de lokala och ärvda inre typnamnen före
importerna; vid kollision underkänns bindningen uttryckligen.
Top-level FQN-referenser får fortfarande kräva exakt identifierad
deklaration.

Gränsen är **fail-closed**: en upptäckt inre typ är fortfarande inte
en körbar eller semantiskt fullständigt granskad Sim-modul. Detta
ändrar inte faktabindningar, INI- eller NED-rendering, runtime-
uppbyggnad eller OMNeT++:s paket-/händelselogik. Source-only-tester
prövar falsk positiv import i både lokalt och ärvt scope, tvetydiga
inner-deklarationer, otillåten nesting och manipulerade metadata.
Native-CI:s NEDXML-parser ger sedan verklig källformstäckning,
inte paketleveransbevis.

Källa: https://doc.omnetpp.org/manual/appendix-ned-ref
(Inner Types och Type Name Resolution).

## Källgranskade direkta NED-gates (2026-12-09)

Efter kontroll av den verkliga, pinnade OMNeT++ 6.4.0 /
INET 4.7.0 NEDXML-exporten finns nu 17 **explicit
handgranskade** fullständiga, direkta gatesignaturer i
`sim/ned_gate_contracts.py`. För varje deklaration pins
modellens fullständiga namn, käll-SHA-256, NED-slag och exakt
direkt portuppsättning. Varje gate binder namn, riktning
(`input`, `output`, `inout`), skalär/vektor-flagga samt
deklarerat storleksuttryck inklusive `None` för ospecificerad
vektorstorlek.

`tools/audit_ned_gates.py` verifierar mot samma verkliga
NEDXML-index som den befintliga kontraktsauditen och avvisar
ändrad riktning, fel vektorflagga, annorlunda storleksuttryck,
saknade/extra/dubbla portar, fel källhash och ogiltig
inventariematch. Resultaten ingår i
`reviewed-contract-audit.json` som
`directGateContractsChecked` och `verifiedDirectGateShapes`.
Kontrakten täcker bl.a. `PingApp`, `UdpBasicApp`,
`TcpSessionApp`, `IpApp`, `IpSocketIo`,
`SinkApp`, `OmittedPacketFlow`,
`IActivePacketSource`, `IPassivePacketSink`,
`MessageDispatcher`, `EthernetSwitch`,
`LinkLayerNodeBase`, `IEthernetNetworkNode`
och `AccessPoint`.

Det är **direkta NED-deklarationer**, inte det effektiva
portutbudet efter ärvning eller tilldelning i en submodul.
Vektorstorlek `None` betyder för en vektorgate
*ospecificerad vid deklarationstillfället*; det är inte
storlek 0 eller en skalär gate. Det finns ännu inga
automatiska nya kopplingar i Sim, inga bekräftade
instansspecifika portantal, och ingen utökad protokoll-
eller eventmotorfunktionalitet. Negativa syntetiska tester
verifierar att manipulerade gate-scheman förkastas; native-CI
verifierar de 17 **verkliga** källformerna.

Relevant OMNeT++ 6.4-specifikation:
https://doc.omnetpp.org/manual/appendix-ned-ref (Gates),
https://doc.omnetpp.org/manual/ch-ned-lang (Gates).

## Fullständigt källgranskade NED-gates genom arv (2026-12-09)

Det native NEDXML-baserade granskningssteget har utökats från
*endast direkta* portar till en separat, försiktigt avgränsad
projektion av **ärvda, deklarerade gates**. Nya
`sim/ned_effective_gate_contracts.py` beskriver fyra uttryckligen
granskade root-to-owner-kedjor för:
`inet.applications.tcpapp.TcpEchoApp`,
`inet.node.inet.StandardHost`,
`inet.node.inet.AdhocHost` och
`inet.queueing.common.OmittedPacketFlow`.

`sim/ned_gate_contracts.py` omfattar nu **29 kompletta direkta
NED-gate-kontrakt**, även de tolv granskade mellanliggande
föräldratyperna med tom portlista. Att ha tomma, hashpinnade
deklarationer är viktigt: att bara gå direkt till
`LinkLayerNodeBase` eller `TcpServerHostApp` utan att kontrollera
mellanliggande klasser skulle kunna missa nya portar eller en
ändrad föräldrakoppling.

`tools/audit_ned_effective_gates.py` kräver i varje led:
- lyckat befintligt granskningstest av *alla direkta* portar
  och SHA-/inventariematch mot native NEDXML,
- källupplöst `extends` exakt till den granskade föregångaren,
- en rot utan vidare NED-förälder och utan saknade mellanled,
- inga cykler, dubbla eller tyst överlagrade portnamn,
- samma fullständiga slutliga ärvda **källsignaturer** som de
  separat granskade förväntade signaturerna.

Resultaten finns under
`inheritedGateContractsChecked` och
`verifiedInheritedGateShapes` i den befintliga
`reviewed-contract-audit.json`. Källbeviset särskiljer
vilken NED-klass som deklarerat respektive gate med
`declaredBy`. Nya negativa tester underkänner falsk
källhash, saknade föräldrar, förändrad typupplösning,
försvunnen/extra port, tvetydig arvskedja, namnkonflikt
och portöverladdning som inte har separat granskad semantik.

**Gräns:** detta är endast slutet, källgranskat
*deklarerat* portutbud i dessa fyra arvskedjor, inte
OMNeT++-runtime-antalet gate-instansvektorer.
`numEthInterfaces`, `numWlanInterfaces`,
`numPppInterfaces` och ospecificerade vektorantal är
fortfarande symboliska. NED-`gate++`, parametrar,
submodulanslutningar, portarnas faktiska länkstatus,
INET-paketleverans och fler körbara Sim-adaptrar omfattas
inte. En eventuell portomdeklaration som i NED har en
särskild semantik underkänns i denna revision tills den
fått ett explicit separat granskat kontrakt.

Källspecifikation: https://doc.omnetpp.org/manual/ch-ned-lang
(Gate Declarations och Inheritance).

## Källbundna storleksuttryck för NED-gate-vektorer (2026-12-09)

Nästa steg efter de kompletta, granskade NED-gate-arvskedjorna
är **storleksparametrarnas deklarerade källproveniens**, INTE
ett antaget antal faktiska gate-instansportar.

`sim/ned_gate_vector_size_contracts.py` binder nio särskilt
granskade vektorgates från `StandardHost`, `AdhocHost`,
`EthernetSwitch` och `AccessPoint` till NEDXML:s
ursprungliga, typade `int`-parameternamn och respektive
ordagranna källtext för `default(...)`-uttryck längs
den granskade typföräldrakartan. Två viktiga fall:

- `LinkLayerNodeBase` deklarerar
  `numWlanInterfaces = 0` som ett `int`-standarduttryck.
  `WirelessHost` deklarerar ett nytt, otypat standarduttryck
  `numWlanInterfaces = 1`, vilket finns i `AdhocHost`-
  arvskedjan men inte i `StandardHost`-arvskedjan.
- `AccessPoint.ethg[]` saknar explicit
  gate-`vector-size`-uttryck. Det kan inte behandlas
  som en skalär gate eller som en nollstor vektor.

`tools/audit_ned_gate_vector_sizes.py` kräver i varje
verifierat fall komplett root-to-owner-proveniens från
`tools/audit_ned_effective_gates.py` eller en självständig
root-typ med direkt källgranskade gates. Den kontrollerar
NEDXML:s exakta symbol, första typade `int`-deklaration,
senare otypade assignments, originaltext och
`isDefault` i varje led. Oväntade omdeklarationer,
dubblerade storleksparametrar, fel gate-form, förändrade
standardtexter och bortfall av granskad arvskedja
underkänns i befintliga native-CI. Resultatet lagras
under `gateVectorSizeSourceContractsChecked` och
`verifiedVectorSizeSourceExpressions`.

**Skilj källans standarduttryck från runtime:**
En granskad `expressionText="0"` eller `"1"` är
källtext, **inte** ett uträknat antal portar på någon
instans. Resultatet har alltid
`evaluatedInstanceGateCount: null`.
Konfigurationsspecifika `omnetpp.ini`-overrides,
instansens submodulparametrar, `gate++`, dynamiska
gateresizningar och kopplingar kan påverka verkliga
portantal och omfattas ännu inte. Ingen produktadapter
får därför använda dessa källstandarder som slutgiltiga
runtime-kontakter utan ett senare separat, verkligt
native OMNeT++-instansbevis.

## Native OMNeT++ gateSize(), gate++ och anslutna portpar (2026-12-09)

`sim/observers/cpp/GateVectorSizeProbe.cc` är en Sim-ägd
**C++-observatör**, byggd separat mot den SHA-pinnade OMNeT++ 6.4.0 /
INET 4.7.0-motorn. Den kör ett äkta händelsebaserat prov efter
nätverksinitiering. Den läser `cModule::gateSize(...)` samt
`cGate::isConnectedOutside()` för de två halvorna i varje
`hostB.ethg[]`-portpar. Värdena skrivs till native `.sca`;
inga NED-defaultsträngar konverteras till påstådda instansstorlekar.

Den befintliga, källgranskade infrastrukturnät-fixturen används i
**fyra separata native-instansieringar**. Alla har samma
`accessPoint.ethg[0] <--> Eth100M <--> hostB.ethg[0]`-kabel,
samma övriga noder, radiomiljö, applikationer och simuleringskonfiguration.
Varje variant har en uttryckligt granskad enda skillnad:

1. **Explicit 1:** submodulens NED anger `hostB.ethg[1]`.
2. **Explicit 2:** samma deklaration ändras till `hostB.ethg[2]`;
   den extra porten saknar avsiktligt kabel.
3. **Instansparameter 2:** ingen explicit storlek i
   `hostB`-submodulens NED; endast
   `*.hostB.numEthInterfaces = 2` tillkommer i `omnetpp.ini`.
4. **`gate++`:** ingen explicit storlek i submodulens NED;
   den enda kabelförbindelsen använder `hostB.ethg++`.
   Motorn väljer/expanderar gate-vektorn vid nätbyggnad.

Alla fyra använder `connections allowunconnected` för att inte
skapa en falsk kabel till en ledig gate. Native-C++-beviset
måste ge följande sju skalärer för respektive nätinstans:

| Native observation | Explicit 1 | Explicit 2 | Parameter 2 | `gate++` |
| --- | ---: | ---: | ---: | ---: |
| `hostB.ethg` (portar) | 1 | 2 | 2 | 1 |
| `hostB.ethg.connectedPairs` | 1 | 1 | 1 | 1 |
| `hostB.ethg.unconnectedPairs` | 0 | 1 | 1 | 0 |
| `hostB.pppg` | 0 | 0 | 0 | 0 |
| `hostA.radioIn` | 1 | 1 | 1 | 1 |
| `accessPoint.radioIn` | 1 | 1 | 1 | 1 |
| `accessPoint.ethg` | 1 | 1 | 1 | 1 |

`tools/verified_native_gate_counts.py` verifierar strikt namn,
rätt ägarmodul, sju unika heltalsvärden och att endast den
väntade portstorleken/lediga porten skiljer fallen åt.
`tools/run_v3_gate_vector_runtime.py` binder varje körning till
ren Git-commit, pinnad motor och faktiska library-loads,
källor och SHA-256 för C++-bibliotek, genererad NED/INI,
original-`.sca` och loggar.

**Separat offline-återspelning**:
`tools/replay_native_gate_vector_evidence.py` läser de fyra
originalfallen direkt ur CI-artefakten. Den avvisar bland annat
saknade/symlinkade/överskridna filer, ändrade SHA-256,
annan nätidentitet, avvikande NED/INI-muteringar,
utbytt observer-bibliotek, saknade/förfalskade scalars och
en offentliggjord rapport som inte kan rekonstrueras från
råfilerna. Återspelningen kräver **inte** omkörning av motorn;
den är därför verifiering av rådata, inte ett andra
oberoende motorutförande. Både motorkörning och replay måste
passera innan resten av `Pinned v3 engine proof` körs.

**Bevisgräns:** De fyra observationerna gäller endast
dessa specifika instansnät. Att NED kan hantera
`gate++` generellt enligt OMNeT++-specifikationen innebär
inte att Sim redan kan utvärdera godtyckliga
NED-/INI-storleksuttryck, bygga andra topologier
eller garantera länkpolicyer i produktens UI.
De tidigare granskade symboliska källkontrakten har
fortfarande `evaluatedInstanceGateCount: null`.
Ingen ny produktnod eller nytt protokoll införs av observatören.

Referens: https://doc.omnetpp.org/manual/appendix-ned-ref
(Connections, gate++ och inout-gate-par).

## Exekveringsgrind för källgranskade NED-portformer (2026-12-09)

Produktens exekveringsvalidering för fysiska och riktade
NED-portar har kopplats till tidigare SHA-/native-granskade
deklarationer, utan att förväxla katalogtäckning med universellt
stöd. `sim/reviewed_ned_gate_shapes.py` tillämpar följande:

- För `StandardHost`, `AdhocHost`, `TcpEchoApp` och
  `OmittedPacketFlow` med **fullständigt källgranskad
  arvskedja** verifieras att portnamnet finns och att
  riktning och skalär/vektor-form är exakt de granskade.
  Den fullständiga granskningen styrker även frånvaron av
  andra deklarerade gates på just dessa typkedjor.
- För källgranskade **direkta** portdeklarationer på bl.a.
  `EthernetSwitch`, `AccessPoint`,
  `ActivePacketSource` och `PassivePacketSink` verifieras
  endast de namn som faktiskt är direkt granskade; ett
  olistat namn får **inte** tolkas som bevis för att
  eventuella ärvda portar saknas.
- Övriga NED-typer förblir täckta endast av sina redan
  versionpinnade, native-testade adapterregistreringar.
  Returstatus `NO_COMPLETE_NED_SOURCE_GATE_CLAIM`
  betyder *inte* att porten existerar och ger aldrig
  en ny exekveringsrättighet.

`sim/physical_bindings.py` kräver fortfarande exakt
`PHYSICAL_PORTS`- eller `DIRECTED_GATES`-adapter,
med NED-version, mediatyp, riktning och vektorform;
den nya källgranskningen är en **extra oberoende
begränsning efter adaptermatchning**, inte en ersättning
eller ett nytt modellbevis. En uppfunnen `StandardHost`-
Ethernet-port eller en adapter som försöker behandla
`radioIn[]` som ett `inout`-Ethernet-kabeluttag avvisas.
Även en scalar `out` på `ActivePacketSource` kan inte
bytas ut mot en vektorgate genom att redigera
adapterregistreringen.

`tests/test_reviewed_ned_gate_shapes.py` innehåller
positiva kontroller, manipulerade adapterkontrakt,
fel riktning/vektorform, saknad gate på fullständig
arvskedja, stöd för partiellt granskade typer,
förhindrad versionsförväxling och avvisande av
dubbla källkontrakt.

**Begränsning:** Den nya validatorn utvärderar inte
NED-parameteruttryck, löser inte nya (ogranskade)
arvskedjor, lägger inte till stöd för nya adaptrar och
garanterar inte vid drift hur många portar som instansieras.
Det tidigare beviset med fyra verkliga
`gateSize()`/ `gate++`-nät är separat.

## Konflikter mellan explicita gate-längder och instansparametrar (2026-12-09)

Sims finala `EngineIR` använder nu
`sim/gate_size_authority.py` för en **snäv, källgranskad
konfliktkontroll** mellan två uttryckliga ursprung för
samma NED-gate-vektor:

- Exempel: `StandardHost.ethg[1]` med ett separat
  **författat** `numEthInterfaces = 2` i modulens NED-
  parametermapp eller dess exakt modulriktade
  `omnetpp.ini`-inställning avvisas som
  `CONFLICTING_GATE_SIZE_AUTHORITY`.
- En direkt författad parameter som är lika med
  den uttryckligt angivna gate-längden accepteras
  endast om det är ett faktiskt Python-`int` (inte
  `bool`, flyttal, numerisk text eller NED-stränguttryck).
- Om källmodellen **inte** anger en explicit gate-längd
  antas inget instansportantal från parametertext,
  standardvärde eller INI. Detta är förenligt med det
  tidigare native-verifierade scenariot där `hostB`
  saknar en explicit `ethg[]`-storlek och
  `*.hostB.numEthInterfaces = 2` styr instansen.
- Wildcard-INI med samma *direkta* storleksparameter
  och samtidigt explicit gate-längd avvisas som
  `AMBIGUOUS_GATE_SIZE_AUTHORITY`: Sim kan ännu
  inte bevisa vad alla OMNeT++-wildcards faktiskt
  matchar efter modulnamnsprojicering.
- Endast de `NED_GATE_VECTOR_SIZE_CONTRACTS` som
  redan verifierats mot pinnad INET 4.7.0-källa
  omfattas. `AccessPoint.ethg[]` utan
  `sizeExpression` och andra ogranskade NED-typer
  får **ingen härledd storleksparameter**.
- Kontroll sker efter alla adapterändringar i
  `validate_engine_ir()` för canonical v3. Den körs
  **även vid den gemensamma kompilatorgränsen** i
  `compile_document()` så att version 1 och 2 inte
  kan gå förbi säkerhetsregeln genom sina avsiktligt
  äldre projektionsvägar. Det innebär inte att
  äldre dokument nu tvingas genom hela v3-valideringen.
  INI-parametrar indexeras en gång per dokument i stället
  för en full genomgång för varje port, vilket bibehåller
  dokumentets resursbudget.

`tests/test_authored_gate_size_authorities.py` innehåller
syntetiska kontraktsfalsifieringar samt riktiga
produkt-ingångstester med `EngineIR` och
`compile_document`. Validatorn är avsiktligt
**inte** en generell NED-uttrycksevaluator, en ny
native-instansmätning, en `gate++`-allokerare eller
en fullständig OMNeT++-INI-wildcardresolver.


## Verifierade fysiska INET-kanalprofiler per mediafamilj (2026-12-10)

En upptäckt NED-`channel` är **inte automatiskt** en
exekverbar fysisk medieadapter. INET:s inventering innehåller
bland annat `inet.common.Cable`, `Eth10M`, `Eth100M`
och `Eth1G`; deras blotta existens styrker inte att
Sim har testat kombinationen med ett Ethernet- eller
PPP-gränssnitt.

`sim/physical_bindings.py` kräver nu att en fysisk Ethernet-
förbindelse använder någon av de **två explicit testade**
kanalprofilerna:

- `inet.node.ethernet.Eth100M`: körd i den pinnade
  host/VLAN/IPv4/OSPF-/infrastruktursviten.
- `inet.node.ethernet.Eth1G`: körd i den pinnade
  RSTP-/switchtopologisviten.

`network.ppp` behåller sin egen, separat
verifierade `inet.common.Cable`-profil samt uttryckliga
`datarate`- och `delay`-parametrar. En PPP-kanal kan
inte återanvändas för en Ethernet-kabel endast för att
typen är känd i NED-inventeringen, och en Ethernet-kanal
kan inte användas för en PPP-förbindelse. Det är en
**negativt bevisad produktgräns**, inte ett påstående om
att andra INET-kanaltyper aldrig fungerar i OMNeT++.

`tests/test_vendor_physical_contracts.py` testar
både de två tillåtna Ethernet-profilerna, ogiltiga byten
mellan Ethernet och PPP och ett exempel på en
**upstream-upptäckt men ännu ej produktverifierad**
kanal (`Eth10M`). Ett dokument med sådan kanal
kan fortfarande sparas och redigeras, medan
`validate_physical_execution` och `compile_document`
avvisar exekvering med `NOT_SEMANTICALLY_BOUND`;
`engine_binding_readiness` rapporterar blockeringen
utan att förändra källtopologin.

Gränsen gäller kanalvalet när en typad fysisk länk
använder en explicit NED-kanal. Den utgör inte en
universell kontroll av alla möjliga INET-kanalparametrar,
en IEEE-länkhastighetsautonegotiation eller en
automatiskt framräknad kabelmodell. Nya profiler
måste läggas till först efter separat källgranskning
och native negativ/positiv provning.


## Native-granskade kanalparametrar och dimensioner (2026-12-10)

En kanaltyp som finns i INET:s NED-inventering ger inte
automatiskt stöd för dess *parametrar* eller fysiska enheter.
`sim/channel_parameter_contracts.py` är nu en självständig,
fail-closed **exekveringsgrind**, utöver befintliga
kabeltyp-/media-/NED-gate-regler:

| Produktkanal | Tillåtna uttryckliga kanalparametrar | Avvisade exempel |
| --- | --- | --- |
| `inet.node.ethernet.Eth100M` | `{}` eller en ensam typad `delay`-duration | `datarate`, `length`, `ber`, fel enhet på `delay` |
| `inet.node.ethernet.Eth1G` | Inga (`{}`) | Samma som ovan |
| `inet.common.Cable` för PPP | Exakt `datarate` och `delay` | Saknade/extra fält, `datarate=0Mbps`, `datarate=100MB` |

För PPP måste `datarate` vara en *typad*
`quantity` med **strikt positiv** numerisk storlek
och en bit/s-enhet (`bps`, `Kbps`, `Mbps`,
`Gbps` eller `Tbps`). `delay` måste vara en
*typad* `duration` med icke-negativt värde
och en tidsenhet (`ns`, `us`, `ms`, `s`,
`min` eller `h`). Därmed kan en bytekvantitet
som `100MB` inte behandlas som `100Mbps`.
`0ms` som fördröjning tillåts. Detta är en
**strikt verifierad produktdelmängd**, inte ett
påstående att alla andra syntaxer är ogiltiga i NED.

Ethernet-kanalernas källgranskade `datarate`
är uttryckligen `100Mbps` respektive `1Gbps`
utan `default`. **Endast `Eth100M`** får
därutöver nu en valfri, explicit och typad
`delay` som `{"type":"duration","value":"5ms"}`.
Den verkliga INET-instansen har observerats med
både standardvärdet och exakt `5ms`;
produktens separata v3-körning måste dessutom
bevisa end-to-end UDP-mottagning från ett författat
dokument. Andra giltigt typade tidsvärden accepteras
som begränsat produktgränssnitt, men inga sådana
andra värden har individuellt verifierats i native-
körningen. **`Eth1G`** tillåter fortfarande inga
författade kanalparametrar. Även legitima men hittills
**oprovade** upstream-möjligheter (t.ex.
`EthernetLink.length`) förblir dokumenterbara men
**inte exekverbara** tills de fått separat
native- och negativkontroll.

Kontrollen körs både i `validate_physical_execution()`
för v3-källdokument och i den gemensamma
`compile_document()`-vägen för direkt deklarerade
`ethg`-/`pppg`-kablar i v1/v2/v3.
Källan kan fortfarande sparas och redigeras;
`engine_binding_readiness` rapporterar då
`UNVERIFIED_CHANNEL_PARAMETER` i stället för att
förändra innehållet.

### Upstream NEDXML-proveniens

`sim/ned_channel_source_contracts.py` och
`tools/audit_ned_channels.py` kontrollerar nu fyra
exakta, käll-SHA-pinnade NED-deklarationer i native
`tools/audit_ned_contracts.py`:

- `inet.common.Cable` ärver NED-`DatarateChannel`,
  vilket kan ses i dess direkta `extends`/import.
- `inet.node.ethernet.EthernetLink` ärver
  `Cable` och definierar `length` samt ett
  `delay`-uttryck beroende av längden.
- `inet.node.ethernet.Eth100M` och `Eth1G`
  ärver `EthernetLink` och ger direkt, icke-default
  `datarate` på `100Mbps` respektive `1Gbps`.

För varje deklaration måste även källans SHA-256,
fullt deklarationsnamn, filväg, `channel`-typ,
direkta parametrars exakta namn, typ,
standardmarkering och uttryck samt
frånvaro av tillkomna direkta gates/submoduler
fortfarande matcha upstream NEDXML.
`tests/test_audit_ned_channels.py` ändrar
dessa fält avsiktligt för att säkerställa att
drift eller förfalskning gör huvudrapportens
`passed` till `false`.
`tests/test_channel_parameter_contracts.py`
kontrollerar produktens negativa exekveringsfall.

**Viktig bevisgräns:** `ned.DatarateChannel` är
en inbyggd OMNeT++-deklaration och ingår inte i
detta INET-NEDXML-index. Den direkta
NED-källgranskningen certifierar därför *inte*
hela dess ärvda parameterenheter eller varje
runtime-värde. Produktpolicyn för PPP bygger
även på separata godkända native-körningar av
`Cable` med uttryckliga `datarate`/`delay`.
Detta introducerar inga nya kanaltyper eller
automatiska enhetskonverteringar i Sim.


## Oberoende native-instansprov av Eth100M delay (2026-12-10)

Produktens policy tillåter nu **en** författad,
typad kanalparameter på **`Eth100M`**: valfri
`delay` med icke-negativ tidskvantitet. `Eth1G`
är oförändrat spärrad. Att
`EthernetLink`-NED innehåller en `delay`-parameter
räckte inte ensamt: en faktisk instans och en
separat produktgenererad körning krävdes.

Ett separat **forskningsprov** finns därför i
`tools/run_v3_eth_delay_native.py`. Det bygger den
kompilerade `EthernetChannelDelayProbe` mot den exakt
pinnade OMNeT++ 6.4.0/INET 4.7.0-motorn och kör två
oberoende instansnät från samma positiva
AP→Ethernet-host/Wi-Fi UDP-fixtur:

1. **Baseline:** ursprunglig produktgenererad
   `Eth100M` utan författade kanalparametrar.
   Källans `EthernetLink.length=10m` förväntas
   ge `delay=0.00000005s` (50 nanosekunder).
2. **Kontrollerad native-intervention:** exakt
   en NED-textändring,
   `Eth100M { delay = 5ms; }`, på samma
   `accessPoint.ethg[0]`–`hostB.ethg[0]`-kabel.
   Detta är först en *testexklusiv* modifiering av
   genererad NED, skild från produktkällan.

Observatören läser i båda riktningarna den
verkliga `cDatarateChannel`-instansens
`getDelay()` och `getDatarate()` och
skriver exakt fyra `.sca`-scalars med
`recordScalar`. Den **avslutar inte** simuleringen:
originalets `hostB.app[0]` måste också
rapportera minst fyra verkligt mottagna
UDP-paket i båda testfallen.

`tools/verified_native_eth_delay.py` verifierar
en tvåfallsmatris: båda kanalerna måste
rapportera `100000000 bps`, baseline ska visa
50 ns, interventionen 5 ms, lika värden i
båda riktningarna samt fortsatt UDP-mottagning.
Den vägrar duplicerade, saknade, felägda,
negativa och icke-finita scalars.

Därefter tar samma CI-steg ett **separat författat
v3-dokument** med `channelParameters.delay` satt till
`{"type":"duration","value":"5ms"}`. Produktens vanliga
`validate_document()`, `compile_document()` och
`run_scenario.py` måste då generera exakt den
samma NED-`Eth100M { delay = 5ms; }`-assignmenten
och genomföra en riktig pinned INET UDP-körning
med positiva, SHA-återspelade mottagarscalars.
`tools/run_v3_mixed_integration._verified_case`
kontrollerar manifest, ren källa, motoridentitet
och separat originalbevis. Enbart källtext eller
enbart det fristående observerexperimentet duger
alltså inte för produktpåståendet.

Därefter läser
`tools/replay_v3_eth_delay.py` original-`.sca`,
NED, INI, native-loggar, observer-källan och
det kompilerade `.so`-biblioteket, avvisar
ändrade SHA-256 och kontrollerar att **hela**
NED-filen endast skiljer i en enda
explicit `delay`-assignment. INI måste vara
byteidentisk mellan nätverken.
`tests/test_verified_native_eth_delay.py` innehåller
syntetiska, falsifierande tester men gör inga
påståenden om native packet delivery på egen hand.

**Bevisgräns:** Native-observationen verifierar
instansierat kanalvärde och positiv UDP-mottagning
på just två nät. Det är inte ett bevis för exakt
per-packet latency, jitter, köbeteende eller
varje möjlig Ethernet-kanalparameter.
Käll-SHA- och rådataverifiering återspelar
originalbevis, inte en andra motorkörning.
Den uppmätta `5ms`-modellen ligger nu till grund
för ett **snävt exekverbart produktundantag** för
typad `Eth100M.delay`. Alla andra författade
Ethernet-kanalfält och `Eth1G`-overrides fortsätter
vara spärrade. Den slutliga sammanlagda CI-körningen
på den aktuella PR-HEAD måste vara grön innan
implementationen räknas som verifierad.


## Forskningsgrind för Eth1G (2026-12-10)

Det separata `tools/run_v3_eth1g_delay_native.py` återanvänder
samma kompilerade `cDatarateChannel`-observatör men arbetar med
en **produktkompilerad grundtopologi med `Eth1G`**. Två skilda
native-nät prövas: orörd `Eth1G` samt en exklusiv
forskningsintervention `Eth1G { delay = 5ms; }`.
Den rådatabundna tvåfallsgrinden kräver **1 000 000 000 bit/s**,
50 ns grundfördröjning respektive 5 ms, båda fysiska
riktningarna och minst fyra verkligt mottagna UDP-paket per körning.

`tools/replay_v3_eth_delay.py` kräver fortfarande exakt
samma INI och endast **en** NED-förändring mellan körningarna.
Den verifierar åter source-SHA, observerbibliotekets SHA, native
scalar-ägarskap och hastigheten för **rätt** kanalprofil.
De syntetiska 1G-adversarialtesterna i
`tests/test_verified_native_eth_delay.py` är endast regressionsprov,
inte native-evidens.

**Behörighetsgräns:** `Eth1G.delay` får ännu inte
anges som körbar produktparameter; endast forskningsprovet
utökar täckningen. Även vid fullständigt grön CI kvarstår
behovet av separat produktförfattad, självständigt återspelad
`Eth1G.delay`-körning innan en sådan adapter får öppnas.
Detta mäter instansierad kanalfördröjning, **inte** verklig
paketlatens eller jitter.

## Eth1G.delay: författad produktkörning krävs (2026-12-10)

Efter att två körda `Eth1G`-kanalinstanser och deras SHA-bundna
återspelning passerat på föregående HEAD `50bac534` omfattar
produktens exekveringsgrind **endast** en extra valfri, strikt typad
parameter: `Eth1G.channelParameters.delay` med NED-duration.

Den utökade `tools/run_v3_eth1g_delay_native.py` kräver i samma
CI-flöde dels de redan separata tvåvägsmätningarna (exakt
1 000 000 000 bit/s, default 50 ns kontra testexklusiva 5 ms,
faktisk INET UDP-mottagning), dels en **tredje, skild**
verklig INET-körning från produktens **författade v3-dokument**.
Den tredje körningen får inte manipulera NED efter kompilering;
den måste generera `Eth1G { delay = 5ms; }` genom den ordinarie
`validate_document()`–`compile_document()`-vägen. Det
existerande `_verified_case`-kontraktet kräver positiva UDP-scalars,
rent samma-commit-källträd, SHA-ägda originalfiler och separat
`verify_evidence.py`-replay innan PASS. Produktens typed source
och dess testbevis finns i det ursprungliga native-bevisarkivet.

Negativa `tests/test_channel_parameter_contracts.py` håller
`datarate`, `length`, `ber`, fel typ och olämpliga enheter
spärrade på både `Eth100M` och `Eth1G`; strukturellt giltiga v2/v3-källfakta kan fortsatt lagras utan
att otillåtna kablar får köras. Ogiltiga generiska typed-literals
avvisas däremot redan av dokumentvalideringen.

**Bevisgräns:** Den nya produktgrinden och native-replay är
inte bevis på uppmätt **per-paketfördröjning**, jitter eller varje
möjligt kanalparametervärde. Inga andra Ethernet-fält,
kanaltyper eller vendor-profiler släpps fram automatiskt.
Implementationen får inte beskrivas som CI-verifierad förrän
alla tre flöden på **exakt denna nya commit** har PASS.

## Separat oberoende produkt-originalreplay (2026-12-10)

Tidigare verifierade det fristående `replay_v3_eth_delay.py` endast
de två forskningskörningarnas råa kanalinstans-scalarvärden och källfiler.
Den tredje, produktförfattade v3-körningen kontrollerades självständigt
inne i native-runnern via `_verified_case`, men inte i det efterföljande
**separata** replay-steget. Ett påstående om hela produktbevisets
oberoende återspelning från just den separata CLI-kontrollen var därför
för starkt.

Nu kräver den separata kontrollen även `--engine-root` och återläser
originalets `product-authored-.../document.json`,
`expectations.json`, `source-document.json`, `source-expectations.json`
och det enda originala `scenario-*/manifest.json`. Källinnehållet måste
överensstämma **exakt** med den granskade positiva v3-infrastrukturfixturen
och en enda typad `Eth100M.delay` respektive `Eth1G.delay=5ms`;
ordinarie kompilator måste generera motsvarande NED-kanal.
Den angivna originalmanifest-SHA:n, samma commit, positiva
`CUSTOM_ASSERTIONS_PASSED`, rena arbetsträdet, råfilhasharna och
förväntade assertions måste alla återfås. Till sist körs
`verify_evidence()` självständigt mot den SHA-pinnade motorn och
alla arkiverade original; dess returvärde måste vara identiskt med
rapportens tidigare `independentReplay`.

Syntetiska adversariella tester täcker borttaget/förfalskat produktbevis,
ändrade källdokument, avvikande replay och symlänkad manifestfil.
Detta är en **andra verifiering av samma råa körning**, inte en andra
native-motorexekvering, och fortfarande inte uppmätt paketlatens.


## Verkliga paketvisa UDP-fördröjningsvektorer (2026-12-10)

I SHA-bevarat råbevis från den tidigare godkända pinnade motormatrisen
finns källans \`hostA.app[0].packetSent:vector(packetBytes)\` och
mottagarens \`hostB.app[0]\`-signaler \`packetReceived:vector(packetBytes)\`,
\`endToEndDelay:vector\` och \`rcvdPkSeqNo:vector\`. De fyra
ursprungliga ETV-vektorerna innehåller 36 UDP-paket vardera, sekvens
0–35. Den tidigare godkända native-körningen visade:

- \`Eth100M\`: 0.000094503426 s → 0.005094453426 s.
- \`Eth1G\`: 0.000083415426 s → 0.005083365426 s.

För varje matchad sekvens i respektive tvåfallsmatris är ökningen
**0.004999950 s**, skillnaden mellan 5ms och 50ns standardkanal.
Detta är en faktisk mätning av applikationens UDP-end-to-end-delay
över Wi-Fi-brygga **och** Ethernet. Det är inte en mätning av
enbart fysisk kabeltransittid eller allmän protokollkausalitet.

\`tools/replay_v3_eth_packet_delay.py\` är ett ytterligare, separat
obligatoriskt CI-steg för **vardera** Ethernet-kanalen. Det kräver
att hela föregående originalbevis passerar
\`replay_native_eth_delay_evidence\`, att \`.vec\` och \`.vci\`
finns på exakt tillåtna platser och att deras SHA-256 överensstämmer
med nativerunnerns **samtidigt incheckade** resultatrapport.
\`sim.sca.inspect_vector_results\` granskar dessutom verkliga
vector-index-block och samtliga råsamples.

Den snäva paketgrinden läser själv ursprungliga ETV-tider och
sekvensnummer, kräver exakt 36 källsändningar och 36 mottagningar,
unika sekvenser 0–35, exakt 100 bytes per paket, tre mottagarsignaler
i samma OMNeT++-event, att mottagningstid minus sändningstid
överensstämmer med observerad end-to-end-livstid och att källans
sändningstider är lika mellan baseline och interventionsnätet.
**Varje** sekvens måste visa 0.004999950 s ökning inom en
10^-10 s kontrollerad numerisk tolerans. Negativa syntetiska tester
avvisar saknade/förfalskade sekvenser, falska mottagartider,
förändrat sändschema, felaktiga bytes och ägarskap.

Denna observation är ett **differentiellt paketmått på en enda
pinnad topologi och trafikfixtur**; andra Ethernet-parametrar,
jitter, kö- och förlustbeteenden samt generella dataplanvägar
är fortfarande inte påvisade. Grinden räknas inte som verifierad
för ny HEAD förrän just den commitens fullständiga CI är grön.
