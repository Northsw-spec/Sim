# Tidsstyrt kabelavbrott och återanslutning

Datum: 2026-12-06. Draft PR #3. En INET-motor, en gemensam diskret händelsetidslinje.

## Versionsstyrd domänsemantik

`network.fault.link-down@2` och `network.fault.link-up@1` är fakta ägda av en explicit fysisk länkrelation, med `data.at` som simuleringstid. Samma INET 4.7.0-adapter emitterar ScenarioManager-kommandon. Återanslutning använder kabelns ursprungliga EngineIR-källport, målport och NED-kanaltyp, inte ett gissat modulpar. Tillståndet måste gå up -> down -> up. Parallella kablar binds nu per unik fysisk EngineIR-port: ScenarioManager använder explicit `src-gate` för `disconnect` och exakta båda portarna för `connect`. Två kablar mellan samma modulpar kan alltså hanteras oberoende utan att gissa en anslutning. Dubbla allokeringar av samma gate avvisas fortfarande. Egna återanslutningskanalparametrar avvisas innan körning. Legacy `link-down@1` är dokument-only.

## Oberoende fysiskt återanslutningsbevis

För att isolera kabelns fysiska semantik från brister i OSPF-konvergens används fem verkliga INET-testfall med samma simuleringsfrö: (1) ursprungligt OSPF/ICMP utan fel, (2) OSPF/ICMP med brytning vid 39s, (3) direktkopplade värdar med IPv4/ICMP utan fel, (4) samma direktlänk med brytning 39s och (5) samma direktlänk med brytning 39s och återanslutning 41s. Varje kontrollpar har identiska faktatyper, topologi, tid och frö förutom sina felhändelser. Direktlänksfallet kräver minst 20 mottagna ping efter att bara fyra kunde levereras före kabelavbrottet och minst 50 skickade paket. Det är ett verkligt applikationsutfall, inte att enbart XML producerats.

De två tidigare INET-experimenten för OSPF/ICMP (på `0f086a0` och `5a28972`) visar ett separat kvarstående problem: R1 tar emot nya Ethernet-paket efter länkåterkomst, men R2 får `packetDropNoRouteFound`, och ingen ping returneras till H1 trots observation ända till 95s. Exempel: på `5a28972` finns 59 mottagna Ethernet-paket på R1 accessport men 54 no-route-droppar på R2. **OSPF-route-recovery är därför uttryckligen inte implementerad eller verifierad.** Inget generellt löfte om routingkonvergens får härledas ur den direkta fysiska feltestsviten.

Den nya femfallsmatrisen är ett acceptanskrav, **inte motorgodkänd förrän pinned real-OMNeT++/INET-jobbet och dess oberoende SHA-verifierade råevidensreplay passerar på exakt ny HEAD**.

Stöd för nodkrasch, återstart, kanaldegradering, parametriserade kanaler, explicit OSPF-konvergenstid och parallella kablar återstår. Referens: https://inet.omnetpp.org/docs/4.7/api/types/inet.common.scenario.ScenarioManager.html

## Ny tvåkabelacceptans – 2026-12-06

En ny verklig INET-matris med **tre extra kontroller** kräver två fysiska Ethernetkablar mellan samma två värdar (`ethg[0]`/192.168.42.0/24 och `ethg[1]`/192.168.43.0/24), med varsin ICMP-prob. `network.fault.link-down@2` bryter endast sekundär kabel vid 39s; `network.fault.link-up@1` återansluter samma kabel vid 41s. Primär kabel måste fortsatt leverera minst 50 ping utan förlust i samtliga tre fall. Sekundär kabel ska visa förlust under avbrottet och minst 20 mottagna ping efter återanslutningen. Samtliga tre körningar har identisk seed, topologi, tid och protokollfakta med endast de uttryckliga felhändelserna som skillnad. 

Detta är en **acceptansspecifikation**. En ny commit är inte motorgodkänd förrän verkligt INET-jobb samt oberoende råevidensreplay passerar på exakt samma HEAD. Källstöd för portspecifik `disconnect` finns i [ScenarioManager.cc](https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/common/scenario/ScenarioManager.cc).

## Adversariell korrigering av testdesign

Första faktiska dubbelkabelkörningen på commit `14b47cd` visade att **båda PingApp-proberna gick via `eth[0]`**, medan `eth[1]` hade `txPk:count = 0` – orsakat av INET:s automatiskt genererade nätverksvägar. Enhets- och kompilatortester hade inte avslöjat detta. Motorkontrollen underkändes korrekt, och det räknas **inte** som verifierat dubbelkabelfel. Den korrigerade fixturen stänger av `Ipv4NetworkConfigurator.addStaticRoutes`, `addSubnetRoutes` och `addDefaultRoutes` för just den här topologin. Motoracceptansen kräver numera käll- och målskalärer från `eth[1].mac` på den verkliga sekundärkabeln, förutom PingApp-förlusten, så att trafik som felaktigt passerar `eth[0]` inte kan ge falskt grönt resultat. Endast en ny komplett INET- och råevidenskörning på den nya HEAD får godkänna detta.

## Adversariell cross-protokollgrind (INET 4.7.0)

Den verkliga INET 4.7.0-koden i `src/inet/routing/ospfv2/Ospfv2.cc` hanterar F_CARRIER-down med `handleInterfaceDown()`, men på F_CARRIER-up genomförs inte `INTERFACE_UP` igen. Råmotorprov har bekräftat att routing kan förbli trasig trots fysiskt återställd kabel. Enbart verifierade `link-up@1`- och OSPF-fakta **räcker därför inte för att bevisa deras sammansättning**. `sim/runtime_interactions.py` registrerar det kända undantaget som en versionerad, fail-closed adaptergrind: länkåteranslutning på en OSPF-router avvisas vid kompilering med `UNVERIFIED_PROTOCOL_COMPOSITION`, medan källdokumentet fortfarande kan lagras, redigeras och importeras. OSPF-kabelavbrott utan återanslutning och verifierad direkt IPv4-återanslutning stöds fortfarande. Grind kan tas bort först när en riktig förbättring har verifierats på samma commit med separat råevidensreplay. Källreferens: https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/routing/ospfv2/Ospfv2.cc

## Namngiven native-källa och exakta kabelhändelser (2026-12-08)

Den avslutande native-auditorn binder nu varje av de elva `v3-fault-evidence`-fallen, även obrutna baslinjer, till ett deklarerat `documentId`, seed, tidsaxel och hela uppsättningen ursprungliga `link-down@2` / `link-up@1` med händelse-ID, `ownerId` och tid. Samma ursprungliga dokument måste förekomma i rapport, SHA-bundet råmotormanifest och source-evidence. Att byta namn på ett lyckat down-only-scenario får inte längre kvalificera det som en verifierad återanslutning. Denna kontroll stärker beviskedjan men ändrar inte INET- eller OSPF-semantik.

## Parallell fysisk kabel och orelaterad riktad NED-processkedja (2026-12-08)

Den protokollneutrala `EngineIR` innehåller både `network.physical-link` (bidirectional) och `network.directed-connection` (directed). Länkhändelseadaptern jämförde tidigare källans uppsättning fysiska kablar mot **samtliga** EngineIR-anslutningar. En separat och giltig source→sink-koppling kunde därför blockera ett lokalt Ethernet-avbrott, trots att den inte var en fysisk kabel. Både adapter och oberoende källkontrakt väljer nu endast `direction == "bidirectional"` för fysisk koppling. Exakt fysisk käll-/IR-identitet och gate-jämförelse behålls; `network.directed-connection` kan inte få `link-down@2` eller `link-up@1`.

Native-felmatrisen utökas från **11 till 14** kontrollerade fall: `directed-physical-intact-baseline`, `directed-physical-down-at-39s` och `directed-physical-up-at-41s`. Den verkliga OMNeT++/INET-motorn måste i samma 110 s-simulering leverera den separata `ActivePacketSource.out --> PassivePacketSink.in`-trafiken och korrekt PingApp/IPv4-återhämtning på fysiskt Ethernet. De tre källdokumenten skiljer sig enbart i explicit `link-down@2` / `link-up@1`; seed/topologi/övriga fakta och förväntat antal paket är kontrollerade. Samtliga tre rapporteras under sina egna namngivna kontrakt, med verklig råevidens och oberoende återspelning. Fram till godkänd pinned motor-CI på exakt denna HEAD är detta ett **nytt acceptanskrav, inte ett native-bevis**. OSPF-link-up-återkonvergens förblir blockerad.

## Oberoende jämförelse mellan originalkällor i ett kontrollerat native-experiment (2026-12-08)

Den SHA-bundna originalkällan för varje av de 14 kabelscenarierna kontrolleras nu inte bara mot rätt `link-down@2` / `link-up@1`-fakta. Den globala, fristående `audit_engine_coverage.py` gör dessutom en **oberoende familjejämförelse per `documentId`**. Efter att enbart de explicita kabelhändelserna tagits bort måste baslinje, avbrott och återanslutning ha exakt samma ursprungliga källdokument i övrigt: enheter, fysiska och riktade relationer, trafik-/routingfakta, simulering, INET-inställningar och övrig metadata. Ordningen på de ordinarie fakta saknar betydelse; deras innehåll jämförs deterministiskt med kanoniskt SHA-256-fingeravtryck. Två var för sig lyckade native-körningar får alltså inte räknas som ett kontrollerat jämförelseexperiment om en extra trafikdefinition, ändrad länk, protokollinställning eller annan icke-felhändelse skiljer dem åt.

Nya adversariella tester täcker samtliga fem experimentfamiljer och falsifierar nio former av oavsiktlig källdrift. Detta är **styrkt intern jämförbarhet**, inte ett nytt bevis för OSPF-route-recovery, Cisco-fidelitet eller generellt stöd för samtliga protokollkombinationer.
