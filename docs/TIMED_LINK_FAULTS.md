# Tidsstyrt kabelavbrott och återanslutning

Datum: 2026-12-06. Draft PR #3. En INET-motor, en gemensam diskret händelsetidslinje.

## Versionsstyrd domänsemantik

`network.fault.link-down@2` och `network.fault.link-up@1` är fakta ägda av en explicit fysisk länkrelation, med `data.at` som simuleringstid. Samma INET 4.7.0-adapter emitterar ScenarioManager-kommandon. Återanslutning använder kabelns ursprungliga EngineIR-källport, målport och NED-kanaltyp, inte ett gissat modulpar. Tillståndet måste gå up -> down -> up. Parallella kablar utan gate-specifik disconnect och egna återanslutningskanalparametrar avvisas innan körning. Legacy `link-down@1` är dokument-only.

## Oberoende fysiskt återanslutningsbevis

För att isolera kabelns fysiska semantik från brister i OSPF-konvergens används fem verkliga INET-testfall med samma simuleringsfrö: (1) ursprungligt OSPF/ICMP utan fel, (2) OSPF/ICMP med brytning vid 39s, (3) direktkopplade värdar med IPv4/ICMP utan fel, (4) samma direktlänk med brytning 39s och (5) samma direktlänk med brytning 39s och återanslutning 41s. Varje kontrollpar har identiska faktatyper, topologi, tid och frö förutom sina felhändelser. Direktlänksfallet kräver minst 20 mottagna ping efter att bara fyra kunde levereras före kabelavbrottet och minst 50 skickade paket. Det är ett verkligt applikationsutfall, inte att enbart XML producerats.

De två tidigare INET-experimenten för OSPF/ICMP (på `0f086a0` och `5a28972`) visar ett separat kvarstående problem: R1 tar emot nya Ethernet-paket efter länkåterkomst, men R2 får `packetDropNoRouteFound`, och ingen ping returneras till H1 trots observation ända till 95s. Exempel: på `5a28972` finns 59 mottagna Ethernet-paket på R1 accessport men 54 no-route-droppar på R2. **OSPF-route-recovery är därför uttryckligen inte implementerad eller verifierad.** Inget generellt löfte om routingkonvergens får härledas ur den direkta fysiska feltestsviten.

Den nya femfallsmatrisen är ett acceptanskrav, **inte motorgodkänd förrän pinned real-OMNeT++/INET-jobbet och dess oberoende SHA-verifierade råevidensreplay passerar på exakt ny HEAD**.

Stöd för nodkrasch, återstart, kanaldegradering, parametriserade kanaler, explicit OSPF-konvergenstid och parallella kablar återstår. Referens: https://inet.omnetpp.org/docs/4.7/api/types/inet.common.scenario.ScenarioManager.html
