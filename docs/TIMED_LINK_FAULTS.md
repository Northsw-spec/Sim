# Tidsstyrt kabelavbrott och återanslutning

Datum: 2026-12-06. Draft PR #3. En INET-motor, en gemensam diskret händelsetidslinje.

## Versionsstyrd domänsemantik

`network.fault.link-down@2` och `network.fault.link-up@1` är fakta ägda av en explicit fysisk länkrelation, med `data.at` som simuleringstid. En och samma INET 4.7.0-adapter emitterar ScenarioManager-kommandon. Återanslutning använder kabelns ursprungliga EngineIR-källport, målport och NED-kanaltyp, inte ett gissat modulpar.

Tillståndssekvensen är strikt up -> down -> up. Samtidiga övergångar på en kabel, dubbla avbrott och återanslutning utan avbrott avvisas innan motorkörning. Modulpar-disconnect kräver en entydig länk utan parallella kablar. Återanslutning med egen kanalparameter avvisas eftersom återställning av sådana attribut saknar verifierad adapter. Scriptägarskap och explicit ScenarioManager förblir obligatoriska. Äldre link-down@1 är fortsatt dokument-only.

## Adversariell råmotorevidens från första återanslutningstestet

Commit `0f086a0` har Static CI PASS, men **pinned real-engine FAILED**. Originalfallet skickade 10 ICMP-prober vid 35–44 s. Grundfallet mottog 10, avbrottsfallet mottog 4 och återanslutningsfallet mottog också 4. Analys av `General-#0.vec` visar att router R1 åter fick Ethernet-paket direkt efter 41 s, medan router R2 tappade återvändande IPv4-paket med `packetDropNoRouteFound`. Detta visar återställd fysisk transport men ännu inte återställd routing.

Ett observationsfönster som slutar 45 s bevisar därför inte att OSPF/forwarding återkonvergerar eller att själva återanslutningskontraktet ger återställd applikationsleverans. Den korrigerade försöksdesignen behåller identiska noder, portar, OSPF/ICMP-fakta, fysiska länkar och seed mellan tre körningar, men utökar **alla tre** till `simTimeLimit=110s` och PingApp 35–95 s. Kontrollfallens skillnader är fortfarande enbart de deklarerade felhändelserna. Återanslutningsfallet kräver nu att `pingRxSeq:count > 4`, vilket innebär ett paket efter återanslutningen, och minst 50 skickade prober. Grundfallet ska fortsatt ge 0 % förlust.

**Det nya upplägget är en hypotes som måste kontrolleras av den verkliga motorn på exakt ny HEAD.** Om ingen återställd trafik observeras är återanslutning ännu inte funktionellt godkänd. Oberoende råfilsevidensreplay och positivt bevis för varje körbar faktatyp krävs.

Nodkrasch/återstart, kanaldegradering, explicit OSPF-konvergenstid, återställda specialkanalparametrar och parallella kablar är fortfarande ej implementerade. Referens: https://inet.omnetpp.org/docs/4.7/api/types/inet.common.scenario.ScenarioManager.html
