# MRP på INET 4.7.0

Sim binder befintliga `network.layer2.mrp@1`-fakta till INET:s
`EthernetSwitch` och `Mrp`. En ring har 3–50 switchar, en fast MRM och
övriga MRC. Domänens heltal 1–65535 kodas i de låga bitarna av INET:s
128-bitars ring-UUID. Återställningsprofilen måste vara gemensam och vara
10, 30, 200 eller 500 ms.

Varje medlem måste ha exakt två explicita fysiska länkar till andra
ringmedlemmar. Om `primary` och `secondary` anges måste de referera till
dessa portar. Utan referenser ordnas de två entydigt identifierade portarna
efter deras Ethernet-index. Accessportar påverkas inte. Flera ringar, MRA,
interconnection, CFM-länkkontroll och samtidig STP på samma switch ingår inte.
Råa parametrar som konkurrerar med den typade bindningen avvisas.

Adaptern kräver en explicit `L2NetworkConfigurator` med namnet
`l2NetworkConfigurator`. INET sköter MRP-ramar, porttillstånd och
topologiändringar. Sim:s `SimMrpRelay` ärver INET:s relay och avgränsar
klassificeringen till MRP:s MAC-adresser. INET 4.7.0:s bitvisa kontroll
klassificerar även Ethernet broadcast som MRP och hindrar då bland annat
ARP från att passera ringportar. Tillägget byggs mot den låsta motorn.

Native-provet kör en ring med avbrott och återanslutning samt en obruten
kontroll. ICMP-resultatet och de hashbundna MRP-vektorerna kontrolleras
separat. Vektorerna visar ringens och MRM-portarnas tillstånd vid tre
tidpunkter och ICMP-svar före, under och efter avbrottet. De bevisar inte den exakta paketvägen eller en garanterad
återställningstid för andra topologier.
