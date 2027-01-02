# Avgränsad PIM-koppling till INET 4.7.0

Sim:s PIM-DM och PIM-SM-fakta kompileras genom NetworkDocument v3. Varje
PIM-fakta kräver en `inet.node.inet.MulticastRouter` och exakt en aktiv
Ethernetport med en explicit IPv4-adress. Vanliga `Router`-noder avvisas som
ägare av PIM-fakta eftersom de saknar PIM-modulen. PIM-SM använder en gemensam
typad unicast-RP för samtliga PIM-SM-portar i grafen.

INET:s pinnade NED-definition för `MulticastRouter` aktiverar PIM och
multicast-vidarebefordran. Adaptern äger IPv4-adressfamiljen,
`PimInterfaceTable.pimConfig` och beräknade PIM-checksummor. De relevanta
NED-källhasharna kontrolleras och konkurrerande råinställningar avvisas.
Gränssnitt väljs med INET:s indexerade namn, exempelvis `eth[0]`.

## UDP-multicast

`network.traffic.udp-multicast@1` konfigurerar en INET `UdpBasicApp` med
gruppadress, UDP-port, meddelandestorlek, intervall, start- och stopptid samt
TTL. `network.service.udp-multicast@1` konfigurerar en `UdpSink` med
lyssnarport. Båda kräver en explicit referens till värdens enda aktiva,
IPv4-adresserade Ethernetport. Mottagarens port måste ha exakt en separat
`network.ipv4.igmp-membership@1` för gruppen. Varje grupp och UDP-port måste
ha både avsändare och mottagare. TTL måste vara minst 2 och nyttolasten får
vara högst 1200 byte. Statisk IPv4-routing och IGMP-frågor konfigureras med
sina befintliga fakta.

Redigeraren visar kontroller för UDP-multicast och PIM när motsvarande
adaptrar är bundna. IGMP-grupper och PIM-portar konfigureras separat.

## Verifierat beteende

Den obligatoriska native-sviten har åtta fall. Fyra kontrollerar PIM-DM och
PIM-SM Hello med två direktanslutna peerar och en ensidig kontroll för varje
läge. Fyra kör en källa, två routrar och en mottagare. I de positiva fallen
levereras sex UDP-datagram över båda routrarna. I kontrollerna saknar den
andra routern PIM och datagrammen når inte mottagaren. En oberoende återspelning
kontrollerar hashbundna råa Ethernet-PCAP-filer, checksummor, PIM Hello,
UDP-nyttolaster och leverans längs samtliga sex inspelade portar. PIM-SM-fallet
verifierar även ett (*,G) Join till en direktansluten RP.

Profilen verifierar inte PIM-SM Register, en fjärransluten RP, fullständig
grann- eller DR-status eller PIM-DM State Refresh. State Refresh avvisas när
det är aktiverat eftersom INET 4.7.0 kraschar vid den första multicasttrafiken
med den inställningen. Standardprofilen använder därför `stateRefresh=false`.

AODV beskrivs i [TYPED_AODV_BINDING.md](TYPED_AODV_BINDING.md), GPSR och DSDV
i [TYPED_MANET_BINDING.md](TYPED_MANET_BINDING.md) och MRP i
[TYPED_MRP_BINDING.md](TYPED_MRP_BINDING.md).

Static CI och Linux/INET-workflows måste passera på samma HEAD med den
råevidens som anges i [ENGINE_PROOF_COVERAGE.md](ENGINE_PROOF_COVERAGE.md).
