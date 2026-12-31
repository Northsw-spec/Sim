# Avgränsad PIM-koppling till INET 4.7.0

Sim:s PIM-DM och PIM-SM-fakta är nu versionsbundna mot INET 4.7.0 och
kompileras genom den vanliga NetworkDocument v3-adaptern. Varje PIM-fakta
kräver en `inet.node.inet.MulticastRouter` och exakt en aktiv Ethernetport
med en explicit IPv4-adress. Vanliga `Router`-noder avvisas eftersom de inte
aktiverar INET:s multicast-vidarebefordran.
PIM-SM använder en gemensam, typad unicast-RP för samtliga PIM-SM-portar i
grafen. PIM-DM behåller den uttryckliga State Refresh-inställningen.

INET:s `MulticastRouter` aktiverar PIM och multicast-vidarebefordran enligt
sin pinnade NED-definition. Adaptern konfigurerar IPv4-adressfamilj,
`PimInterfaceTable.pimConfig` och beräknade PIM-checksummor. INET:s egna
PIM-moduler skickar och tar emot protokollpaketen. Före kompilering kontrolleras
de relevanta upstream NED-källhasharna och rå PIM-inställningar med en andra
ägare avvisas. Den skriver inte `hasPim` eller `multicastForwarding` som
INI-överskrivning.

PIM-gränssnitt väljs med INETs indexerade NED-namn, exempelvis `eth[0]`.
Visningsnamnet `eth0` matchar inte PIM:s interface matcher och skulle lämna
PIM inaktivt på porten.

## Verifierat beteende

Den obligatoriska native-sviten innehåller fyra fall. PIM-DM och PIM-SM körs
med PIM på båda direktanslutna routrarna och med en kontroll där endast den
ena routern har en PIM-fakta. Varje fall bevarar en separat ICMP-baslinje.
Oberoende replay läser de hashbundna råa Ethernet-PCAP-filerna och validerar
PIMv2 Hello, IPv4-protokollnummer 103, destination `224.0.0.13`, TTL 1,
IPv4- och PIM-checksummor samt källadresser mot faktornas gränssnittsägare.

Detta är bevis för PIM Hello-konfiguration och fångade Hello-huvuden. Det
styrker inte PIM-grannstatus, DR-val, PIM-SM Join/Register/RP-träd,
multicastgruppers forwarding eller leverans av multicast-applikationsdata.
Adaptern ställer inte in `multicastForwarding` själv. PIM:s dataplan kräver
ett eget typed enablement-kontrakt och ytterligare nativefall innan sådana
beteendepåståenden kan göras.

Editorns PIM-portkontroller blir tillgängliga genom samma maskinläsbara
faktakatalog och adapterregister. AODV beskrivs i [TYPED_AODV_BINDING.md](TYPED_AODV_BINDING.md). GPSR och DSDV saknar ännu adapter. MRP beskrivs i
[TYPED_MRP_BINDING.md](TYPED_MRP_BINDING.md).
