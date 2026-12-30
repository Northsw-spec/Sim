# Avgränsad PIM-koppling till INET 4.7.0

Sim:s PIM-DM och PIM-SM-fakta är nu versionsbundna mot INET 4.7.0 och
kompileras genom den vanliga NetworkDocument v3-adaptern. Varje PIM-fakta
äger en Router och exakt en aktiv Ethernetport med en explicit IPv4-adress.
PIM-SM använder en gemensam, typad unicast-RP för samtliga PIM-SM-portar i
grafen. PIM-DM behåller den uttryckliga State Refresh-inställningen.

Adaptern konfigurerar INET:s `Router.hasPim`, IPv4-adressfamilj,
`PimInterfaceTable.pimConfig` och beräknade PIM-checksummor. INET:s egna
PIM-moduler skickar och tar emot protokollpaketen. Före kompilering kontrolleras
de relevanta upstream NED-källhasharna och rå inställningar som skulle ge
PIM samma parameter en andra ägare avvisas.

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
Adaptern sätter inte `multicastForwarding`, som har en separat ägare i den
befintliga IGMP-kopplingen. PIM:s dataplan kräver ett eget typed enablement-
kontrakt och ytterligare nativefall innan sådana beteendepåståenden kan göras.

Editorns PIM-portkontroller blir tillgängliga genom samma maskinläsbara
faktakatalog och adapterregister. RIPng, AODV, GPSR, DSDV och MRP har ännu
ingen motsvarande verifierad adapter i denna ändring.
