# AODV på INET 4.7.0

`network.routing.aodv@1` konfigurerar INET:s Aodv-modul på en explicit
`AdhocHost` med en aktiv, logisk `wlan0` och typad IPv4-adress. Fakta äger
HELLO-flaggan, destination-only-flaggan, antalet RREQ-omförsök och den aktiva
ruttens livslängd. AODV använder INET:s IPv4-routinghook och UDP. Sim
kompilerar appens inställningar och samordnar dess plats med andra typade
applikationer. En andra rå ägare av appvektorn avvisas.

Det obligatoriska native-provet använder två direktanslutna ad hoc-värdar.
Det jämför ICMP med AODV på båda värdarna mot samma topologi utan AODV på
destinationen. Oberoende replay kontrollerar hashbundna native-loggar för
vägupptäckt, RREQ och RREP. ICMP-räknarna kontrolleras separat. Provet styrker
inte paketens binära innehåll, flerhoppsrouting, mobilitet, lokal reparation
eller allmän RFC 3561-konformitet.
