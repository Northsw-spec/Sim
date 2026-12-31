# GPSR och DSDV på INET 4.7.0

`network.routing.gpsr@1` och `network.routing.dsdv@1` väljer INET:s
`GpsrRouter` respektive `DsdvRouter`. Båda använder en uttryckligt adresserad
`wlan0`, en stationär position och ett explicit radiomedium. Ingen fysisk
kabel eller position härleds från protokollfaktat. Inspektören kan byta
protokoll på en nod och återställa den till `AdhocHost`.

GPSR stöder GG och RNG, beaconintervall och grannposternas giltighetstid.
Adaptern använder INET:s jitter på halva beaconintervallet. Simuleringens
seed gör körningen reproducerbar och minskar risken för samtidiga radiosändningar.
INET använder ett globalt positionsregister för destinationspositioner.
Deltagande GPSR-noder måste därför ha GPSR aktiverat. Den avgränsade
motorprofilen kontrollerar mottagna beacons och valt direkt nästa hopp med
båda grafvalen samt ett geografiskt separerat kontrollfall. Den verifierar
inte perimetertrafik eller råa paketfält.

INET:s DSDV är uttryckligen en ofullständig implementation. Adaptern binder
HELLO-intervall och rutternas livslängd. Motorprofilen kontrollerar att en
direkt hostroute läggs till när destinationen deltar och saknas när den inte
deltar. Fullständiga tabelluppdateringar, generell flervägsrouting och
mobilitetsförlopp ingår inte i beviset. Pingresultat ensamt bevisar ingen
DSDV-route, eftersom ett anslutet prefix också kan leverera trafiken.

Native loggar binds till körningens SHA-256-manifest och spelas om
oberoende av sammanfattningen. Aktuell revisions status finns i PR:ns
motorgrind.
