# Versionsbunden RIPng-adapter för INET 4.7.0

`network.routing.ripng.instance@1` och
`network.routing.ripng.interface@1` beskriver en avgränsad IPv6-profil med
två direktanslutna routrar och en värd på var sin routerport. Adaptern använder
INETs generiska `inet.node.inet.Router` och en källägd `SimRipng`-modul i
Routerns första applikationsplats. Modulen skickar RIPng-paket över INETs IPv6/UDP
och installerar inlärda routes i Routerns IPv6-routingtabell. Den använder
samma produktkompilator, motorstartare och native-beviskedja som övriga
protokolladaptrar.

## Källmodell och projektion

Varje router får ett instansfaktum för timers och triggade uppdateringar.
Varje routerport får ett separat metric- och mode-faktum. Faktumet kräver en
aktiv Ethernet-port med explicit gateindex och en adresserad IPv6-/64-länk.
Profilen använder den vanliga IPv6-routingtabellen i Router-modulen.

Adaptern äger Routerns applikationsplats, UDP och de tillhörande parametrarna.
För RIPng väljer den `sim.observers.SimRipng` genom `app[0].typename`,
UDP-port 521, beräknad UDP-kontrollsumma, RIP-konfiguration och den explicita
IPv6-tabellen. RIPv2 använder fortsatt Routerns fasta RIP-plats.
Interface-selektorer använder INETs indexerade NED-namn, till exempel
`eth[1]`. RIPv2 och RIPng har skilda adressfamiljsberoenden i registret.
Samma gemensamma RIP-adapter äger dock deras överlappande `rip.*`-effekter,
så profilerna kombineras inte på samma router i den här versionen.

INET 4.7.0:s inbyggda `Rip`-modul kan inte serialisera en RIPng-route-entry
i den begränsade profilen. Dess `RipPacket`-schema väljer IPv4-adressfamiljen
även när `Rip`-läget är RIPng. Därför använder profilen en separat Sim-modul
för RFC 2080-paketen och den generiska IPv6-routingtabellen, utan att ändra
den pinnade INET-installationen.

## Verifierad profilgräns

Profilen har exakt två `Router`, två `StandardHost`, en
`Ipv6NetworkConfigurator`, tre direktanslutna Ethernetlänkar och sex
global-unicast IPv6-adresser på var sin unik `/64`. Värdarnas default routes
är uttryckliga. Routrarna använder fyra explicit typade interfacepolicyer.
Kombination med IPv4-fakta, andra routningsprotokoll, router-statiska rutter
eller andra trafikprofiler avvisas.

Den positiva profilen kräver native RIPng Route Response-paket på båda
routerportarna och lyckad ICMPv6-leverans. Den negativa kontrollen bevarar
topologi, adresser och trafik men stänger av RIPng på en routerände av
peer-länken. Den andra änden fortsätter sända, medan destinationens route och
ICMPv6-svar uteblir. Oberoende replay kontrollerar hashbundna native-PCAP-filer,
IPv6 UDP-checksumma, port, RIPng-version och header. Multicastannonser måste
ha hop limit 255. En unicast-respons på en specifik begäran har inte samma
hop-limitvillkor enligt RFC 2080. Parsern hanterar även RIPng:s särskilda
Next Hop RTE med metric `0xff`.

Detta är en profilgräns och ett packet-formatbevis, inte en allmän
RFC-konformitetsgaranti. Flerroutersnät, route-utgång, redistribution,
alternativa vägar, blandad RIPv2/RIPng och fullständig konvergens ingår inte.

## Bevisgrind

Riktade källtester finns i `tests/test_inet_ripng_binding.py` och
`tests/test_pcap_ripng.py`. Native-provet i
`tools/run_v3_ripng_integration.py` kör positiv route learning samt en kausal
`NoRIP`-kontroll. `capabilities/engine-proof-coverage-v1.json` kräver båda
fallen och den oberoende PCAP-replayen innan RIPng-faktatyperna kan täckas av
native-bevis.
