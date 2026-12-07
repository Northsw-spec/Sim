# Typad ICMP-trafik @2 – pinnad INET 4.7.0

network.traffic.icmp@2 binder explicit destinationAddress, destination,
startTime och stopTime till riktig INET PingApp. Python och legacy-gränssnittet
implementerar inte ICMP-forwarding och får inte hitta på paketleverans.

## Versionerat app-ägarskap

- Adaptern stödjer flera ICMP-trafikfakta per StandardHost, upp till gränsen
  MAX_TYPED_APPS_PER_HOST. Stabil faktaordning ger bestämda preliminära app[i].
  Komposition med UDP/TCP sker endast via host_app_composition och dess
  explicita ägarskapskontroller.
- Destinationens IPv4 måste vara källfaktabunden till rätt målenhet och
  simuleringstiderna ligga inom dokumentets körfönster. Överlappande
  app- eller INI-auktoritet avvisas innan körning.
- network.traffic.icmp@1 är fortfarande dokument-only och körs inte som @2.

## Isolerad ICMP-probe i legacy-UI

En tillfällig NetworkDocument v3-kandidat skapas med en ICMP-trafikpost.
Befintliga network.traffic.*-fakta utesluts från kandidatens belastning,
men användarens sparade dokument ändras aldrig. Källgränssnittet måste
ha en enda dokumenterad IPv4-adress och målet vara entydigt identifierat.
Begärda TTL-värden tillämpas ännu inte av PingApp-bindningen; en
uttrycklig bekräftelse krävs.

API-svaret för /api/runs/{id}/icmp-replies tillåts endast för en avslutad,
källbunden motorprobe vars originalfiler har verifierats oberoende.
Kontrollen kräver exakt en Pings sent- och en pingRxSeq:count-post
på den **fullständiga, kompilerade** modulsökvägen
SimNetwork_<hash>.<node>.app[0] (rotnodens instansnamn i .sca,
inte det paketkvalificerade NED-typnamnet), samt exakt en PingApp
INI-bindning för källans app[0]. Saknade, dubbla, icke-kanoniska,
felaktiga, negativa eller orimliga räknare och symboliska länkar
till skalärfilen avvisas. Den exakta källmodulen och .sca-filens
SHA-256 visas i UI.

**Bevisgräns:** Dessa INET-applikationsräknare visar observerade
pingförfrågningar och ekosvar, inte komplett paketväg, individuellt
matchade request/reply, RTT, tillämpad TTL, ARP eller DHCP.
Kernel SendHop är en separat fysisk kabelobservation, inte en
protokollspårning.

## Kvarstående arkitekturacceptans

Verkliga OMNeT++/INET-motorfall och oberoende råevidensreplay krävs på
exakt aktuell HEAD. Motorbundna ARP-/DHCP-sessioner behöver egna
typade kontrakt, observatörer och positiva/negativa motortester.
ICMP-räknare får inte lyftas till ARP-/DHCP-bevis. Denna begränsade
funktion bevisar inte Cisco Packet Tracer-paritet eller vendor-fidelitet.

## Verkliga ARP-räknare som separat begränsad observation

Den verifierade isolerade ICMP-probens ursprungliga .sca används även för att
läsa fem exakta INET 4.7.0-räknare från källnodens respektive målnodens
ipv4.arp-modul: arpResolutionInitiated:count, arpResolutionCompleted:count,
arpResolutionFailed:count, arpRequestSent:count och arpReplySent:count.
Käll- och målidentitet hämtas från validerade v3-fakta, inte från topologins
visuella avstånd. Modulnamn matchas exakt och duplicerade, saknade delar,
ogiltiga eller orimligt stora skalärvärden underkänns. Om en nod saknar
samtliga ARP-skalärer rapporteras NOT_OBSERVABLE, aldrig automatiskt noll.

Det är **inte** ett ARP-sessionstest. Dessa räknare är per INET-nod och
bevisar inte vilken port eller IPv4/MAC-granne som var inblandad, att en
viss request parats med en viss reply eller en fullständig paketresa.
En faktisk motorbunden ARP-session fordrar ytterligare rå paket-/signalbevis.
