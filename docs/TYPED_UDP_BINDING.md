# Versionerad UDP-ekotjänst i verklig INET

Datum: 2026-12-06. Draft PR #3.

## Explicit domän- och motorbindning

`network.service.udp-echo@1` ägs av en mottagande
`network.device` och kräver en explicit `listenPort` (1–65535).
`network.traffic.udp-echo@1` ägs av en separat avsändare och
deklarerar `destinationAddress`, `destinationPort`,
`messageBytes`, `sendInterval`, `startTime`, `stopTime`
samt ett exakt versionsbundet destinationsreferens-ID.

En källkodskontrollerad adapter i
`sim/inet_udp_echo_binding.py` binder dessa fakta till
`UdpBasicApp` och `UdpEchoApp` på INET 4.7.0 StandardHost.
Adaptern **simulerar inga UDP-paket i Python**. Ingen automatisk
gissning av lyssnarport, IP-adress, application-index eller
paketleverans förekommer.

## Fail-closed

Dubbla UDP-källor eller servrar per StandardHost,
konkurrerande ICMP/UDP-appar på samma host, råa `numApps` /
`app[0]`-inställningar, felaktig destinationsadress/port,
icke-positiva intervall och stopptid över `simTimeLimit`
måste avvisas innan motorstart. Ett separat v2/äldre UDP-faktum
ger inte automatiskt stöd för det nya exakta versionskontraktet.

## Verklig motorgrind

`tools/run_v3_udp_integration.py` kör ett positivt UDP+OSPFv2-fall
samt ett negativt area-mismatch-fall med två oberoende INET-motorresultat.
Varje test har ursprungliga faktiska referensskalärer från G3:
skickade UDP-paket, mottagna/ekade paket och observerade
routingförluster. Exakt commit, pinned engine, råhashar och
självständig `verify_evidence.py` krävs.

**Källkodstester ger inte stödbevis.** INET/OMNeT++-körningen
på samma senaste SHA måste godkännas innan UDP-familjen
markeras som faktiskt verifierad.

## Scope

UDP-ekotrafik är **inte** ett generellt komplett UDP-socket-API,
inte DHCP, DNS, NTP, video/VoIP, multicast eller router-ACL.
De behöver egna versionerade kontrakt och verkliga motortester.
