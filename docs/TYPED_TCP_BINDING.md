# Versionerad TCP-session och TCP-ekotjänst i verklig INET

Datum: 2026-12-06. Draft PR #3.

## Ägarskap och domänmodell

`network.service.tcp-echo@1` ägs av mottagande
`network.device`, med explicit lyssnarport inom 1–65535.
`network.traffic.tcp-session@1` ägs av avsändaren
och deklarerar `destinationAddress`,
`destinationPort`, `sendBytes`, `tOpen`, `tSend`
och exakt en destinationsreferens.

Källadaptern `sim/inet_tcp_echo_binding.py` binder
dessa versionerade fakta till pinned INET 4.7.0
`TcpSessionApp` och `TcpEchoApp` via typad EngineIR.
INET, inte Python, hanterar TCP-tillstånd, sekvensnummer,
segmentering och faktiska observationer.

## Säkerhets- och korrekthetsgrindar

Endast deklarerade `StandardHost` får äga denna
smala TCP-applikationsmodell. Avsändare och mottagare
måste vara separata. Destinationens typade IPv4-adress
och listening port måste matcha exakt. Dubbla
applikationer, konkurrerande raw-`numApps` eller
andra protokollapplikationer på samma host, felaktiga
tider/bytes och saknade TCP-serverfakta avvisas innan
motorstart. Kompilatorn gissar inte routes eller TCP-resultat.

## Verklig motorgrind

`tools/run_v3_tcp_integration.py` kör ett positivt
TCP/VLAN-överföringsfall och ett negativt med felaktig
802.1Q-tagg. Ursprungsrubrikerna har faktiska, externa
INET-observationer för `bytesRcvd` och switchens
`droppedPackets:count`. Dessa används genom samma
oberoende `verify_evidence.py` och precisa SHA-256-
proveniens som övriga protokollfall på exakt testad commit.

De två resultaten räknas **inte** som protokollstöd
före grön faktisk motor-CI.

## Avgränsning

Detta implementerar inte komplett TCP, NAT/PAT,
brandväggsregler, TLS, HTTP eller godtycklig
applikationskonfiguration i v3. Dessa kräver egna
versionerade kontrakt och verkliga funktionella
motorobservationer.
