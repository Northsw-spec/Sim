# Typad ICMP-trafik @2 – pinnad INET 4.7.0

`network.traffic.icmp@2` är ett protokollfaktum vars uttryckliga
`destinationAddress`, `destination`, `startTime` och `stopTime` binds
till INET `PingApp`. Det finns ingen Python- eller JavaScript-implementation
av ICMP; paket skickas och observeras endast i verklig OMNeT++/INET-motor.

Adaptern tillåter en explicit prob per `StandardHost` och kräver en
versionsbunden, explicit IPv4-adress på exakt refererad destinationsenhet.
Tidsfönster måste ligga inom simuleringens varaktighet. Överlappande
`numApps` / `app[*]`-inställningar eller felaktiga node-/adressbindningar
avvisas fail-closed. Det äldre `network.traffic.icmp@1`-kontraktet
fortsätter att vara dokumentation, inte en exekveringsadapter.

Källkompilering är aldrig protokollbevis. Den versionslåsta verkliga
motormatrisen innehåller därför ett separat nionde ICMP-trafikfall samt
oberoende återspelad råevidens. Fullständigt ICMP-stöd (andra
nodfamiljer, flera appar och andra ICMP-typer) omfattas inte av detta
begränsade kontrakt.
