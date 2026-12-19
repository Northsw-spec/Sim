# Versionsbunden RIPv2-adapter för INET 4.7.0

`network.routing.ripv2.instance@1` och
`network.routing.ripv2.interface@1` beskriver en avgränsad IPv4-routningsprofil.
Adaptern använder INETs generiska `inet.node.inet.Router`. INET äger UDP,
RIPv2-uppdateringarna, routevalet och simulerad tid.

## Källmodell och projektion

Varje av de två routrarna har ett uttryckligt instansfaktum med starttid,
uppdateringsintervall, utgångs- och rensningstid, hold-down samt inställningar
för triggade uppdateringar. Varje routerport har ett eget faktum med metric
och interface-läge. Gränssnitt som deltar i adaptern måste vara aktiva Ethernet-
portar med explicit gateindex och IPv4-adress.

Adaptern äger `Router.hasRip` samt samtliga `rip.*`-parametrar, inklusive
RIPv2-läge, UDP-port 520 och den fullständiga `ripConfig`-XML-konfigurationen.
Interface-selektorerna skrivs med INETs indexerade NED-namn, till exempel
`eth[1]`. INET matchar dessa mot modulnamnet för nätverksgränssnittet; det
visningsnamn som visas som `eth1` matchar inte den selektorn och skulle lämna
RIP avstängt på porten.
Källoraklet bygger förväntade settings separat från renderaren. IPv4-adaptern
förblir en uttrycklig förutsättning. Den gemensamma kompilatorn och INI-
renderaren får ingen RIP-gren.

## Verifierad profilgräns

Profilen är begränsad till två INET Router-moduler på ett direkt Ethernet-/30,
med en StandardHost och ett separat Ethernet-/24 per router. Båda värdarnas
default routes måste vara uttryckliga. Routrarna får inte ha statiska rutter
eller kombinerad OSPF/BGP i denna profil. Alla fyra routerportar behöver ett
explicit metric- och mode-faktum.

RIPv2 @1 betyder inte RIPng eller generell RFC 2453-konformitet. INET 4.7.0
stöder endast hop-count-metric för RIP. Nätverksdiametern måste understiga 16
hopp, och routeåterhämtning kan påverkas av count-to-infinity. Fler routrar,
alternativa vägar, redistribution, relä, IPv6 och route-utgång verifieras
inte av den här profilen.

## Bevisgrind

De riktade källproven finns i
`tests/test_inet_ripv2_binding.py`. Native-provet i
`tools/run_v3_ripv2_integration.py` kör en positiv trafikprofil och en kausal
negativ profil. PingApp-skalärerna verifierar att prober skickas och tas emot i
det positiva fallet och att inga svar tas emot i det negativa. Den pinnade
körningen exponerade inte de tidigare antagna RIP-skalärerna
`sentUpdate`/`rcvdResponse`, så de används inte som bevis. Negativfallet
behåller topologi, adresser, timers och trafik, men sätter routerns peer-port
till `NoRIP`. Oberoende replay jämför den verkliga INET-routingtabellens
`.rt`-fil mot det hashbundna råmanifestet och kräver den förväntade
installerade rutten vid pingstart respektive dess frånvaro.

Adapterregistrering och genererad INI är inte bevis för protokollbeteende.
Aktuellt exact-head-resultat redovisas i live [PR #6](https://github.com/Northsw-spec/Sim/pull/6)
och dess checkar. Den här profilen och `docs/ENGINE_PROOF_COVERAGE.md`
definierar adaptergränsen. `docs/CURRENT_PHASE.md` styr fasstatus och ägarskap.
