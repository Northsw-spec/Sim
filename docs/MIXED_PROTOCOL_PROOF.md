# Sim – verkliga samverkande protokoll i kanonisk v3

Datum: 2026-12-06. Draft PR #3.

Denna rapport avgränsar scenarierna nedan och är en historisk statusbild.
En separat bounded eBGPv4-route-cycle-profil verifierades senare i Draft
PR #6. Det senare beviset omfattar inte BGP-samverkan med scenarierna här.

Flera samtidigt aktiva protokoll testas nu med **samma versionsbundna OMNeT++/INET-motor**, samma simuleringsklocka, samma graf och samma `EngineIR`.

- **OSPFv2 + IPv4 + ICMP**: två routrar beräknar vägen medan en typad PingApp skickar till en annan host. Ett separat negativt scenario har explicit olika OSPF-areor och förväntad förlust.
- **VLAN 802.1Q + RSTP + IPv4 + ICMP**: två switchar med deklarerade VLAN-policyer och RSTP, med en typad ICMP-källa på host-sidan. En separat felaktig VLAN-tagg kontrolleras mot faktiska resultat.
- **Fyra reella motorfall**: varje resultat kräver uttryckliga scalar-assertioner, rätt motorstatus, aktiva adaptermarkörer i genererad konfiguration, samma seed/commit och självständig råevidensreplay. Positiva nätfall och negativa felkontroller får inte blandas ihop.

Denna integration är inte en test-dubbel och innehåller ingen Python-routing. Uppnådd PASS bevisar de valda scenarierna, **inte** multiprotokollsamverkan i alla protokoll- eller portkombinationer.

Exekvering: `python3 tools/run_v3_mixed_integration.py --engine-root /path/to/engine --output /path/to/results`.

### Begränsningar

INET:s EthernetSwitch och StandardHost/OSPF-router används, inte Cisco IOS eller FortiOS. Den här matrisen innehåller inte BGP, MPLS, IPv6, trådlöst, säkerhetsfunktioner eller simultana fel. BGP har separat bounded native-evidens, men det bevisar inte samverkan med dessa scenarier eller andra funktioner. Kontrollfall som misslyckas skall stoppa CI, aldrig tolkas som support.

## Upptäckt negativt motorfall

I initiala integrationen misslyckades VLAN+RSTP+ICMP-kombinationen med
`ENGINE_ERROR`, trots att respektive protokoll klarade separata fall.
Det första testskriptet återgav inte `run.log` och artefaktsamlingen
utelämnade flera suites: det får inte döljas med ett positivt påstående.
Felet bedömdes som att VLAN-fixturen saknade det globala
`L2NetworkConfigurator` som finns uttryckligt i RSTP-referensnätet.
Nu kräver RSTP-adaptern **exakt en** namngiven konfiguratormodul och
det kombinerade testet deklarerar den själv. Det är en hypotestyrd
arkitektur- och fixturkorrigering tills exakt ny pinned motor-CI
har passerat. Testet avvisar fortsatt felaktig faktisk observation.

Vid misslyckat motorfall läses begränsad ända av motorns `run.log`
direkt i CI-felet; uppladdning av råvektorer, scalars och loggar
gäller alla suites och används för separat diagnostik.

## Reviderad LLC-diagnos från OMNeT++ på HEAD `5e69b2d`

Motorns egen felrad är:
`Unknown service: protocolId = 34, protocolName = ieee8022llc`,
med stig från `stp.relayOut` till `sc.in[1]`. Den äldre
VLAN-fixturen hade global `llc.typename = ""` och avaktiverade
därmed uttryckligen LLC-servicen som STP använder. Detta är en
**bevisad inkompatibel konfiguration**, inte ett bevis för att
RSTP- och VLAN-protokollen är generellt inkompatibla.

Nu blockerar RSTP-adaptern sådana konkurrerande override-värden
med `DUPLICATE_SEMANTIC_AUTHORITY`, och blandfixturen
avlägsnar endast det äldre avaktiverande override-värdet.
Påståendet att kombinationen är godkänd kräver separat pinned
motor-PASS på nya HEAD inklusive positiv och negativ VLAN-kontroll.

## Åtgärdat krav på *explicit* LLC-tjänst

Motortestet efter att `llc.typename=""` bara togs bort
misslyckades fortfarande med samma `Unknown service: ieee8022llc`.
Den passerande självständiga RSTP-ringens konfiguration visar i
stället exakt `**.llc.typename = "Ieee8022Llc"`. RSTP-adaptern
kräver nu denna deklarerade inställning med rätt omfång och typ;
den kombinerade testfixturen ersätter det gamla tomma värdet med
det explicita, bevisat använda värdet. Ingen dold gissning
görs i kompilatorn. Motoracceptans återstår på ny HEAD.

## Multi-app-komposition som nytt självständigt samverkansprov

Ett enda INET StandardHost kan deklarera både typad
`network.traffic.icmp@2` och `network.traffic.udp-echo@1`,
samtidigt som en annan värd lyssnar på UDP-ekotjänsten.
Varje adapter skriver sin egna bundna `app[0]`-mall.
Kompositionen reserverar det slutliga `app[0]` för ICMP
och `app[1]` för UDP på samma fysiska host, och skriver
exakt `numApps=2`. Felaktiga/saknade app-bundles
eller raw app-overrides stoppas. **Två faktiska INET-fall**
måste bevisa både respons och area-mismatch-paketförlust
med oberoende källhashad råreplay.

Detta är inte en full generell app-socketmodell: varje
adapter stöder i denna version högst ett app-faktum per
protokollfamilj/värd; multicast och blandade
TCP/UDP-servers i samma portkonfiguration kräver egna
kapacitets- och integrationsprov.

## Verifieringsgap för OSPF-routerfaktans version @2

Den tidigare positiva OSPF-fixturen använde
`network.routing.ospfv2.instance@1`, medan `@2`
med interfaceägt area-ID förekom i en negativ kontroll.
Detta är inte positiv bevisning för `@2`.
Ett nytt positivt fall `ospf-instance-v2-icmp-positive`
binder båda routrarnas `instance@2` till explicita
interfacemärkningar i samma pinned OMNeT++-motor
och kräver verkligt mottagen ICMP-trafik.
Det är en smal positiv `@2`-kontroll, inte en
generell bekräftelse av all OSPF-ABR-funktionalitet.

## Reellt OSPFv2-ABR-scenario med tre områden

Ett extra positivt `@2`-scenario använder två
egenkonfigurerade area border routers. Area `0.0.0.0`
är backbone för transitnätet `192.168.60.0/24`,
`0.0.0.1` omfattar vänster värdnät och
`0.0.0.2` höger värdnät. Bägge routrarna får
area-ID per **typat gränssnitt**, inte som ett enda
hårdkodat routerfält. En PingApp måste faktiskt
nå målvärden med verifierade mottagna skalärer
över dessa area-gränser i den riktiga INET-motorn.

Ett genererat XML-dokument eller en grön
source-validering räcker inte. Även efter reellt
PASS av just denna topologi återstår
andra OSPF-konfigurationer, virtuella länkar,
omkonvergens och stress-/felkombinationer.
