# Sim – verkliga samverkande protokoll i kanonisk v3

Datum: 2026-12-06. Draft PR #3.

Flera samtidigt aktiva protokoll testas nu med **samma versionsbundna OMNeT++/INET-motor**, samma simuleringsklocka, samma graf och samma `EngineIR`.

- **OSPFv2 + IPv4 + ICMP**: två routrar beräknar vägen medan en typad PingApp skickar till en annan host. Ett separat negativt scenario har explicit olika OSPF-areor och förväntad förlust.
- **VLAN 802.1Q + RSTP + IPv4 + ICMP**: två switchar med deklarerade VLAN-policyer och RSTP, med en typad ICMP-källa på host-sidan. En separat felaktig VLAN-tagg kontrolleras mot faktiska resultat.
- **Fyra reella motorfall**: varje resultat kräver uttryckliga scalar-assertioner, rätt motorstatus, aktiva adaptermarkörer i genererad konfiguration, samma seed/commit och självständig råevidensreplay. Positiva nätfall och negativa felkontroller får inte blandas ihop.

Denna integration är inte en test-dubbel och innehåller ingen Python-routing. Uppnådd PASS bevisar de valda scenarierna, **inte** multiprotokollsamverkan i alla protokoll- eller portkombinationer.

Exekvering: `python3 tools/run_v3_mixed_integration.py --engine-root /path/to/engine --output /path/to/results`.

### Begränsningar

INET:s EthernetSwitch och StandardHost/OSPF-router används, inte Cisco IOS eller FortiOS. BGP, MPLS, IPv6, trådlöst, säkerhetsfunktioner och simultana fel saknar fortfarande motsvarande verkliga motorbevis. Kontrollfall som misslyckas skall stoppa CI, aldrig tolkas som support.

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
