# Sim – v3-native topologisk skalverifiering

Datum: 2026-12-06. Draft PR #3.

`tools/run_v3_scale_integration.py` bygger all nätverksdata som kanonisk
`NetworkDocument v3`, med explicita `network.ipv4.address@1`-fakta och
`network.traffic.icmp@2`. Den återanvänder endast de fysiska switch-
och host-topologierna från äldre skalfixturer. Den äldre v1-fixturens
råa XML-konfigurator och råa PingApp-inställningar **tas bort före kompilering**.

## Begränsad, reproducerbar matris

- En switch med 10 och 25 hosts + ett PingApp-stimulus.
- Två switchar med sammanlagt 50 hosts + samma begränsade trafiktyp.
- En switch med 25 hosts utan PingApp som kontroll för trafikobservationer.
- Två switchar med 100 hosts och en aktiv ICMP-källa.
- Två switchar med 50 respektive 100 hosts och **10 samtidiga, separat
  versionsbundna PingApp-källor**, med tre råskalarassertioner per källa.
- **Utökad, samtidig blandad körning**: två switchar, 50 hosts, 10
  oberoende ICMP-källor samt en UDP-echo och TCP-echo från host-000
  till host-049 i **samma INET-körning**. Utöver 30 ICMP-assertioner
  krävs originala mottagningsskalärer för både UDP och TCP (totalt
  35 assertioner), exakt typed host-applikationsordning,
  enhetlig seed/commit och oberoende replay av raw evidence.

För varje verklig motorkörning krävs icke-fabricerad OMNeT++/INET-data,
förväntad status, skalärt ICMP-resultat där det efterfrågas, exakt
commitproveniens, hashad råevidens och oberoende `verify_evidence.py`.
Rapporten redovisar faktiska vektorregistreringar, motorbegränsningar och
samplad processminnesinformation. Minnesprov är **inte exakta toppvärden**.

Kör lokalt med utpekad, versionslåst motor:
`python3 tools/run_v3_scale_integration.py --engine-root /path/to/sim-engine --output /path/to/evidence`

Varje trafikavsändare kräver observerad leverans och noll paketförlust.
Detta är en **begränsad topologi-/trafikgrind**, inte ett godkännande av
hundratals samtidiga användare, tusentals noder eller generell flerprotokollstorskalighet,
stress mot CPU-minne/disk eller realistisk företagsnätspresentation.
Den gröna CI-statusen får bara tillskrivas scenarier som verkligen exekverats
med rå återspelad evidens på samma commit.

## Skalbar källprojektion (produktregression, inte native-kapacitetspåstående)

Från och med arkitekturrevisionen 2026-12-11 indexerar
`EngineIR.from_graph()` explicita NED-gates per förälder i en
enda källpassage. Den tidigare implementationen itererade över
hela elementlistan för varje nod och compoundgrupp; med tusentals
noder blev den delen kvadratisk. `protocol_projection` kontrollerar
exakt deklarerade gruppägarskap via ett förindexerat ID-set och
`host_app_composition` samlar alla typade `app[i]`-inställningar
i en passage i stället för en separat sökning per host.

`tests/test_graph_projection_scaling.py` verifierar 1 500 uttryckligt
deklarerade moduler och gates, identiska NED-gruppsökvägar trots omordnad
nodlista, hantering av felaktiga gruppföräldrar och att valideringen
av sammansatta host-appar bara läser hela INI-listan en gång.

Testerna mäter **källalgoritmens beteende**, inte native-simulering
för 1 500 aktiva hosts och inte slutanvändargränssnittets prestanda.
En sådan produktkapacitet kräver separat verifierade INET-körningar
och råbevis på exakt aktuell HEAD. Befintliga 100-värdars- och
flerprotokollkörningar ska fortsätta vara obligatoriska.

Den nya 50-hosts-kombinationen är en **falsifierbar native acceptansgrind**,
inte godkänd funktion förrän den genomförts på exakt commit-SHA,
med `CUSTOM_ASSERTIONS_PASSED`, råfiler och oberoende bevisåterspelning.
Ett grönt source-only-kompilatortest bekräftar endast att sammansättningen
är fullständig och deterministisk; det bevisar inte levererade paket.

## Mätning av faktisk v3-kompilering utan native-motor

`tools/profile_adapter_pipeline.py` profilerar verklig produktkompilering
för både ett treprotokollfall och en 25-värdstoppologi. Kompileringen körs
en gång utan instrumentering och en gång med lokalt instrumenterade
`deepcopy`-anrop i adapter- och inventariekontexten; NED/INI-hashen och
resultatstatus måste vara identiska. Rapporten innehåller antalet anrop,
uppmätt kopieringstid per datatyp och adaptersteg samt totala väggtiden.
Mätningen är utan OMNeT++-körning och gör inga påståenden om trafik,
motorkapacitet eller faktisk toppminnesanvändning. Ingen instabil
väggtidsgräns används som releasegrind.

## Inventariesnapshot vid adaptersteg

Efter att den faktiska kompilatorns kopior mätts separat använder
`PinnedInventoryContext` en verifierad, ordningsbevarande JSON-snapshot
för att skapa varje adapters isolerade muterbara inventarie. Snapshoten
skapas en gång per kompilering efter strikt kontroll av JSON-typer och
kanoniskt inventariefingeravtryck. Det tidigare `deepcopy`-anropet
upprepas därför inte för varje adapter. Varje adapter får en ny oberoende
JSON-struktur, och både arbetskopian, källinventariet och baslinjen
kontrolleras fortfarande mot det kanoniska fingeravtrycket efter steget.
Regressioner kontrollerar källtyp, fältordning, djupt nästlade ändringar,
och att mutation upptäcks. Ändringen påverkar endast produktkompileringens
inventariekopiering, inte OMNeT++-motorns exekvering.

Källkontrakt för ny modul, koppling och inställning får dessutom var sin
självständig inventariekopia via samma snapshotskapare. Ingen av dessa
kopior kan ändra den delade baslinjen eller nästa adapters arbetskopia.
Profileraren särredovisar nu tiden för `freshInventory`,
`verifyInventory` och `captureInventory`, eftersom en minskning av
`deepcopy`-anrop inte i sig mäter den ersättande JSON-dekodningen eller
integritetskontrollen. Observationerna är inte slutanvändarbenchmarkar.

## Återanvändning av gemensam inventarieverifiering

Den verkliga profileraren mätte 38,485 ms för fem fullständiga
`verifyInventory`-anrop i treprotokollfallet; varje anrop kontrollerade
tre hela inventarier. Den uppdaterade koordinatorn verifierar varje
adapters **egna** muterbara inventarie direkt efter renderaren och
verifierar de två delade (källinventariet och baslinjen) en gång vid
slutet av adapter-DAG:en, innan någon EngineIR returneras och före
NED/INI-renderingen. Fristående `apply_adapter_stage` behåller
ursprunglig trefaldig kontroll som standard. Tester injicerar
ändringar i både delat original och adapters privata kopia och kräver
`UNSAFE_BINDING_EFFECT`. Profileraren mäter `verifyShared` separat.
Detta är en ändring av när intyget fastställs, inte ett undantag från
versions- eller hashkontrollerna. Ingen native-uppförandeförmåga påstås.

## Dubbla instanser av samma NED-typ

Preflight och slutlig EngineIR-validering återanvänder ett verifierat
NED-modell-/kanalkontrakt endast **inom den aktuella synkrona
valideringsomgången**. Tio eller tusen instanser av samma NED-typ
behöver inte räkna om dess fullständiga nedärvda källhash vid varje
instans, medan varje modul fortfarande får sina egna gate- och
parameterfält validerade. Separata valideringar delar ingen muterbar
källcache. Regressionstester räknar källlinjeverifieringarna och
förfalskar en faktisk nedärvd källhash mellan två valideringsomgångar.
