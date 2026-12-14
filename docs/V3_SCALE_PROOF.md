# Sim – v3-native topologisk skalverifiering

Ursprunglig dokumentation: 2026-12-06 (PR #3).
Aktualiserad sanering: 2026-12-14 (Draft PR #6).

`tools/run_v3_scale_integration.py` bygger nu **hela** källtopologin
direkt som kanonisk `NetworkDocument v3`: NED-typade enheter, explicita
och indexerade fysiska `network.interface`-portar, länkar,
`network.ipv4.address@1` och `network.traffic.icmp@2`.
Konstruktionen varken importerar en v1-fixtur eller kör
`migrate_v1_to_v3`. Inga gamla NED/INI XML-konfiguratorinställningar
tas in som källbeteende. Alla verkliga paketresultat och provstatus
kräver fortfarande den pinnade OMNeT++/INET-motorn.

Den **separata historiska elvafallsmatrisen**
`tools/run_engine_scale_matrix.py` har nu också ersatt sin gamla
`schemaVersion: 1`-byggare med samma direkta v3-graph-builder.
Fallen 10, 25, 50, 75, 100, 150 och 200 värdar samt 100-upprepning,
100-idle-kontroll, tvåswitchars 100 och 200 värdar behålls.
Vart och ett behåller sin simulerings-seed, ursprungliga tre PingApp-
skalärassertioner (eller idle-kontroll), vektorindex-/minnesdiagnostik,
manifestintegritet och oberoende `verify_evidence.py`-replay.
De elva fallen är nu ett separat obligatoriskt steg i
`.github/workflows/pinned-v3-engine.yml`. **Ny exakt-HEAD-verifikation
måste kontrolleras; äldre gröna byggningar bevisar inte dessa ändringar.**

## Begränsad, reproducerbar matris

- En switch med 10 och 25 hosts + ett PingApp-stimulus.
- Två switchar med sammanlagt 50 hosts + samma begränsade trafiktyp.
- En switch med 25 hosts utan PingApp som kontroll för trafikobservationer.
- Två switchar med 100 hosts och en aktiv ICMP-källa.
- Två switchar med 50 respektive 100 hosts och **10 samtidiga, separat
  versionsbundna PingApp-källor**, med tre råskalarassertioner per källa.
- Två switchar med **250 respektive 500 värdar och en aktiv ICMP-källa**;
  båda är obligatoriska native-körningar med tre trafikassertioner och
  oberoende replay. Detta är inte ett allmänt skalbarhetslöfte.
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

Med flaggan `--extended` kan en separat native-provkörning göras med
1 000 värdar. Denna är **inte ett obligatoriskt CI-fall eller verifierad
produktkapacitet** förrän den verkliga körningen passerat på exakt
aktuell commit. Den obligatoriska 500-värdarsgrinden måste separat
passera verklig ICMP-trafik och oberoende replay. För fler än 200 värdar används unika adresser inom
10.77.0.0/16, utan .0- eller .255-värdadresser. Mindre direkta
v3-topologier använder /24; gamla v1-dokumenthashar är **inte**
ett beviskrav för den sanerade v3-källan.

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

Kör samma produktkompilator med och utan spårning i separata processer.

```sh
python3 tools/profile_adapter_pipeline.py --case mixed-3 --case scale-25
python3 tools/profile_adapter_pipeline.py --case mixed-3 --case scale-25 --memory
```

Varje fall jämför modellstatus och SHA-256 för NED och INI med ett
oinstrumenterat anrop. Tabellen visar lokal processortid i ms från första
kommandot och största ökning av spårat Python-minne per anrop i byte från
det andra på `73b16d6`. Tiderna summerar anrop inom samma rad. Inbäddade
anrop ingår i förälderns kostnad, så raderna ska inte summeras.
`tracemalloc` påverkar tidsmätning och mäter varken processens RSS eller
OMNeT++. Dessa stickprov är inga prestandagränser.

| Operation | mixed-3 ms | mixed-3 byte | scale-25 ms | scale-25 byte |
|---|---:|---:|---:|---:|
| Dokumentkopior i adaptersteget | 1,910 | 26 112 | 2,151 | 106 424 |
| IR-kopior i adaptersteget | 1,952 | 25 884 | 3,313 | 137 392 |
| capture | 5,605 | 1 180 948 | 5,256 | 1 180 052 |
| fresh_adapter_inventory | 7,848 | 875 277 | 3,413 | 871 501 |
| verify_after_adapter | 13,678 | 453 626 | 5,578 | 453 626 |
| verify_shared_sources | 5,179 | 453 778 | 5,273 | 453 778 |
| validate_engine_ir | 0,628 | 65 224 | 1,270 | 65 224 |
| Hela kompileringen | 43,390 | 2 956 497 | 34,955 | 3 175 181 |

För samma inventarie sjönk medianen för `capture` i ett separat lokalt
prov med 31 anrop per variant från 7,48 till 5,16 ms CPU-tid jämfört
med `deepcopy(dict(inventory))` och samma signatur och serialisering.
För 256 explicita PingApp-platser på StandardHost minskade antalet
genomgångar av deklarationerna från 769 till 1 och medianen för
`resolve_reviewed_vector_submodules` från 69,90 till 0,63 ms på sju försök.
Det senare provet mäter ett enda typuppslag för en hel vektor.

## Inventariesnapshot vid adaptersteg

Efter att den faktiska kompilatorns kopior mätts separat använder
`PinnedInventoryContext` en verifierad, ordningsbevarande JSON-snapshot
för att skapa varje adapters isolerade muterbara inventarie. Snapshoten
skapas en gång per kompilering efter strikt kontroll av JSON-typer och
kanoniskt inventariefingeravtryck. Det tidigare `deepcopy`-anropet
upprepas därför inte för varje adapter. Varje adapter får en ny oberoende
JSON-struktur, och arbetskopian kontrolleras direkt efter varje steg.
Koordinatorn kontrollerar källinventariet och baslinjen före utmatning.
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
