# Tidsstyrt fysiskt länkavbrott – körbar v3-fakta

Datum: 2026-12-06. Draft PR #3, `feature/protocol-neutral-domain-v3`.

## Varför detta tillhör nätverksarkitekturen

En simulator för nätverksfelsökning måste kunna uttrycka
**samma nätverk före och efter en händelse**, med en gemensam
diskret händelsetidslinje. Det får inte ske genom att Python
låtsas vara ett paketnät eller genom att en ny nätverkstopologi
skapas efter en felmarkering.

`network.fault.link-down@2` är därför en versionerad, strikt
faktatyp med `ownerId` som pekar på en befintlig
`network.physical-link`-relation och ett explicit
`at`-fält med simulerad tid (t.ex. `39s`).
Den äldre `network.fault.link-down@1` förblir
**dokument-only** och får inte tyst konverteras.

## Körbar INET-bindning, inte en Python-nätverksmodell

`sim/inet_link_failure_binding.py` binder länken till
`inet.common.scenario.ScenarioManager` i versionslåst
INET 4.7.0. Ett sådant nätverksmodulobjekt måste redan
vara explicit deklarerat i v3-grafen, annars avbryts
kompilering med `MISSING_BINDING`.

Adaptern skapar ett enda XML-skript med
`<disconnect t="39s" src-module="…" dest-module="…"/>`.
Modulnamn kommer från stabila v3-identiteter och
ersätts enbart av den centrala NED/INI-kompilatorn.
Det är OMNeT++/INET:s ScenarioManager som
verkställer själva kabelfelet vid den exakta tiden.

Avsiktligt strikt avgränsning:

- Precis ett `ScenarioManager` och ingen konkurrerande
  raw-`script`-inställning eller manuellt NED-skript.
- Fel sker strikt efter `0s` och före simuleringens slut.
- Ett deklarerat avbrott per länk; `link-up`/återanslutning
  är *inte* implementerat av denna version.
- Endast fysisk direktlänk med **exakt en** koppling mellan
  de två respektive enheterna. Parallella kablar kräver
  ett framtida gate-specifikt, separat verifierat kontrakt.
- Ett ScenarioManager-script får endast emitteras på ett
  objekt med rätt versionsbunden NED-typ.

## Motoracceptans och kontrollfall

`tools/run_v3_fault_integration.py` skapar två
nätverksdokument från samma OSPF+ICMP-fixtur:
identiska noder, portar, kablar, protokollfakta,
trafiktider, seed och NED-bindningar.

1. **Kontroll:** ingen felhändelse;
   PingApp måste skicka minst fem paket och
   rapportera exakt 0 % paketförlust.
2. **Länkfel:** samma nätverk med det enda extra
   `network.fault.link-down@2`-faktumet
   vid `39s`; PingApp måste både ha mottagit
   paket före felet och registrera verklig,
   icke-total paketförlust därefter.

Varje fall körs på faktiskt OMNeT++ 6.4.0/INET 4.7.0
med skalär-assertioner och oberoende SHA-verifierad replay.
`capabilities/engine-proof-coverage-v1.json` kräver två
fall på samma commit, positivt källdokument för
den nya faktatypen och full råfilskontroll.
**Nytt motorstöd får inte betecknas godkänt
förrän exakt den nya commitens CI blir grön.**

## Fortsatt omfattning

Detta täcker ännu inte dynamisk återanslutning,
länkdegradering, jitter, OSPF/RSTP-konvergenstid,
kausal feldiagnostik, fel på flera samtidiga länkar,
asymmetriska länkar eller valfri Cisco/Fortinet CLI.
Dessa delar måste få egna protokollneutrala
händelsekontrakt och observerade INET-bevis.
