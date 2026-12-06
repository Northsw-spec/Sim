# Sims verkliga enkelriktade NED-komposition (2026-12-06)

Kod i samma Draft PR #3. Hela appvisionsgrinden (§6.1 i MASTERPROMPT.md)
är fortfarande öppen. Detta är produktion, men inte en separat simulator.

## Dokumentmodell och motor

- **Kanonisk v3**: `network.module` representerar en källa-/sink-/funktionsmodul
  med uttrycklig NED-bindning, skild från `network.device`.
- **Skilda portklasser**: `network.gate` med `parentId`, uttrycklig
  `binding.gate` och `direction: input|output` – aldrig tolkad som
  fysisk `network.interface` med Ethernet/PPP-media.
- **Riktad relation**: `network.directed-connection` betyder en explicit
  output→input-anslutning. Den är inte `network.physical-link`.
- **Gemensam motor**: `EngineIR` behåller scalar-gates och
  `EngineConnection.direction="directed"`. NED-generatorn skriver korrekt
  `source.out --> sink.in;` utan gateindex, och ursprungliga
  `ethg[0] <--> pppg[0]`-liknande inout-syntaxen påverkas inte.
- **Versionerad gatekontroll**: `sim/physical_bindings.py` verifierar
  uttryckliga NED-moduler och gatetyper i en registry. Första verifierade
  moduler: INET 4.7.0 `ActivePacketSource.out` och
  `PassivePacketSink.in`. Övriga scalar-gates kräver egna verkliga
  verifieringsfall innan exekvering; grafen kan ändå bevara dem.
- **Säkerhetsgränser**: ingen härledd gate, kabel, port, kanal, protokoll eller
  nätverksadress. Endast en anslutning per scalar-gate; omvänd riktning,
  otillåtet kanalobjekt och förfalskad version avvisas.
- **Stabil identitet**: nya scalar- och relationsdetaljer ingår i
  native-v3-fingeravtrycket; äldre v1/v2-digest och NED-rendering
  ändras inte.

## Pinned real-engine-svit

`tools/run_v3_directed_integration.py` i
`.github/workflows/pinned-v3-engine.yml` kör två faktiska INET-case:

1. `source-sink-forward-positive`: källan producerar faktiska paket
   i tidsintervallet 0,5 s och den mottagande sink-modulen ska
   observera minst 3 riktiga `packets:count` inom 3 s.
2. `source-sink-slower-control`: samma källa/sink, samma seed,
   men explicit 5 s intervall. Den mottagande sink ska då
   observera exakt 1 paket inom 3 s.

Varje fall kräver `CUSTOM_ASSERTIONS_PASSED`, exakta SHA:er,
källrena snapshots och oberoende replay av INET-råresultaten.
Inga testsimuleringar i Python ersätter paketgenerering.

**Motorverifieringsstatus måste avläsas från aktuell HEAD i Actions;**
källkodstester eller denna text räcker inte för ENGINE_TESTED.

## Öppna begränsningar

Detta implementerar bara explicita **scalar output/input-gates** och
versionsverifierade INET-käll-/sinkmoduler. Fortfarande saknas
riktade gatevektorer, hierarkiska NED-gränsporter,
trådlösa/delade medier, andra käll-/sinkmodeller, vendorbeteenden
och generell pause/step/inspect. Nya modulklasser måste kräva egna
korrekta register- och motorbevis – inga centraliserade typ-specialfall.

**Kontrollerade primärkällor:**
[OMNeT++ NED Connection Syntax](https://doc.omnetpp.org/manual/appendix-ned-ref),
[INET 4.7.0 ActivePacketSource](https://inet.omnetpp.org/docs/4.7/api/types/inet.queueing.source.ActivePacketSource.html),
[INET 4.7.0 PassivePacketSink](https://inet.omnetpp.org/docs/4.7/api/types/inet.queueing.sink.PassivePacketSink.html),
[INET Queueing Active Source/Passive Sink](https://inet.omnetpp.org/docs/tutorials/queueing/doc/ActiveSourcePassiveSink.html).
