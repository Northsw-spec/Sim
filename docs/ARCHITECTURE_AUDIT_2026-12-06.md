# Sim – adversiell arkitekturgranskning och status för Draft PR #3

Datum: 2026-12-06

## Beslut

**Behåll PR #3 som Draft. Merga inte.** Denna revision ersätter den äldre fysiska
v1-kompilatorgränsen för v3 med en fristående typad `EngineIR`. Det gör inte
hela nätverkssimulatorn komplett och bevisar inte alla protokoll.

## Granskad omvandlingskedja

1. **Sanningskälla:** `NetworkDocument v3` innehåller `elements`,
   `relations`, versionerade `facts`. Okända fakta är bevarbara men
   inexekverbara.
2. **Validering:** `validate_v3` prövar grafreferenser och byggd
   `EngineIR` direkt. `validate_engine_ir` prövar NED-typ, gate-budget,
   kabelbeläggning, kanaler, INI-överlagringar, XML-referenser och
   modulidentiteter. V1-konvertering används inte i denna körväg.
3. **Kompilering:** `compile_document(v3)` tar `EngineIR`; gemensam
   renderer skriver NED/INI. V1/v2 kan bara nå denna renderer genom en
   avgränsad kompatibilitetsingång.
4. **Protokollgrind:** `GRAPH_BINDINGS` äger versionspinnade
   `network.ipv4.address@1` och `network.ipv4.static-route@1`.
   Delad `_ipv4_settings` genererar INET-konfiguration. Alla andra
   schema-/protokollkategorier förblir blockerade vid körning.
5. **Kompatibilitet:** NED-namnens historiska hash beräknas av ett
   renodlat, legacy-kompatibelt digest-payload. Detta är **inte**
   dokumentmodellen eller kompilatorns arbetsrepresentation. Explicit
   `project_v3_physical_only` bevaras endast för migrationstestning.

## Kontroller och regressioner

- V1-fixturens exakta hash och v3/v1-samma NED/INI kontrolleras där
  v3-körningen är uttryckligen bunden. Äldre egenkonfigurator-XML får inte
  smygköras via v3.
- Tester underkänner osäkra memory/INI-optioner och dokument med
  oförutsedda bindningsfält, felaktiga fälttyper och gate-budgetöverträdelse.
- En separat regression mockar `_legacy_topology` till undantag och
  kräver att v3-validering och v3-kompilering fortfarande fungerar.
- CI, verifierad motorevidens och versionsbunden råresultatreplay ska
  alltid rapporteras på **exakt testad HEAD**; resultat från tidigare
  commits kan inte ärvas.

## Kvarstående merge-blockerare (inte implementerade eller godkända)

1. **V3-native editor:** `webapp/app.js` redigerar fortfarande v1/v2.
   Fullständig grafredigering av resurser, relationer och fakta genom
   samma v3-kontrakt krävs. Det är otillåtet att maskera v3 som v2 för att
   återanvända gamla UI-reglage.
2. **Exekverbara protokolladaptrar:** verifierad v3-bindning för VLAN/STP,
   OSPF och minst en olikartad familj saknas. Ren schemaacceptans eller
   äldre expert-INI räcker inte.
3. **Generisk feldiagnostik:** den observerbara evidensen behöver kausala,
   versionerade felmodeller som fungerar över adaptergränser, inte en
   protokollhårdkodad diagnos per feltyp.
4. **Utökad grafprövning:** generella logiska medier, flera fysiska
   portfamiljer, faktaschemans extensibilitet och nätverk i stor skala
   behöver särskild kontrakts- och resursprovning.
5. **Produktsäkerhet och licens:** granska packad tredjepartsmotor,
   uppdateringsförsörjning, användarinitierad NED/INI, rättigheter och
   OMNeT++-licens före bred distribution.
6. **Slutgrind:** full källkodstäckning, browser-E2E och verkligt pinnad
   OMNeT++/INET-evidens på slutlig HEAD. Grön Static CI ensam är
   inte arkitektur- eller protokollbevis.

## Avgränsning

Denna granskning kartlade repositoryts källträd och koncentrerade
radgranskningen till domän-, IR-, adapter-, kompilator-, projekt- och
API-gränserna samt relevanta tester. Detta dokument påstår **inte** att
varje rad i hela repot eller hela 220 MB-motorbinären har manuellt granskats.
Ingen ny PR, ingen merge, inget byte av simuleringsmotor.


## Ytterligare hårdning – 2026-12-06

- V3-redigeraren `/v3` är direkt kopplad till det kanoniska grafdokumentet och
  återanvänder endast befintligt validerings-/projekt-/motor-API. V1/v2-migration
  sker explicit och atomiskt; v3 redigeras inte genom v1/v2.
- Versionsbunden `network.traffic.icmp@2` binder ett explicit PingApp-stimulus
  med samma pinned INET; äldre `@1` stöds fortfarande endast som dokument.
  Motoracceptans kräver särskild nionde körning och rå-evidensreplay.
- Generisk `sim/diagnostics.py` jämför en kontrollerad faktaintervention med
  negativ kontroll på samma dokument-ID, seed, fysiska graf och motorproveniens.
  Klassificeringen är **associerad intervention**, aldrig bevis på en unik
  rotorsak. Testerna avvisar saknad replay och flera samtidiga faktachanger.
