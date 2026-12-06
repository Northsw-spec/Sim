# Sim – säkerhet, tredjepartslicenser och releasegrindar

Datum: 2026-12-06

## Beslut och avgränsning

**PR #3 är en arkitekturkandidat, inte en kommersiellt distributionsklar
produkt.** Denna granskning verifierar valda tillitsgränser i källa men
intygar inte en fullständig manuell rad-för-rad-granskning av alla icke-granskade
filer, en binär reverse-engineering eller extern juridisk bedömning.

## Kritiska blockerare

| Kontroll | Läget och nödvändigt bevis |
|---|---|
| OMNeT++ kommersiell licens | **BLOCKERAD:** Academic Public License 1.1 är avsedd för icke-kommersiellt bruk. Kommersiell användning kräver separat licens/bedömning. Se officiell text https://omnetpp.org/intro/license och licensnotis i `third_party/sim_engine_linux_x86_64/licenses/LICENSE-NOTICE.md`. Inga automatiska källkodstester kan bevilja användningsrätt. |
| INET och andra delar | INET är LGPLv3. Distribution kräver genomgång av exakta tillämpliga krav, upphovsrättsnotiser och eventuell modifierad källkod. En compliance-genomgång/signerat beslut återstår. |
| Bundlad binärmotor | SHA-256 och arkivmanifest säkerställer integritet mot *lagrade* checksummor men inte upstream-autenticitet, reproducerbar byggkedja eller att binären är fri från sårbarheter. SBOM, dependency/SCA, käll-till-binär-reproducerbarhet och autentisk ursprungskontroll återstår. |
| Ogranskade externa modellparametrar | Den verifierade INET-inventeringen är en typgräns, inte bevis för att alla NED-parametrar är säkra. Exekvering av främmande NED-moduler ska inte tillåtas förrän separat sandbox-/threat-model-grind passerat. |
| Fullständig produktacceptans | Flera protokoll- och topologifamiljer saknas eller är avgränsat bundna. Source-CI, browser-CI och enstaka motorfall får inte innebära generell Cisco Packet Tracer-ekvivalens. |

## Kontroller identifierade i källan

- `sim/app.py`: lokal loopback HTTP-åtkomst, temporär accessnyckel,
  CSRF-kontroll, origin-/hostkontroll, run-quota, snapshot och processavslut.
  Dessa kontroller ska ingå i återskapade API-/integrationstester.
- `sim/json_contract.py`, `sim/domain.py`, `sim/engine_ir.py`:
  begränsad JSON-komplexitet, dokumentbudget, uttrycklig NED-typinventering,
  INI-path-grind, XML-referensbegränsning och schema-/referensvalidering.
- `sim/projects.py`: storleksbunden projektpersistens och atomisk save/load.
- `sim/importers.py` och `sim/import_v3.py`: ZIP-/XML-/CSV-inspektionsgränser,
  ingen formel-exekvering, explicit kolumnmappning, source-hashar och
  validering av hela kandidatgrafen före applicering.
- `sim/binding_registry.py`: unika faktaägare och fail-closed exekvering.
  Att stödja en viss NED-typ betyder inte automatiskt att alla dess protokoll
  är typade eller verifierade.
- `tools/run_scenario.py` och `tools/verify_evidence.py`:
  versionlåst motorkörning, separat råevidens och återspelad kontroll.
  En grön GitHub Actions-körning måste matcha exakt testad commit.

## Säkerhetsarbete som fortfarande krävs

1. Hotmodell för webbserver, lagring, importer, JSON/XML, körserver,
   stödda NED-moduler och kompilerbara C++-observatörer.
2. Fuzzning och adversariella negativfall för stora/glesa topologier,
   saknade identiteter, överdriven minne/disk/CPU, race/TOCTOU och
   obehörig lokal HTTP-åtkomst.
3. SBOM + sårbarhets-/licensinventering av varje separat inbäddat beroende,
   systembibliotek, byggverktyg och distributionsväg.
4. Tillverkarlicens- och distributionsgranskning inför kommersiell release.
5. Prestandagrindar på verklig, pinned INET-motor med representativa
   storlekar, inte enbart syntetiska källtester.
6. Manuell teknisk granskning av återstående filer och omfattande browser-/UX-,
   tillgänglighets- och migreringsprov.

## Acceptanspolicy

**Ingen merge till `main` och ingen påstådd produktklarhet** innan blockerarna
är prövade. Påståenden om protokollstöd kräver rå motorobservation och
självständig replay på exakt commit. Kommersiella användningsrättigheter kräver
fristående beslut/avtal, inte enbart en grön automatiserad check.
