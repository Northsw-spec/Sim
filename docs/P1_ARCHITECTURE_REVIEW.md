# P1 appomfattande arkitekturprövning

## Bedömning på `main@b2a3e76a27d2ca787a44abc802312646065d7141`

**Utfall: PARTIALLY_VERIFIED. P1 förblir IN_PROGRESS.** Den gemensamma
NetworkDocument v3 → EngineIR → versionsbunden adapterplan → deterministisk
kompilering → OMNeT++/INET → oberoende evidensväg har tydliga kodägare och
verkliga positiva och negativa nativeprov. Två tidigare arkitekturgap, native-
root-apparnas adapterägarskap och compile-manifestet, är åtgärdade i aktuell
kod. Granskningen reproducerade inget nytt strukturellt fel och ger inget stöd
för att ersätta grunden eller lägga till en parallell motor.

Resultatet betyder att gränserna är verifierade inom angivna profiler. Det
styrker inte full Packet Tracer-paritet, alla kombinationer i INET, framtida
motorversioner, alla webbläsare eller obegränsad långtidsdrift. Resurs-
stabilitet, fullständig säkerhets-/licensgranskning och bredd utanför de
exakta profilerna kvarstår öppna. Inget fasbyte beslutas här.

## Omfattning och evidensregel

Prövningen följer [MASTERPROMPT.md §6.1](../MASTERPROMPT.md) genom den aktuella
källkoden, adapterregistret, testerna och exact-HEAD-kontrollerna. Klassningen
`VERIFIED` gäller bara namngivna kontrakt och profiler. `PARTIALLY_VERIFIED`
anger att arkitektur eller funktion har belägg inom ett avgränsat omfång men
att bredare kombinationer, plattformar eller drift saknar bevis.
`DESIGNED_UNPROVEN` används när det finns ett deklarerat kontrakt utan
erforderligt native-beteendebevis. `MISSING` anger saknad funktion.
`INCOMPATIBLE` kräver reproducerad oförenlighet. `BLOCKED` anger ett
identifierat hinder för det påstådda omfånget.

Underlaget omfattar källgranskning av produktens domän-, adapter-,
kompilerings-, körnings-, projekt-, import-, HTTP- och evidensgränser samt
hela det lokala Python-testpaketet. Detta är inte ett manuellt rad-för-rad-
intyg för varje fil eller en extern penetrationstestning.

## Vision → förmåga → arkitektur → bevis

| Vision och gräns | Kodägare | Status och bevisgräns |
|---|---|---|
| Explicit topologi, stabila identiteter och v3-källdokument | `sim/semantic_v3.py`, `sim/v3_structure.py`, `sim/v3_topology.py`, `sim/domain.py` | **VERIFIED** för valideringskontrakten och namngivna produktprofiler. Äldre dokumentversioner migreras inte. Saknade portar, adresser, routes och andra nätverksfakta får inte gissas. |
| Enheter, kapslade NED-moduler, interfaces, gates och medier | `sim/engine_ir.py`, `sim/interface_contracts.py`, `sim/ned_*`, `sim/physical_bindings.py`, `sim/ned_renderer.py` | **PARTIALLY_VERIFIED.** Källinventering, gate-/kanalkontrakt och nativeprov täcker explicit deklarerade modeller och namngivna kompositioner. En NED-typ som finns i upstream är inte automatiskt körbar i Sim. |
| Protokollägarskap, aktivering, beroenden och effekter | `sim/protocol_contracts.py`, `sim/binding_registry.py`, `sim/protocol_projection.py`, `sim/adapter_stage.py`, `sim/adapter_effects.py`, `sim/inet_*_binding.py` | **VERIFIED** för nuvarande releasekontrakt med 47 körbara faktatyper, 29 källägda sviter och 137 obligatoriska nativefall. Registret avvisar bland annat dubbelägare, saknade beroenden och cykler. Andra kombinationer blir inte godkända genom adapterregistrering ensam. |
| IPv4, statisk routing, switching, VLAN, RSTP, OSPF och trafikappar | Versionerade `inet_*_binding.py`, `sim/host_app_composition.py`, `capabilities/engine-proof-coverage-v1.json` | **VERIFIED** inom releasekontraktets namngivna fall och assertions. RFC-fullständighet, allmän vendor-fidelitet och oprövade kompositioner ingår inte. |
| IPv6, NDP, DHCPv6 och OSPFv3 | `sim/inet_ipv6_binding.py`, `sim/inet_icmpv6_binding.py`, `sim/inet_dhcpv6*_binding.py`, `sim/inet_ospfv3_binding.py` | **PARTIALLY_VERIFIED.** Avgränsade IPv6-profiler har verkliga nativeprov. De belägger inte alla routerannonseringar, reläer, prefixdelegering, återförsök eller dynamisk IPv6-routing. |
| Native-root-appar och generell kompileringsproveniens | `sim/native_root_contract.py`, `sim/host_app_contracts.py`, `sim/compile_manifest.py`, `sim/compiler.py` | **VERIFIED** för versionsbundna appägare och manifestkontrakt. Manifestet innehåller källidentitet, modell-/adapterägare, gate/interface-karta och beroenden. Det beskriver konfigurerade effekter och gör inget eget påstående om observerat native-beteende. Replay räknar om manifestet från samma källa. |
| Simulerad tid, fel, pause, step och inspect | `sim/live_control.py`, `sim/native/SimLiveScheduler.cc`, `sim/engine_run_worker.py` | **VERIFIED** för den native-testade eventgränskontrollen och dess journal-/snapshot-kontrakt. Detta är inte bevis för alla framtida modeller eller en generell felsökningsmiljö. |
| Storlek och skalning | `tools/run_v3_scale_integration.py`, `tools/profile_adapter_pipeline.py`, `docs/V3_SCALE_PROOF.md` | **PARTIALLY_VERIFIED.** Nativeprofiler omfattar bland annat 500 värdar. Källprofilering omfattar deklarerade grafer upp till 1 500 noder. Källprofilering är inte native-prestandabevis och ingen av dem styrker godtycklig skala. |
| Versions- och leverantörsgränser | `capabilities/inet-4.7.0.json`, `sim/model_binding.py`, `sim/vendor_binding.py`, `sim/execution_gate.py` | **PARTIALLY_VERIFIED** på den pinnade OMNeT++ 6.4.0 / INET 4.7.0-basen. Andra engine-versioner, fullständiga IOS-/FortiOS-profiler och protokollfamiljer utan nativeprov är **BLOCKED** för beteendepåståenden. |

## Produktens genomgående livscykel

1. **UI och lokal transport.** `webapp` delar editor- och exekveringsgränser.
   `sim/http_server.py` binder loopback. `sim/http_handler.py` kontrollerar
   Host, Origin, åtkomstnyckel, CSRF och storleksgränser före den rena
   route-dispatchen i `sim/app_routes.py`.
2. **Import och layout.** `sim/importers.py`, `sim/import_v3.py` och
   `sim/import_service.py` inspekterar källor och tillämpar uttryckliga
   mappningar innan hela kandidatdokumentet valideras. Layout är separat från
   kanoniska nätverksfakta. Produktflödet accepterar NetworkDocument v3.
3. **Projekt och Save/Open.** `sim/projects.py` äger projektschema,
   dokument- och layoutvalidering. `sim/project_transactions.py` äger lås,
   atomisk publicering, journal och återhämtning. Save och Load använder samma
   validerade persistenskontrakt.
4. **Scenarier, fel och prober.** `capabilities/scenarios.json` definierar
   referensövningar och deras betygskontrakt. `sim/assess.py` och `sim/repair.py`
   kontrollerar utfall och reparationskandidater. `sim/link_fault_probes.py`
   och de typade trafikproberna går genom samma körningsväg som övriga
   produktdokument.
5. **Körning och livscykel.** `sim/engine_run_api.py` tar emot och förbereder
   körningar. `sim/engine_run_setup.py` verifierar motorn och skapar
   produktutökningar. `sim/engine_run_worker.py`, `sim/run_lifecycle.py` och
   `sim/processes.py` äger arbetare, journalskrivning, avbrott och processgrupper.
   Det finns två platser för samtidiga aktiva körningar och explicita byte-,
   CPU-, minnes- och tidsgränser för barnprocesser.
6. **Observation och replay.** `sim/compile_manifest.py` binder kompileringens
   plan. `tools/run_scenario.py` publicerar run-evidens och
   `tools/verify_evidence.py` kontrollerar råfiler och räknar om centrala
   bindningar. `sim/run_observations.py`, `sim/evidence_io.py` och
   `sim/pcap*.py` exponerar separata, källbundna observationer. En
   compile-manifestpost räknas inte som paket- eller routingobservation.
7. **Körkontroll från UI.** Den avskilda livekanalen använder en nyckel per
   körning och körningsbundna, versionskontrollerade snapshots. Nativeprovet
   verifierar pause, step, resume, inspect och felhantering vid eventgränser.

Linux- och native-workflows körs som separata gränser. Webbläsar-smoke saknar
avsiktligt motor och kan därför inte ge native-beteendebevis.

## Gap, allvar, falsifiering och riktning

| Gap och status | Allvar och beroenden | Falsifierande prov | Korrigeringsriktning |
|---|---|---|---|
| Långvarig minnes- och resursstabilitet **PARTIALLY_VERIFIED** | Medel. Beror på körarbetare, processgrupper, historik, evidens och lagringsgränser. Kortare fel-, återhämtnings-, samtidighets- och rensningsprov finns. | En avgränsad, källbunden uthållighetsprofil som visar kvarvarande processer, minne, disk, workers, filbeskrivare och återhämtning över körningsserier. | **BEHÅLL** nuvarande gränser. Inget minnesplatå- eller läckagepåstående görs. Långvariga soak-profiler ingår inte i nuvarande CI-beslut. |
| Webbläsarstöd över Chrome, Chromium och Firefox **PARTIALLY_VERIFIED** | Medel. Beror på editor, layout, projektflöde och webbläsartransport. Nuvarande Linuxpaketprov kör en stödd webbläsarprofil; ett test täcker inte alla tre. | Fullständigt representativt Save/Open-, layout-, import- och körflöde i varje webbläsare som ska ingå i ett tre-webbläsarpåstående. | **BEHÅLL** ett webbläsarneutralt UI-kontrakt. Redovisa varje faktiskt testad webbläsare separat. |
| Fientlig fil-/NED-yta, SCA/SBOM och upstream-autenticitet **PARTIALLY_VERIFIED** | Hög för en publik release. Beror på ZIP/XML/CSV-ingress, inventory, NED-parametrar, motorbinarier och processisolering. Flera gränser har fail-closed tester, men full fuzzning och upstream-autentiserad, reproducerbar källa-till-binär-kedja saknas. | Fuzzning och adversariella arkiv-/projektfall, SCA/SBOM-kontroll samt en autentiserad och reproducerbar källa-till-binär-kedja. | **BEHÅLL** nuvarande källgrindar. Utöka inte främmande NED-exekvering utan separat hotmodell och isolering. |
| OMNeT++ kommersiell licens och distribution **BLOCKED** för kommersiell användning | Releaseblockerare för kommersiell distribution, inte ett fel i källarkitekturen. Licens- och tredjepartsgenomgång krävs. | Juridiskt granskat och dokumenterat distributionsbeslut för de exakta bundlade komponenterna. | **BEHÅLL** kodbasen inom den tillåtna användningen. CI kan inte bevilja användningsrätt. |
| Oprövade INET-kombinationer och vendorfidelitet **DESIGNED_UNPROVEN** eller **MISSING** | Varierar per ny adapter. Beror på explicit faktaschema, modellkälla, adapter, kompilering och egen native assertion. | Ny positiv och negativ exact-HEAD-körning samt oberoende replay som visar källfakta och den avsedda nativeeffekten. | **BEHÅLL** EngineIR och adapterägarskap. Lägg till en familj i taget enligt `docs/PROTOCOL_ARCHITECTURE.md`. |

Ingen strukturell ändring väljs utan ett reproducerat motbevis. Äldre
native-root-app- och compile-manifestbrister får inte rapporteras som aktiva
gap. Det finns ingen aktuell evidens som motiverar `ERSÄTT GRUNDEN`.

## Varierade native- och produktbevis

Den maskinläsbara källgrinden anger 47 körbara faktatyper, 29 sviter och 137
obligatoriska nativefall. Profilernas bevisstyrka följer
`capabilities/engine-proof-coverage-v1.json`; sex construction-only-fall i
generell NED-täckning förblir observations-/konstruktionsprov och får inte
räknas som paketbeteende.

På exakt PR #28-head `2bc0dcda8224fe31ba30803173fa3a854de4ff80` passerade
Static CI run 51026894836 med båda jobben, Linuxpaketering run 51026894656 och
pinned native run 51026894580. Native-jobbet körde alla 54 steg. Linuxjobbet
körde den paketerade applikationskontrollen. Main-only arkivattestering var
`SKIPPED` på PR-eventet. Efter merge till
`main@b2a3e76a27d2ca787a44abc802312646065d7141` passerade Static CI run
51029704268 med browser-smoke. Pushen var dokumentations-only, så Linux och
native startades inte om av sökvägsfiltren. Produktkoden på PR #28-head och
den mergeade main-revisionen är identisk. Detta förväxlar inte PR-körning med
post-merge-test av varje workflow.

Lokal källverifiering på `main@b2a3e76a27d2ca787a44abc802312646065d7141`
gav följande resultat.

- `tools/audit_product_scope.py` passerade.
- `tools/audit_engine_coverage.py --mode static` passerade med 47 faktatyper
  och 29 sviter.
- `python -m unittest discover -s tests -v` passerade 1 370 tester.
- Kompilatorprofilering för `mixed-3` och `scale-25`, Python-kompilering,
  JavaScript-syntax, båda UI-regressionstesterna, C++-provet och
  `git diff --check` passerade.
- Lokal körning av OMNeT++/INET och långvarig resursprofil ingick inte i dessa
  kommandon. Nativepåståenden ovan kommer från GitHub native-jobbet.

## Arkitekturriktning

| Väg | Evidens och avvägning | Beslut |
|---|---|---|
| **BEHÅLL** NetworkDocument v3, EngineIR, versionerade adapterkontrakt, en native motor och oberoende replay | Aktuella gränser har kodägare, negativa kontraktstester och verifierade nativeprofiler. De två tidigare konkreta rotproblemen är korrigerade. Kvarvarande osäkerhet är uttryckligen avgränsad. | Väljs. Den bevarar verifierade identiteter och profilbevis och undviker en ombyggnad som inte grundas på reproducerat fel. |
| **OMFORMA** en identifierad gräns | Motiveras om ett falsifierande prov visar att en central kontraktgräns förlorar källfakta, adapterägarskap, körningsintegritet eller native-observation. Ingen sådan ny rotorsak reproducerades i denna prövning. | Inte vald nu. Omprövas efter ett konkret reproducerbart fel. |
| **ERSÄTT GRUNDEN** | Skulle kräva att v3, IR, adapterlivscykel eller enmotorsväg ersätts. Ingen aktuell test- eller källevidens visar att den verifierade grunden inte kan bära de namngivna profilerna. | Avvisas i nuläget. Byte skulle skapa stora integrations- och regressionskostnader utan visad korrigering. |

## Beslut enligt §6.1

1. **Spårbar visionmatris** finns ovan och pekar mot konkret kod och
   releasekontrakt. Omfånget utanför verifierade profiler är uttryckligt.
2. **Produktlivscykeln** har separata ägare från browser och import till
   Save/Open, nativekörning, observation och replay. Säkerhet och licens är
   redovisade med sina kvarvarande gränser.
3. **Adversariell gapanalys** skiljer implementerade kontrakt, avgränsade bevis,
   saknad funktion och externa releaseblockerare åt. Inga oprövade funktioner
   räknas som verifierade.
4. **Riktningsbeslutet är BEHÅLL.** Ingen ny rotorsak motiverar omformning av
   kärnan. Framtida korrigering ska följa ett reproducerat fel och riktad test.
5. **Varierade prov** finns för L2/L3, IPv4/IPv6, routing, switching,
   applikationer, felförlopp, native-root-komposition och produktlivscykel inom
   deras namngivna kontrakt. Framtida familjer behöver eget bevis.
6. **Efterföljande importbreddning föregås inte.** §6.1 förblir
   `PARTIALLY_VERIFIED` tills resursstabilitet och säkerhets-/leveransgränser
   har tillräckligt underlag för aktuell målbild. Soak-profiler ska inte
   återinföras i CI utan nytt ägarbeslut.

Nästa P1-steg är en avgränsad evidensprövning av resurs- och
säkerhetsgränserna utan långvarig soak, därefter en ny bedömning av om
arkitekturgrinden kan stängas. Import- och protokollbreddning väntar.
