# Sim – genomförd renovering och återstående acceptans

Datum: 2026-12-05. Granskningens ursprungliga HEAD: `1e6dcec44ce34f81c4a07613fcb15982791e071c`.
Alla ändringar är gjorda direkt via GitHub-kopplingen, utan Codex, i draft-PR #2
`review/architecture-renovation-2026-12-05`. PR #1 och `main` är inte mergade.

## Verifierade förbättringar

| Område | Status | Kod och verifiering |
|---|---|---|
| Bedömningsorakel | SOURCE-CI PASS | `sim/assess.py` centraliserar assertions, kräver verkliga skalärer för `SCENARIO_VERIFIED`; numerisk likhet hanteras utan falsk pass på NaN |
| Oberoende råbevis | SOURCE-CI PASS | `tools/verify_evidence.py` återskapar NED/INI och räknar om skalärer/loggkontroller mot arkivet; fler källfiler täcks av SHA |
| Referens/elevreparation | SOURCE-CI PASS | `AppState._materialize_run_inputs` sparar elevdokumentet och väljer separat reparationsrubric; aldrig originalnätet för en elevreparation |
| Importens filidentitet | SOURCE-CI PASS | Dubbla filnamn avvisas innan kandidaten skapas |
| Async projektsparning | BROWSER-CI PASS | Senare frontend-ändringar bevaras; projektbyten skyddas med workspace-epoch; backend har låsta atomiska revisioner |
| Neutral v2-modell | SOURCE-CI PASS | V1→V2→V1 är ekvivalent för de nio scenarierna; typade interface, IPv4, VLAN, statiska routes, OSPF och dokument-only kontrakt |
| INET-projektion för IPv4 | SOURCE-CI PASS, ENGINE PENDING | Restriktiv bindning för en IPv4-adress per host på `ethg[0]`, INET 4.7.0; konflikt med rå XML blockeras |
| Modellprofiler | SOURCE-CI PASS | En gemensam profilkatalog; OSPF-routens felaktiga NED-typ korrigerad |
| Projekt/import separerade | SOURCE-CI PASS | `sim/projects.py` och `sim/import_service.py` separerar ansvar från HTTP-service |
| API-integration | SOURCE-CI PASS | Verklig loopback-HTTP med auth, spara/öppna, v2-migrering, felaktig import och otillgänglig motor |
| Incidentrapport | BROWSER-CI PASS | JSON-export visar elevens hypotes och åtgärd som overifierade anteckningar, separat från körstatus och råbevisreferenser; inget fabricerat motorpass |
| Chrome-gränssnitt | BROWSER-CI PASS | Verklig Chrome, skapa och länka enheter, spara/öppna, ladda scenario, korrekt negativt motorfall; incidentrapportsnedladdning |
| Asynkrona arbetsytor | SOURCE-CI + BROWSER-CI | Gamla pollsvar knyts till en workspace-epoch så att en tidigare körning inte kontaminerar nästa projekts rapport |
| Reproducerbar motorcheck | IMPLEMENTED / ENGINE PENDING | `tools/run_engine_matrix.py` kör de nio scenarierna genom en enda runner och oberoende evidensverifierare, bounded time |

## Verkliga återstående blockerare

1. **Riktig engine-evidens på slutlig HEAD.** Den installerade, versionlåsta OMNeT++/INET-motorn finns inte tillgänglig i GitHub hosted CI; kör och publicera alla nio råkörningar med källhashar. Statisk CI/Chrome med avsiktligt frånvarande motor är aldrig ersättning.
2. **Full v2 GUI.** Webbgränssnittet redigerar fortfarande v1; v2 kan migreras, valideras, sparas och för vissa fakta kompileras via API. V2-projekt öppnas inte i v1-editorn för att undvika oavsiktlig dataförlust.
3. **Protokollbindningar.** VLAN, static routes, OSPF och tjänster som lagras i v2 är ännu `NOT_SEMANTICALLY_BOUND` och kan inte användas som om de redan hade verifierade INET-bindningar.
4. **Full import till v2.** CSV/XLSX/ODS mappas ännu bara till v1 devices/links; inga fullständiga typed ValueMaps/konfliktbeslut.
5. **Professionellt undervisningsflöde.** Reparationsrubrics och grundläggande JSON-incidentrapport finns, men ingen uthållig elevsessionsdatabas, komplett rubric med hypoteslogg, kontrollerad fault injection, historisk elevpoäng eller 20+ distinkta realistiska övningar.
6. **Interaktiv körkontroll.** Packet timeline, paus/steg och liveprotokollinspektion har ännu inte verifierad runtime-bridge.
7. **Distribution och licens.** En reproducerbar, offline källkodsarkivbyggare är implementerad men en verklig Linux-installatör med stöd för motorinstallation/uppgradering saknas. OMNeT++ Academic Public License måste bedömas separat innan kommersiell distribution.
8. **Mer omfattande säkerhet/skalning och oberoende slutgranskning.** Paketberoenden, negativtestade större topologier, perf, fysiska modellavvikelser och Legacy UI pixeljämförelse kvarstår.

## Mergepolicy

Håll PR #2 och PR #1 som draft tills de blockerande slutgrindarna är verifierade.
Godkända source-only och Chrome-checks räcker för dessa delmängder, men
**inte** som bevis för färdig simulator eller tillförlitligt nätverksprotokollstöd.

### Körning av verklig motor på en dator där den redan finns

```bash
python3 tools/run_engine_matrix.py --engine-root /workspace/Sim-engine \
  --output work/independent-engine-matrix \
  --allow-extension-build
```

Kommandot installerar inte OMNeT++/INET, använder inte Python för att
simulera nätverkstrafik, vägrar orent källträd, begränsar exekveringstid,
och ger status FAIL om ett scenario saknar råbevis eller oberoende verifiering.
