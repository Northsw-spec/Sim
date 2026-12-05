# Sim – genomförd renovering och återstående acceptans

Datum: 2026-12-05. Granskningens ursprungliga HEAD: `1e6dcec44ce34f81c4a07613fcb15982791e071c`.
Denna status kompletterar den historiska PR #1-granskningen med faktisk verifiering av PR #2. Arbetsbranch: `review/architecture-renovation-2026-12-05`; aktuell kodrevision för motor- och falsifieringsresultaten: `aae49cde33d04d8d73c60e27c55f407f2546bcaf`. PR #2 är den enda aktiva implementations-PR:n. PR #1 är stängd utan merge; `main` är oförändrad.

## Nytt renoveringsinkrement på PR #2

Denna inkrementella omarbetning har genomförts på samma branch. Den nya koden ska fortfarande få en ny ren 10-scenariers motormatris på exakt den publicerade HEAD:en; den historiska 9/9-matrisen ovan är inte bevis för ändringarna nedan.

| Fynd | Aktuell status före slutlig motorgrind | Implementerad kontroll |
|---|---|---|
| F01 | SOURCE-CI PASS | `sim/projects.py` använder 4 MiB för serialiserade byte och samma schema-/referensvaliderare före publicering och vid Load; test av under/på/över gräns, återöppning, fsync-fel och misslyckad post-publicerings-Load |
| F02 | SOURCE-CI PASS | XLSX/ODS avvisar hela arbetsboken över 20 blad med `WORKSHEET_LIMIT`; 0/1/20/21 och korrupta arkiv/XML testas |
| F03 | SOURCE-CI PASS | V1/V2 och CSV/XLSX/ODS bevarar explicit kanaldata; ofullständig typ/parametrar avvisas, GUI Add/Edit har samma fail-closed kontroll |
| F07 | SOURCE-CI PASS | Lista validerar varje JSON-post, schema, typ, id, revision, layout, storlek och symlink isolerat; korrupta poster slår inte ut giltiga |
| F05/F09 | SOURCE-CI PASS; ENGINE återstår | Gemensam terminalstatusmängd testas mellan runner/backend/frontend; lyckade manifesttyper går genom samma oberoende verifierare; saknad eller duplicerad scalar ger `NOT_OBSERVABLE` |
| F06 | SOURCE-CI PASS; stora API-körningar återstår | Runner stdout är en liten versionsbunden kontrollpost; manifest skrivs atomiskt och öppnas via dirfd utan symlinkföljning, med digest och storlekskontroll |
| F08 | PARTIALLY FIXED | Source-only-paket har en committad exakt fil-allowlist och utesluter `docs/evidence` och binärer; separata arkivflöden för råbevis och distribuerbar app återstår |
| F10 | SOURCE-CI PASS | Export och radering delar per-run-lås; komprimering/radering sker utanför global run-manager-lock och race testas samtidigt med polling/cancel |
| F14 | ENGINE PROOF PENDING | Saknat/icke-STP/okänt porttillstånd är inte forwarding; tree-/loopskalärer utelämnas när observationsgrafen är ofullständig; två nya negativa fixtures ligger i 10-fallsmatrisen |

Pre-commit source-sviten passerade 148 tester, Python-kompilering och JavaScript-syntaxkontroll. Chromium-röktestet fann en gammal förväntan som krävde `ENGINE_ERROR` när saknad motor nu redovisas som `NOT_OBSERVABLE`; testet justerades till att acceptera någon av dessa två uttryckliga icke-godkända statusar och körs om efter dokumentations- och kodcommit. Detta är inte en Chrome-körning.

F04:s workspace-/dokumentepoch, F11:s kausala reparationskontrakt, F12:s verkliga v2-bindningar, F13:s skiljelinje mellan discovery och support samt F15:s GitHub-skydd är fortfarande separata blockerare/omgranskningspunkter och inte åtgärdade av inkrementet.

## Aktuell PR #2-verifiering

Den befintliga OMNeT++/INET-miljön återanvändes utan installation eller upstream-ombyggnad. Upstream ARPTest passerade med `opp_run` och laddade `libINET.so`. Sim-matrisen på kodrevision `aae49cde33d04d8d73c60e27c55f407f2546bcaf` verifierade 9/9 scenarier med rå `.sca/.vec/.vci` och oberoende replay. En falsk positiv verifierare accepterade en omhashad, försvagad rubric; källors provenancebindning och resultatsindexkontroll reparerades och 20 manipulerade kopior avvisades. Full rapport: [motorverifiering och arkitekturprov](ENGINE_VERIFICATION_2026-12-05.md).

Råa scenariobevis för kodcommit A finns som en 3,9 MB evidensbilaga i [docs/evidence](evidence/pr2-engine-evidence-aae49cde33d04d8d73c60e27c55f407f2546bcaf.tar.xz). Den innehåller inte OMNeT++/INET-motorbinärer; en oberoende replay kräver en kompatibel, hashpinnad installation. Den slutliga rapport-HEAD ska också kontrolleras med en ren 9-scenariomatris; dess lokala index är `work/pr2-engine-matrix-final-head/suite-index.json`.

## Verifierade förbättringar

| Område | Status | Kod och verifiering |
|---|---|---|
| Bedömningsorakel | SOURCE-CI PASS | `sim/assess.py` centraliserar assertions, kräver verkliga skalärer för `SCENARIO_VERIFIED`; numerisk likhet hanteras utan falsk pass på NaN |
| Oberoende råbevis | SOURCE-CI PASS | `tools/verify_evidence.py` återskapar NED/INI och räknar om skalärer/loggkontroller mot arkivet; fler källfiler täcks av SHA |
| Referens/elevreparation | SOURCE-CI PASS | `AppState._materialize_run_inputs` sparar elevdokumentet och väljer separat reparationsrubric; aldrig originalnätet för en elevreparation |
| Importens filidentitet | SOURCE-CI PASS | Dubbla filnamn avvisas innan kandidaten skapas |
| Async projektsparning | BROWSER-CI PASS | Senare frontend-ändringar bevaras; projektbyten skyddas med workspace-epoch; backend har låsta atomiska revisioner |
| Neutral v2-modell | SOURCE-CI PASS | V1→V2→V1 är ekvivalent för de nio scenarierna; typade interface, IPv4, VLAN, statiska routes, OSPF och dokument-only kontrakt |
| INET-projektion för IPv4 | SOURCE-CI PASS; typed-binding ENGINE NOT RUN | Legacy-fixturer använder rå INI/XML och är motorverifierade i matrisen. Typad v2-IPv4 är ännu begränsad till en adress på `ethg[0]` och har inte en egen vertikal motorfixture; konflikt med rå configurator-XML blockeras |
| Modellprofiler | SOURCE-CI PASS | En gemensam profilkatalog; OSPF-routens felaktiga NED-typ korrigerad |
| Projekt/import separerade | SOURCE-CI PASS | `sim/projects.py` och `sim/import_service.py` separerar ansvar från HTTP-service |
| API-integration | SOURCE-CI PASS | Verklig loopback-HTTP med auth, spara/öppna, v2-migrering, v2-import, felaktig import och otillgänglig motor |
| Native v2 GUI | BROWSER-CI PASS | Migrering från v1, rendering/redigering av enheter och verkliga interface-ID:n, sparning/öppning, VLAN42 och portval, dokument-only motorstatus |
| Source-faithful v2 import | SOURCE-CI + BROWSER-CI PASS | CSV/XLSX/ODS via parser; explicita tabell- och kolumnmappningar av devices, links, IPv4, VLAN, routes, OSPF; inga inferenser, hash och sourceCells i importkvitto |
| Fysiska portar | BROWSER-CI PASS | SVG-portar kommer från deklarerade NED gate-index/v2 interface-ID:n, inte generiska dekorationer; begränsat antal synliga med explicit +N |
| Incidentrapport | BROWSER-CI PASS | JSON-export visar elevens hypotes och åtgärd som overifierade anteckningar, separat från körstatus och råbevisreferenser; inget fabricerat motorpass |
| Chrome-gränssnitt | Local Chrome `BLOCKED`; Chromium smoke PASS | Google Chrome saknas lokalt (`/opt/google/chrome/chrome`). Samma smoke-flöde passerade i Chromium med `pageErrors=[]`; detta räknas inte som Chrome. GitHub Chrome-körningar gäller endast de commit-SHA som deras jobbloggar anger. |
| Asynkrona arbetsytor | SOURCE-CI + BROWSER-CI | Gamla pollsvar knyts till en workspace-epoch så att en tidigare körning inte kontaminerar nästa projekts rapport |
| Körarkiv med säker radering | SOURCE-CI + BROWSER-CI PASS | Ingen automatisk gallring. Användaren kan lista/inspektera och radera explicit avslutade körningar; aktiva och pågående arbetare skyddas, symlänkar följs inte |
| Katalogens bevisstatus | SOURCE-CI + BROWSER-CI PASS | Nio referensfixturer har nu status `ENGINE_REVALIDATION_REQUIRED`, inte ett oföränderligt `SCENARIO_VERIFIED` på omkörd HEAD |
| Körkö-preflight | SOURCE-CI PASS | Kompilering av begärt nätverksdokument och granskning av assertions-enhets-ID:n före run-ID, worker och extern motor |
| Konsoliderad G2-grind | SOURCE-CI PASS; matris på `aae49cde` PASS | `verify_g2_engine.py` delegerar till den enda kanoniska körmatrisen och verifieraren; status kan inte komma från enbart runnerns stdout |
| Evidensfärskhet och gränser | SOURCE-CI PASS | Matrisen avvisar återanvända arkiv och paths utanför output; råfil- och scalar-parser har resursgränser |
| Råevidensexport | SOURCE-CI + BROWSER-CI PASS | Autentiserad tar.gz med run.json och exakt råinnehåll från avslutad körning; explicit export utan att fabricera motorgodkännande; symlink och storleksgränser |
| Reproducerbar motorcheck | ENGINE PASS på `aae49cde`; slutlig rapport-HEAD kontrolleras separat | `tools/run_engine_matrix.py` kör de nio scenarierna genom en enda runner och oberoende evidensverifierare med tidsgräns; se indexvägen ovan |

## Verkliga återstående blockerare

1. **Oberoende replaymiljö och slutligt råbevis.** Ett granskningsbart arkiv för kodcommit `aae49cde` finns i PR #2. En extern replay har inte genomförts och kräver samma hashpinnade OMNeT++/INET-installation; hosted CI saknar den. Final-head-matrisens råbevis finns lokalt. Statisk CI/Chrome är inte en ersättning.
2. **Full v2 GUI och verifierade modeller.** Browsern stöder nu native v2 för huvuddelen av nätverksfakta, stable interface-ID:n och säkra ändringar. Kvarstår: avancerad port-/protokollinspektion, bättre ValueMaps, konsistenta egenskapsformulär för alla typer, massiv topologi-UI och verifierad serverbindning för semantiska funktioner. Native v2 är ännu inte likvärdigt med full CPT-konfiguration.
3. **Protokollbindningar.** VLAN, static routes, OSPF och tjänster som lagras i v2 är ännu `NOT_SEMANTICALLY_BOUND` och kan inte användas som om de redan hade verifierade INET-bindningar.
4. **Rikare import till v2.** Implementerad explicit source-faithful import för devices, links, IPv4, VLAN, statiska routes och OSPF. Fortfarande saknas kompletta metadata-/relationstyper (t.ex. tjänster, trafik, fel) samt interaktiv konflikthantering och avancerade ValueMaps.
5. **Professionellt undervisningsflöde.** Reparationsrubrics och grundläggande JSON-incidentrapport finns, men ingen uthållig elevsessionsdatabas, komplett rubric med hypoteslogg, kontrollerad fault injection, historisk elevpoäng eller 20+ distinkta realistiska övningar.
6. **Interaktiv körkontroll.** Packet timeline, paus/steg och liveprotokollinspektion har ännu inte verifierad runtime-bridge.
7. **Distribution och licens.** En reproducerbar, offline källkodsarkivbyggare är implementerad men en verklig Linux-installatör med stöd för motorinstallation/uppgradering saknas. OMNeT++ Academic Public License måste bedömas separat innan kommersiell distribution.
8. **Mer omfattande säkerhet/skalning och oberoende slutgranskning.** Bounded rendering och explicit arkivradering har införts, men avancerad fuzzing, större topologiprestanda, modell-/parametertäckning, hotmodellgranskning och Legacy UI-pixeljämförelse kvarstår.

## Senaste verifierade koderbjudande

`128` Python-tester, Python-kompilering och JavaScript-syntaxkontroll passerade på kodinnehållet i `aae49cde33d04d8d73c60e27c55f407f2546bcaf`. Lokal Google Chrome-smoke är `BLOCKED`; motsvarande testflöde i Chromium passerade. Motormatrisen på samma kodinnehåll passerade 9/9. Exakta motor- och falsifieringsresultat samt nivåskillnader finns i [motorverifieringsrapporten](ENGINE_VERIFICATION_2026-12-05.md). Grönt source-only-resultat utan OMNeT++/INET innebär inte protokollverifiering.

## Mergepolicy

Håll PR #2 som draft tills de blockerande slutgrindarna är verifierade. PR #1 är stängd utan merge och ska inte återöppnas.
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

## Samlad PR och bevisgräns

Sedan 2026-12-05 är PR #1 stängd **utan merge** och PR #2 är den enda öppna PR:n, riktad direkt mot `main`. Koden i PR #2 innehåller hela tidigare grunden plus denna renovering. En stängd PR #1 innebär alltså inte att källkod kastats.

Alla statusfält i katalogen är numera `ENGINE_REVALIDATION_REQUIRED` i stället för en statisk `SCENARIO_VERIFIED`-etikett. Historiska körresultat i `docs/verification.md` saknar tillgängliga råbevis i själva repot och får inte citeras som aktuell testgrind.

Evidensverifiering är kontroll av källcommit, INET/OMNeT++ binärpinnar, filhashar och återskapade NED/INI/scalar-assertions. **En SHA-256-hash bevisar integritet relativt manifestet, inte kryptografiskt att motorn faktiskt producerade filen.** Ingen digital signatur eller hårdvaruattestering är implementerad. Oberoende granskare ska kräva att slutliga råkörningar går att hämta och själva återspela verifieringen.
