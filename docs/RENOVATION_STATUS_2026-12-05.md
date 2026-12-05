# Sim – genomförd renovering och återstående acceptans

Datum: 2026-12-05. Granskningens ursprungliga HEAD: `1e6dcec44ce34f81c4a07613fcb15982791e071c`.
PR #2 på `review/architecture-renovation-2026-12-05` är den enda aktiva implementations-PR:n. Dess tidiga konsolideringsändringar publicerades via GitHub-kopplingen; den här verifieringsuppdateringen fortsätter på samma branch. PR #1 är stängd utan merge och `main` är inte ändrad.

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
| API-integration | SOURCE-CI PASS | Verklig loopback-HTTP med auth, spara/öppna, v2-migrering, v2-import, felaktig import och otillgänglig motor |
| Native v2 GUI | BROWSER-CI PASS | Migrering från v1, rendering/redigering av enheter och verkliga interface-ID:n, sparning/öppning, VLAN42 och portval, dokument-only motorstatus |
| Source-faithful v2 import | SOURCE-CI + BROWSER-CI PASS | CSV/XLSX/ODS via parser; explicita tabell- och kolumnmappningar av devices, links, IPv4, VLAN, routes, OSPF; inga inferenser, hash och sourceCells i importkvitto |
| Fysiska portar | BROWSER-CI PASS | SVG-portar kommer från deklarerade NED gate-index/v2 interface-ID:n, inte generiska dekorationer; begränsat antal synliga med explicit +N |
| Incidentrapport | BROWSER-CI PASS | JSON-export visar elevens hypotes och åtgärd som overifierade anteckningar, separat från körstatus och råbevisreferenser; inget fabricerat motorpass |
| Chrome-gränssnitt | BROWSER-CI PASS | Verklig Chrome, skapa och länka enheter, spara/öppna, ladda scenario, korrekt negativt motorfall; incidentrapportsnedladdning |
| Asynkrona arbetsytor | SOURCE-CI + BROWSER-CI | Gamla pollsvar knyts till en workspace-epoch så att en tidigare körning inte kontaminerar nästa projekts rapport |
| Körarkiv med säker radering | SOURCE-CI + BROWSER-CI PASS | Ingen automatisk gallring. Användaren kan lista/inspektera och radera explicit avslutade körningar; aktiva och pågående arbetare skyddas, symlänkar följs inte |
| Katalogens bevisstatus | SOURCE-CI + BROWSER-CI PASS | Nio referensfixturer har nu status `ENGINE_REVALIDATION_REQUIRED`, inte ett oföränderligt `SCENARIO_VERIFIED` på omkörd HEAD |
| Körkö-preflight | SOURCE-CI PASS | Kompilering av begärt nätverksdokument och granskning av assertions-enhets-ID:n före run-ID, worker och extern motor |
| Konsoliderad G2-grind | SOURCE-CI PASS, ENGINE PENDING | `verify_g2_engine.py` delegerar till den enda canonical engine-matrisen och verifieraren; status kan inte komma från enbart runnerns stdout |
| Evidensfärskhet och gränser | SOURCE-CI PASS | Matrisen avvisar återanvända arkiv och paths utanför output; råfil- och scalar-parser har resursgränser |
| Råevidensexport | SOURCE-CI + BROWSER-CI PASS | Autentiserad tar.gz med run.json och exakt råinnehåll från avslutad körning; explicit export utan att fabricera motorgodkännande; symlink och storleksgränser |
| Reproducerbar motorcheck | IMPLEMENTED / ENGINE PENDING | `tools/run_engine_matrix.py` kör de nio scenarierna genom en enda runner och oberoende evidensverifierare, bounded time |

## Verkliga återstående blockerare

1. **Riktig engine-evidens på slutlig HEAD.** Den installerade, versionlåsta OMNeT++/INET-motorn finns inte tillgänglig i GitHub hosted CI; kör och publicera alla nio råkörningar med källhashar. Statisk CI/Chrome med avsiktligt frånvarande motor är aldrig ersättning.
2. **Full v2 GUI och verifierade modeller.** Browsern stöder nu native v2 för huvuddelen av nätverksfakta, stable interface-ID:n och säkra ändringar. Kvarstår: avancerad port-/protokollinspektion, bättre ValueMaps, konsistenta egenskapsformulär för alla typer, massiv topologi-UI och verifierad serverbindning för semantiska funktioner. Native v2 är ännu inte likvärdigt med full CPT-konfiguration.
3. **Protokollbindningar.** VLAN, static routes, OSPF och tjänster som lagras i v2 är ännu `NOT_SEMANTICALLY_BOUND` och kan inte användas som om de redan hade verifierade INET-bindningar.
4. **Rikare import till v2.** Implementerad explicit source-faithful import för devices, links, IPv4, VLAN, statiska routes och OSPF. Fortfarande saknas kompletta metadata-/relationstyper (t.ex. tjänster, trafik, fel) samt interaktiv konflikthantering och avancerade ValueMaps.
5. **Professionellt undervisningsflöde.** Reparationsrubrics och grundläggande JSON-incidentrapport finns, men ingen uthållig elevsessionsdatabas, komplett rubric med hypoteslogg, kontrollerad fault injection, historisk elevpoäng eller 20+ distinkta realistiska övningar.
6. **Interaktiv körkontroll.** Packet timeline, paus/steg och liveprotokollinspektion har ännu inte verifierad runtime-bridge.
7. **Distribution och licens.** En reproducerbar, offline källkodsarkivbyggare är implementerad men en verklig Linux-installatör med stöd för motorinstallation/uppgradering saknas. OMNeT++ Academic Public License måste bedömas separat innan kommersiell distribution.
8. **Mer omfattande säkerhet/skalning och oberoende slutgranskning.** Bounded rendering och explicit arkivradering har införts, men avancerad fuzzing, större topologiprestanda, modell-/parametertäckning, hotmodellgranskning och Legacy UI-pixeljämförelse kvarstår.

## Senaste verifierade koderbjudande

Alla påståenden ovan gäller de koddelar som specificeras och bygger på enhetstester/Chrome-jobb. Inget green CI-resultat utan OMNeT++/INET innebär att protokollbeteende har verifierats. Exakta testantal och commit-SHA för varje körning finns i PR #2:s GitHub Actions-kontroller.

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

