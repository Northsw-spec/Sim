# Motorverifiering och arkitekturprov för PR #2

Datum: 2026-12-05. Repository: `Northsw-spec/Sim`. Arbetsbranch: `review/architecture-renovation-2026-12-05`. PR: [#2](https://github.com/Northsw-spec/Sim/pull/2), draft mot `main`.

## Sammanfattning

- **Motor:** PASS lokalt. Den befintliga, versionslåsta OMNeT++/INET-installationen återanvändes. Ingen installation eller upstream-ombyggnad gjordes.
- **Upstream ARPTest:** PASS med faktisk `opp_run`, laddat `libINET.so`, 10 sekunders simulering och råa `.sca/.vec/.vci`.
- **Sim-matris:** 9/9 `SCENARIO_VERIFIED` på källcommit `aae49cde33d04d8d73c60e27c55f407f2546bcaf` efter att evidenskedjan reparerats.
- **Falsifiering:** 21/21 kontroller fick förväntat utfall: den orörda evidensen verifierades och 20 manipulerade kopior avvisades.
- **Källkod:** 128 tester, Python-kompilering och JavaScript-syntaxkontroll passerade på samma kodinnehåll. Google Chrome saknas i den här miljön; samma browser smoke passerade i Chromium med 0 sidfel.
- **Arkitekturbeslut:** **OMFORMA** verifieringsgränsen, behåll repositoryt och OMNeT++/INET-grunden. G3 och bredare typade INET-bindningar är ännu blockerade.

Evidensfilerna finns lokalt under `/workspace/Sim/work/` och har inte laddats upp till GitHub. En extern PR-granskare kan därför inte hämta de stora råfilerna från PR:n. Hashar ger integritet relativt manifestet, inte en kryptografisk signatur eller motorattestering.

## Motoridentitet

Motorrot: `/workspace/Sim-engine`. `tools/run_engine_matrix.py` använde denna rot med `--no-build`. Den enda byggda binären under arbetet var Sim-ägd RSTP-observatör, kompilerad mot befintliga headers/bibliotek.

| Artefakt | Version/bygg | SHA-256 |
|---|---|---|
| `activate.sh` | befintlig miljö | `1e8716da5103f87cc0c2855bd10eda285b88ab0f90d0f8274de8ae6b1de0d215` |
| `opp_env` (`opp-env-venv/bin/opp_env`) | befintlig launcher | `f729fa4d17ed28227451f39a6df5bd46c444dea5917693aa5e4a3265e166abb2` |
| `opp_run` (`omnetpp-6.4.0/bin/opp_run`) | OMNeT++ 6.4.0, build `260506-2cf25223fe` | `ec6682b0d26f3756d4cc1a173bf972547f0822d03e2a56aca5754e764c731913` |
| `inet-4.7.0/src/libINET.so` | INET 4.7.0 | `89dc037f8cce599ac74d0e84b1f7ce5a212fd87e1de7278fc8906b82caf45096` |
| Sim `StpResultRecorder` extension | byggd för denna matris | `e346bb215f9a68859e5734efdc1f5aaec9106565cc081f9844f7c969dfd20556` |

INET:s lokala `Version`-fil rapporterar revision `dfe270b21f38856874e3ba50ef964bd557e4bb99`, vilket motsvarar upstream `v4.7.0`. Källträdet saknar `.git`, så det går inte att bevisa hela källträdets revision med lokal Git-metadata. Inventariet deklarerar 1 274 NED-filer; hashkontrollen fann 0 saknade deklarationer och 0 hashavvikelser. OMNeT++-körloggen anger Academic Public License, `NOT FOR COMMERCIAL USE`; detta arbete gör ingen distributions- eller licensbedömning.

## Oberoende upstream-körning

Körning: `/workspace/Sim-engine/evidence/pr2-upstream-arp-0b0170b98a828aa83f025f584b913c6c3efafab3/`.

- Kommando och exitkod finns i `command.txt` respektive `exit-code.txt` (exit 0).
- Körloggen visar `Version: 6.4.0, build: 260506-2cf25223fe` och `calling init: /workspace/Sim-engine/inet-4.7.0/src/libINET.so`.
- Upstream `examples/ethernet/arptest`, config `ARPTest`, kördes till 10 s och nådde event #290641.
- Råfilerna `ARPTest-#0.sca`, `.vec` och `.vci` skapades. Sim-orakel användes inte.

Denna upstream-kontroll är separat från och räknas inte som ett Sim-scenario.

## Sim-matris

Matrisindex: `work/pr2-engine-matrix-aae49cde33d04d8d73c60e27c55f407f2546bcaf/suite-index.json`. Varje manifest innehåller källcommit, ren arbetsyta, seed, motorhashar, laddad INET-sökväg, NED/INI, förväntningar, assertions och råfilhashar. De vanliga scenarierna har 10 råfiler; RSTP-fallen har 13 inklusive den laddade produktägda extensionen.

| Scenario | Status | Seed | Faktisk observation |
|---|---|---:|---|
| `direct-hosts` | `SCENARIO_VERIFIED` | 1 | 2 ping skickade, 2 mottagna, 0% förlust, 0 `NoRoute`-drop. |
| `switched-hosts` | `SCENARIO_VERIFIED` | 7 | 2 ping skickade och mottagna, 0% förlust, 0 `NoRoute`-drop via INET-switch. |
| `missing-route` | `SCENARIO_VERIFIED` | 1 | 2 ping skickade, 100% förlust, 0 mottagna, 2 `NoRoute`-drop; konfiguratorn har routes avstängda i fixturen. |
| `vlan-two-switch` | `SCENARIO_VERIFIED` | 11 | TCP-scenario: 1 048 576 byte skickade och 1 048 576 mottagna genom två switchar. |
| `vlan-two-switch-bad-tag` | `SCENARIO_VERIFIED` | 12 | 0 byte mottagna; 1 paket räknat i VLAN-ingressens drop-observation; råa paketvektorer finns. |
| `ospfv2-path` | `SCENARIO_VERIFIED` | 17 | 10 `packetSent`, 10 `packetReceived`, 10 `echoedPk`; två routrar i denna fixtur. |
| `ospfv2-area-mismatch` | `SCENARIO_VERIFIED` | 19 | 10 skickade, 0 mottagna/echo, 10 `NoRoute`-drop; två routrar. |
| `rstp-ring` | `SCENARIO_VERIFIED` | 13 | Observern läste INET-porttillstånd: minst 1 discard-port, 2 aktiva forwarding-länkar, ansluten loopfri trädgraf. |
| `rstp-disabled-loop-control` | `SCENARIO_VERIFIED` | 13 | 3 noder, 3 forwarding-länkar, `stpLoopFree=0`, `stpTree=0`; topologi-only kontroll, utan positiv datapaketvektor. |

De två OSPF-fallen bevisar de listade scalar-utfallen, men varken fixtur eller observerad evidens visar en tre-router-granne/route-tabell eller länkfel-konvergens. RSTP-observatören använder OMNeT++ `Topology` och INET `Ieee8021dInterfaceData`; den negativa kontrollen bevisar den aktiva grafen, inte en dataplanstorm.

Efter att den här rapporten committats görs en sista matris på den dåvarande, rena PR-HEAD. Dess exakta SHA och utfall finns i `work/pr2-engine-matrix-final-head/suite-index.json`; indexet, inte den här rapportfilens commit-ID, är källan för den exakta omkörningsrevisionen.

## Falsifiering och reparation av evidensgränsen

På den tidigare runner-versionen accepterades en manipulerad `direct-hosts`-körning efter att testaren sänkt kravet `Pings sent >= 1` till `>= 0` och räknat om manifestets expectation-, dokument- och assertion-hashar. Grundorsaken var att verifieraren validerade intern hashkonsistens men inte band ursprungliga källdokument/rubric till den committade scenario-katalogen. Även `.vec/.vci` saknade fullständig kontroll av indexsummeringar och faktisk trafikvektor.

Reparationen i [scenario_provenance.py](../sim/scenario_provenance.py), [run_scenario.py](../tools/run_scenario.py), [verify_evidence.py](../tools/verify_evidence.py) och [sca.py](../sim/sca.py):

- Arkivera de exakta indatabyte som runnern fick.
- Knyt `REFERENCE`-körning till committat scenario + exakt rubric-hash. Tillåt `REPAIR` endast med samma stabila scenario-ID och committad reparationsrubric. Obunden rubric kan inte få `SCENARIO_VERIFIED`.
- Kräv exakt ett `.sca`, `.vec` och `.vci` i resultatkatalogen. Kontrollera vector-deklarationer, samples, ändligt numeriskt innehåll, indexfilens deklarationer/block och att indexsummeringar matchar `.vec`.
- När rubricen kräver trafik måste en positiv paketvektor observeras. Topologi-only RSTP-rubricen gör inget dataplananspråk.
- Uppgradera verifieraridentiteten till `r0-3` och hasha alla kodfiler som påverkar matris, kompilering och replay.

Falsifieringsresultat: `work/pr2-engine-matrix-aae49cde33d04d8d73c60e27c55f407f2546bcaf/falsification-results.json`. Orörd evidens passerade. 20 kopior avvisades: försvagad rubric med samtliga interna hashfält omräknade; ändrat källdokument med hashfält omräknade; ändrade scalarer (`0`, `NaN`, `Infinity`); saknad `.sca/.vec/.vci`; nollställda paketvektorer med omräknat index och hash; korrupt indexsummering; fel källhash/commit/seed/revision/motorversion/INET-hash; ändrad INI; fel modul; duplicerad scalar; och extern symlänk. Befintliga unit/kontraktstester täcker dessutom runner-PASS på icke-noll exitkod, timeout/cancel, resursgränser, felaktiga scalars och återhämtning.

Denna kedja kontrollerar integritet relativt källkod/manifest. Den ger ingen extern signatur och råbevisen är ännu inte åtkomliga från GitHub.

## R1, källkod och browser

På kodinnehållet i `aae49cde33d04d8d73c60e27c55f407f2546bcaf`:

- `python3 -m unittest discover -s tests -v`: **128 tester, PASS**. Däribland verklig loopback-HTTP/API, två samtidiga process-sparningar med samma basrevision (exakt en vinnare), stale-revision/atomisk Save, avbrott under `PREPARING`, timeout och service shutdown med processgruppsstädning, processrecovery, aktiva-run-gräns och lagringskvoter.
- `python3 -m py_compile sim/*.py tools/*.py`: PASS.
- `node --check webapp/app.js` och `node --check webapp/typed-editor.js`: PASS.
- `git diff --check`: PASS före commit.
- `python3 tools/browser_smoke.py`: **BLOCKED**; Playwright hittade inte Google Chrome på `/opt/google/chrome/chrome`. Chrome installerades inte.
- Chromium-körning av samma smoke-flöde med en temporär launcherändring (ingen tracked UI-ändring): **PASS**; topologiredigering, Save/Open, scenario workspace, förväntat engine-missing-avslag, råbevisnedladdning, v2 VLAN, v2 import, portar och asynkrona kontroller; `pageErrors=[]`. Detta är Chromium, inte Google Chrome, och saknar verklig motor i browserflödet.

R0:s lokala kör- och replaykrav samt R1:s täckta testinvarianter passerade. R0:s externa tillgänglighetskrav är **BLOCKED** tills ett rimligt, licenssäkert evidenspaket görs åtkomligt för PR-granskare.

## Arkitekturprov A–D och beslut

| Prov | Resultat på denna evidens | Öppet krav |
|---|---|---|
| A — Ethernet/IPv4/statisk route | Delvis. Direkt host och saknad-route-kontroll körs med seed och paket/scalars; missing-route-fixturen stänger av configurator-routes. | Två olika statisk-routingtopologier, positiv route, kausal route-reparation, irrelevant kontroll och återställning saknas. Ingen verifierad typed static-route→INET-bindning. |
| B — VLAN/bridging/STP | Delvis starkt. Två switchars VLAN/TCP ger 1 MiB; fel tagg ger 0 mottagna byte och ingress-drop. RSTP-observatören läser riktiga INET-porttillstånd och jämför aktiv graf med/utan STP. | VLAN-funktionen ligger i äldre råa inställningar, inte en verifierad v2-bindning. Negativ RSTP-fixtur är topologi-only och mäter inte dataplanloop/storm. |
| C — Dynamisk routing | Två-router OSPF positivt och area-mismatch negativt körs med rå trafik-/drop-skalärer. | Kravet på minst tre routrar, neighbor-/route-table-observation, länkfel, konvergens och återhämtning är inte testat. |
| D — Annan INET-familj | TCP `TcpSessionApp`/`TcpEchoApp` med faktiska byte och paket genom VLAN-topologin. | Annan modellfamilj som Wi-Fi/BGP saknas; TCP-provet återanvänder Ethernet/IPv4-stack och äldre råa inställningar. |

## P1 adversariell kodgranskning

Granskningen avser kodinnehållet i `aae49cde33d04d8d73c60e27c55f407f2546bcaf`. Den är en avgränsad källkod-/testgranskning, inte en oberoende säkerhetsrevision.

| Fråga | Kodbevis och test | Bedömning |
|---|---|---|
| A. Neutral domänmodell | `sim/semantic.py` har separata stabila device/interface/link-ID:n och typed IPv4/VLAN/route/OSPF-fakta; `viewLayout` hålls i UI-projektionen. `tests/test_semantic_v2.py` täcker migration, interface-referenser och lossless v1→v2→v1 för nio fixtures. | Koordinatfri och relationstypad, men device-binding innehåller ett uttryckligt INET/NED-val; inte en engine-neutral portabilitetsgaranti. |
| B. Generellt bindningslager | `sim/compiler.py` genererar NED/INI från inventoryvaliderade NED-typer och inställningar. `sim/semantic.py:341-374` är en uttrycklig whitelist: typed IPv4 har en begränsad configuratorprojektion; andra typed network features avvisas innan run. | Compiler generisk för validerade legacy NED/INI-beskrivningar; semantisk v2→INET-yta är ännu snäv och inte plugin-/model-family-generell. |
| C. En sanningskälla | `inetOverrides.status`, duplicate-authority-regeln för IPv4 configurator-XML och `project_v2_to_v1` fail-closed-grind för VLAN/routes/OSPF/services/traffic/faults. `tests/test_semantic_v2.py` och `tests/test_http_api.py` testar konflikt och att obundna fakta inte köas. | Ingen tyst överföring av obundna fakta; äldre scenarios håller fortfarande protokollfakta i rå INI/XML. |
| D. Migration/projektion | `migrate_v1_to_v2` bevarar råa settings som explicit overrides; `project_v2_to_v1` kastar fel för obundna semantiska fakta. `test_all_nine_scenarios_roundtrip_byte_semantically_and_compile_equivalent` kontrollerar fixture-rundtur. | V1-rundtur bevarad för de nio fixturefallen; inga bevis för godtyckliga framtida schemafält eller typed feature-projektion. |
| E. Observation | `sim/sca.py` validerar scalar/vector/index och ger begränsad packet-activity-sammanfattning; `StpResultRecorder.cc` läser OMNeT++ topology och INET-porttillstånd. | Faktiska scalar/vector och RSTP-portobservationer finns; generisk routing/ARP/MAC-tabell, OSPF-neighbor state och eventtimeline saknas. Övriga tillstånd ska behandlas som `NOT_OBSERVABLE`. |
| F. Sekundär nätverksmotor | `tools/run_scenario.py` startar versionpinnad `opp_run`; `webapp/app.js` renderar dokument och resultat men inget protokollpaket. Sökning över Python/JS visar inte en alternativ trafiksimulator. | Ingen parallell Python/JavaScript-protokollmotor identifierad. RSTP C++-extensionen observerar motorens aktiva topology/state och räknar inte paket åt den. |
| G. Protokollspecialfall | V2-bindningen och device profiles har explicita stödgränser; obundna typer blir dokument-only. De nio scenarierna använder ett avgränsat antal legacy parameters/settings. | Nuvarande whitelist är säker men begränsar utbyggnad; bredda inte med controller-specialfall. P2 kräver versionsbundna binding-komponenter och vertikala motorprov. |
| H. Körstatus | `sim/app.py` validerar manifest/evidens innan accepterad status; `sim/assess.py` kräver scalars; `tools/verify_evidence.py` replayar arkiv. API-test `test_missing_engine_cannot_produce_a_verified_scenario` och runner-evidenstester täcker fail-closed-fall. | Statusgränser är betydligt starkare efter A15/A16, men integriteten är hashbaserad utan signatur/attestering och lokala råfiler kan inte hämtas från PR:n. |

### Säkerhet och prestanda

- **Fokuserad dataintegritetssäkerhet: PASS, avgränsad.** 128 Python-tester passerade på kodrevision `aae49cde33d04d8d73c60e27c55f407f2546bcaf`, inklusive autentiserad loopback HTTP/CORS, symlänkar, arkivgränser, ZIP/XML-injektion/bomber, formler utan exekvering, samtidig Save, korrupt journal, kvoter och processgruppsstädning. Separat falsifieringsharness gav 20/20 väntade avslag efter en orörd positiv evidensbaslinje. Full penetrationstest/fuzzing av API/JSON/import/manifest: **NOT RUN**.
- **Skalnings-/prestandamatris 10/25/50 enheter: NOT RUN** på denna ursprungliga rapportrevision. Befintliga 2–3-nodsfall visar inte prestanda i större topologier. Inga CPU/RAM/renderingslatens-påståenden görs.
- **Paketering/licens:** offline source archive existerar och exkluderar motorn. Ingen distribuerbar Linux-installatör eller kommersiell licensbedömning verifierades.

**Beslut: OMFORMA** runner/verifieringsgränsen och behåll motorn/repositoryt. Det falska positiva felet är reproducerat och riktat åtgärdat; det bevisar inte att OMNeT++/INET-grunden ska ersättas. Konfidens: hög för den konkreta verifierarreparationen, medel/låg för generell protokollbredd. G3/R3–R4 är fortfarande **BLOCKED** eftersom A/C-kraven, typed v2-bindning och fler kausala observationer saknas.

## Kvarstående blockerare

1. Publicera åtkomliga, licenssäkra råbevis; just nu finns de bara i den delade workspace.
2. Bygg och verifiera typed v2→INET-bindningar för interface/IP, VLAN, statiska routes och OSPF med positiva, negativa och reparerade fall. Aktuell IPv4-projektion är en adress på `ethg[0]`; de övriga typade fakta är dokument-only eller explicit obundna.
3. Genomför statisk route-provet i två topologier och tre-router OSPF med neighbor/route-observation, länkfel och återhämtning. Lägg till irrelevant kontroll och same-seed-repair där oraklet stöder det.
4. Färdigställ ett verkligt incidentflöde i browsern som kör elevens ändrade dokument; Chromium-smoken bevisar inte motorbaserad träning. Google Chrome-jobbet är separat från den här arbetsmiljön.
5. Packet timeline/pause-step, import→motor full kedja för typed v2, omfattande säkerhetsfuzzing, 10/25/50-topologimätningar, installerare och licensgranskning är inte genomförda här.

**Mergebeslut: `OPEN / BLOCKED`.** Behåll PR #2 som draft. Ingen merge, ny PR eller ändring av `main` har gjorts.
