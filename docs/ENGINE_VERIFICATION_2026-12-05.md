# Motorverifiering och arkitekturprov för PR #2

Datum: 2026-12-05. Repository: `Northsw-spec/Sim`. Arbetsbranch: `review/architecture-renovation-2026-12-05`. PR: [#2](https://github.com/Northsw-spec/Sim/pull/2), draft mot `main`.

**Obs:** De historiska motorresultaten nedan gäller angiven commit, inte de senare
arkitekturändringarna i PR #2. Se
[post-R0-arkitekturen](ARCHITECTURE_RENOVATION_POST_R0.md). Ny exakt-HEAD
motorevidens krävs innan en aktuell referens- eller typed-v2-funktion kan
rapporteras som motortestad.

## Publik R0-evidensbilaga — kodrevision `d602b14`

Denna addendum dokumenterar den offentliga, replaybara 10-fallsmatrisen och verifiering av källkoden `d602b14`. Exakt aktuell PR-HEAD-matris, full SHA och suite-index visas i PR #2:s verifieringsavsnitt. Historiska observationer längre ned avser uttryckligen äldre commits.

- **Git:** `review/architecture-renovation-2026-12-05`, testad kod-HEAD `d602b14ad47c25a3053f469dc2def872a78b3f96`. Befintlig PR #2 är öppen som Draft mot `main`; ingen merge eller ny PR har gjorts.
- **Återanvänd motor:** `/workspace/Sim-engine/activate.sh`, OMNeT++ 6.4.0 `opp_run` och INET 4.7.0 `libINET.so` finns kvar och matchar hashpinnarna i `capabilities/inet-4.7.0.json`. `opp_env` är version 0.36.3.261123. Ingen installering eller ombyggnad av OMNeT++/INET gjordes; endast den Sim-ägda RSTP-observatören kompileras.

| Artefakt | Version/bygg | SHA-256 |
|---|---|---|
| `activate.sh` | befintlig miljö | `1e8716da5103f87cc0c2855bd10eda285b88ab0f90d0f8274de8ae6b1de0d215` |
| `opp_env` (`opp-env-venv/bin/opp_env`) | befintlig launcher | `f729fa4d17ed28227451f39a6df5bd46c444dea5917693aa5e4a3265e166abb2` |
| `opp_run` (`omnetpp-6.4.0/bin/opp_run`) | OMNeT++ 6.4.0, build `260506-2cf25223fe` | `ec6682b0d26f3756d4cc1a173bf972547f0822d03e2a56aca5754e764c731913` |
| `inet-4.7.0/src/libINET.so` | INET 4.7.0 | `89dc037f8cce599ac74d0e84b1f7ce5a212fd87e1de7278fc8906b82caf45096` |

Motormatrisen kördes på en ren checkout av exakt kodrevision `d602b14ad47c25a3053f469dc2def872a78b3f96`:

```bash
python3 tools/run_engine_matrix.py \
  --engine-root /workspace/Sim-engine \
  --inventory capabilities/inet-4.7.0.json \
  --output work/pr2-engine-matrix-d602b14 \
  --timeout 45 --max-total-seconds 600 --allow-extension-build
```

**Utfall: 10/10 `SCENARIO_VERIFIED`, exit PASS.** Varje scenario hade en ny körkatalog, rå `.sca/.vec/.vci`, hashverifiering och oberoende replay. De sju vanliga scenarierna innehåller 10 råfiler vardera; RSTP-scenarierna innehåller 13 vardera inklusive extension-manifest/bibliotek.

| Scenario | Seed | Assertions | Råfiler | Status |
|---|---:|---:|---:|---|
| `direct-hosts` | 1 | 4 | 10 | `SCENARIO_VERIFIED` |
| `switched-hosts` | 7 | 4 | 10 | `SCENARIO_VERIFIED` |
| `missing-route` | 1 | 4 | 10 | `SCENARIO_VERIFIED` |
| `vlan-two-switch` | 11 | 2 | 10 | `SCENARIO_VERIFIED` |
| `vlan-two-switch-bad-tag` | 12 | 3 | 10 | `SCENARIO_VERIFIED` |
| `ospfv2-path` | 17 | 3 | 10 | `SCENARIO_VERIFIED` |
| `ospfv2-area-mismatch` | 19 | 4 | 10 | `SCENARIO_VERIFIED` |
| `rstp-ring` | 13 | 7 | 13 | `SCENARIO_VERIFIED` |
| `rstp-disabled-loop-control` | 13 | 3 | 13 | `SCENARIO_VERIFIED` |
| `rstp-mixed-interface` | 13 | 1 | 13 | `SCENARIO_VERIFIED` |

Index: `work/pr2-engine-matrix-d602b14/suite-index.json`. Publict råevidensarkiv: [pr2-engine-evidence-d602b14ad47c25a3053f469dc2def872a78b3f96.tar.xz](evidence/pr2-engine-evidence-d602b14ad47c25a3053f469dc2def872a78b3f96.tar.xz), 2 130 304 byte, SHA-256 `708a6fe1adba47351096ced25cbc6ced25b25f7b9fc17836228f56bae7350bb4`. Paketet innehåller 109 manifest-hashade råfiler, 10 manifest, suite-index, replayinstruktion och `SHA256SUMS`; det innehåller inte OMNeT++/INET-binärer eller källträd. Råfilerna är knutna till den exakta kodrevisionen ovan. SHA-256 ger integritet relativt manifestet, inte signatur eller motorattestering. Oberoende replay av annan aktör återstår.

- **Källkod:** 148 Python-tester passerade; `py_compile sim/*.py tools/*.py`, `node --check webapp/app.js`, `node --check webapp/typed-editor.js` och `git diff --check` passerade.
- **Browser:** Chromium-smoke passerade 12/12 med `pageErrors=[]`; detta är inte Google Chrome och testet bevisar inte motorkörning genom browsern.
- **F05/F09 negativ API-körning:** avsiktligt felaktig egen assertion gick genom loopback-API och faktisk motor. Motorn returnerade exit 0; `Pings sent=2` mot förväntat minst 100 gav `CUSTOM_ASSERTIONS_FAILED` efter replay, utan falskt pass. Två andra assertions passerade.
- **Skalning:** den verkliga API-mätningen passerade 10/25/50 värdar och misslyckades vid 100/200 med motorns `std::bad_alloc`; fullständiga mått och gränser finns i [renoveringsstatusen](RENOVATION_STATUS_2026-12-05.md). Det är ett observerat fel, inte en fastställd generell kapacitetsgräns.
- **Felsökningsprov av 100-värdsfelet:** två icke-produktiva scratch-körningar med processgräns 6/7 GiB gav fortfarande `std::bad_alloc`; `strace` såg ungefär 1 MiB anonym `mmap` returnera `ENOMEM`. 7-GiB-provet nådde 6.915 GiB process-VMS med 129 MiB RSS, medan hostens commitLimit var 4.867 GiB och högsta globala `Committed_AS` 7.232 GiB. Det talar för virtuell/commit-allokeringspress i provmiljön men identifierar inte den misslyckade allokeringens kodväg. Ingen produktgräns eller host kernel-inställning ändrades.

**Slutstatus: `DRAFT — BLOCKED`.** R0:s lokala exact-code engine matrix passerade. R1 och produktgrindarna är inte fullständigt godkända: oberoende host-replay, F04/F11/F12/F13/F15, evidens-/distributionsgräns F08 och motorns skalningsfel kvarstår. Legacy VLAN/routes/OSPF-fixturer bevisar inte v2 typed-binding.

## Historisk sammanfattning före `d602b14`

- **Motor:** PASS lokalt. Den befintliga, versionslåsta OMNeT++/INET-installationen återanvändes. Ingen installation eller upstream-ombyggnad gjordes.
- **Upstream ARPTest:** PASS med faktisk `opp_run`, laddat `libINET.so`, 10 sekunders simulering och råa `.sca/.vec/.vci`.
- **Sim-matris:** 9/9 `SCENARIO_VERIFIED` på källcommit `aae49cde33d04d8d73c60e27c55f407f2546bcaf` efter att evidenskedjan reparerats.
- **Falsifiering:** 21/21 kontroller fick förväntat utfall: den orörda evidensen verifierades och 20 manipulerade kopior avvisades.
- **Källkod:** 128 tester, Python-kompilering och JavaScript-syntaxkontroll passerade på samma kodinnehåll. Google Chrome saknas i den här miljön; samma browser smoke passerade i Chromium med 0 sidfel.
- **Skalningsprov:** tre verkliga switched-star-topologier med 10/25/50 värdar kördes efter rapportcommit `4f45c7ac6572e9cbbc47094b0e527c93247ed2b0`; alla tre gav 2/2 ping replies och 0 no-route drops. Dessa adhoc-körningar är `ENGINE_TESTED`, inte katalogbundna scenario-pass.
- **Arkitekturbeslut:** **OMFORMA** verifieringsgränsen, behåll repositoryt och OMNeT++/INET-grunden. G3 och bredare typade INET-bindningar är ännu blockerade.

PR #2 innehåller ett komprimerat råevidenspaket på [docs/evidence/pr2-engine-evidence-aae49cde33d04d8d73c60e27c55f407f2546bcaf.tar.xz](evidence/pr2-engine-evidence-aae49cde33d04d8d73c60e27c55f407f2546bcaf.tar.xz), 3 928 832 byte, SHA-256 `34b0db2634d2f603dcf83791d12a20b8a7207dfd10c1e1b66f8f8a324d140dcb`. Paketet har 113 medlemmar: nio matrixmanifest, suite-index, falsifieringsresultat, exakt manifestrefererade råfiler för 9 scenarier och upstream ARPTest-kommandot/exitkod/logg/resultat. Utpackningskontrollen verifierade 96 råfilshashar och avvisade inga sökvägar. Paketet innehåller inga OMNeT++/INET-motorbinärer eller upstream-källträd; RSTP-råkörningarna innehåller den Sim-ägda `libSimStpObserver.so` och dess källor som behövs för att styrka observatörsladdningen.

En oberoende granskare hämtar arkivet från den aktuella PR #2-branchen, sparar det utanför källcheckouten och checkoutar sedan källcommit `aae49cde33d04d8d73c60e27c55f407f2546bcaf` rent. Replay kräver samma kompatibla, hashpinnade OMNeT++/INET-motor. Med arkivet sparat på `/tmp/pr2-engine-evidence.tar.xz` kan varje av nio `manifest.json` återspelas så här:

```bash
mkdir -p /tmp/sim-proof
tar -xJf /tmp/pr2-engine-evidence.tar.xz -C /tmp/sim-proof
for manifest in /tmp/sim-proof/pr2-engine-matrix/*/manifest.json; do
  python3 tools/verify_evidence.py "$manifest" \
    --inventory capabilities/inet-4.7.0.json \
    --engine-root /workspace/Sim-engine
done
```

Hashar ger integritet relativt manifestet, inte en kryptografisk signatur eller motorattestering. Den slutliga docs-HEAD-matrisens råfiler ligger lokalt; arkivet avser motorkörningen på kodcommit A.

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

Körkommando (arkiverat ordagrant i `command.txt`, miljövariabler är satta till den angivna motorroten och resultatsökvägen):

```bash
/workspace/Sim-engine/opp-env-venv/bin/opp_env run -w /workspace/Sim-engine \
  --init --nixless-workspace --no-isolated inet-4.7.0 omnetpp-6.4.0 --no-build \
  -c 'cd "$INET_ROOT/examples/ethernet/arptest" && LD_DEBUG=libs opp_run \
  -l "$INET_ROOT/src/libINET.so" -n "$INET_ROOT/examples:.:$INET_ROOT/src" \
  -f omnetpp.ini -c ARPTest -u Cmdenv --sim-time-limit=10s --result-dir="$RESULT_DIR"'
```

- Kommando och exitkod finns i `command.txt` respektive `exit-code.txt` (exit 0).
- Körloggen visar `Version: 6.4.0, build: 260506-2cf25223fe` och `calling init: /workspace/Sim-engine/inet-4.7.0/src/libINET.so`.
- Upstream `examples/ethernet/arptest`, config `ARPTest`, kördes till 10 s och nådde event #290641.
- Råfilerna `ARPTest-#0.sca`, `.vec` och `.vci` skapades. Sim-orakel användes inte.

Denna upstream-kontroll är separat från och räknas inte som ett Sim-scenario.

## Sim-matris

Matrisindex: `work/pr2-engine-matrix-aae49cde33d04d8d73c60e27c55f407f2546bcaf/suite-index.json`. Varje manifest innehåller källcommit, ren arbetsyta, seed, motorhashar, laddad INET-sökväg, NED/INI, förväntningar, assertions och råfilhashar. De vanliga scenarierna har 10 råfiler; RSTP-fallen har 13 inklusive den laddade produktägda extensionen.

Körkommando på den rena verifieringsrevisionen A:

```bash
python3 tools/run_engine_matrix.py \
  --engine-root /workspace/Sim-engine \
  --inventory capabilities/inet-4.7.0.json \
  --output work/pr2-engine-matrix-aae49cde33d04d8d73c60e27c55f407f2546bcaf \
  --timeout 45 --max-total-seconds 600 --allow-extension-build
```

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

Efter att den här rapportversionen committats görs en sista matris på den dåvarande, rena PR-HEAD med samma kommando och `--output work/pr2-engine-matrix-final-head`. Dess exakta SHA och utfall finns i `work/pr2-engine-matrix-final-head/suite-index.json`; indexet, inte den här rapportfilens commit-ID, är källan för den exakta omkörningsrevisionen.

## Falsifiering och reparation av evidensgränsen

På den tidigare runner-versionen accepterades en manipulerad `direct-hosts`-körning efter att testaren sänkt kravet `Pings sent >= 1` till `>= 0` och räknat om manifestets expectation-, dokument- och assertion-hashar. Grundorsaken var att verifieraren validerade intern hashkonsistens men inte band ursprungliga källdokument/rubric till den committade scenario-katalogen. Även `.vec/.vci` saknade fullständig kontroll av indexsummeringar och faktisk trafikvektor.

Reparationen i [scenario_provenance.py](../sim/scenario_provenance.py), [run_scenario.py](../tools/run_scenario.py), [verify_evidence.py](../tools/verify_evidence.py) och [sca.py](../sim/sca.py):

- Arkivera de exakta indatabyte som runnern fick.
- Knyt `REFERENCE`-körning till committat scenario + exakt rubric-hash. Tillåt `REPAIR` endast med samma stabila scenario-ID och committad reparationsrubric. Obunden rubric kan inte få `SCENARIO_VERIFIED`.
- Kräv exakt ett `.sca`, `.vec` och `.vci` i resultatkatalogen. Kontrollera vector-deklarationer, samples, ändligt numeriskt innehåll, indexfilens deklarationer/block och att indexsummeringar matchar `.vec`.
- När rubricen kräver trafik måste en positiv paketvektor observeras. Topologi-only RSTP-rubricen gör inget dataplananspråk.
- Uppgradera verifieraridentiteten till `r0-3` och hasha alla kodfiler som påverkar matris, kompilering och replay.

Falsifieringsresultat: `work/pr2-engine-matrix-aae49cde33d04d8d73c60e27c55f407f2546bcaf/falsification-results.json`. Orörd evidens passerade. 20 kopior avvisades: försvagad rubric med samtliga interna hashfält omräknade; ändrat källdokument med hashfält omräknade; ändrade scalarer (`0`, `NaN`, `Infinity`); saknad `.sca/.vec/.vci`; nollställda paketvektorer med omräknat index och hash; korrupt indexsummering; fel källhash/commit/seed/revision/motorversion/INET-hash; ändrad INI; fel modul; duplicerad scalar; och extern symlänk. Befintliga unit/kontraktstester täcker dessutom runner-PASS på icke-noll exitkod, timeout/cancel, resursgränser, felaktiga scalars och återhämtning.

Denna kedja kontrollerar integritet relativt källkod/manifest. A-matrisens råbevis är nu GitHub-tillgängliga i den komprimerade bilagan, men kedjan ger ingen extern signatur eller motorattestering. B:s mikromätningar och final-head-matrisens råbevis ligger i workspace.

## R1, källkod och browser

På kodinnehållet i `aae49cde33d04d8d73c60e27c55f407f2546bcaf`:

- `python3 -m unittest discover -s tests -v`: **128 tester, PASS**. Däribland verklig loopback-HTTP/API, två samtidiga process-sparningar med samma basrevision (exakt en vinnare), stale-revision/atomisk Save, avbrott under `PREPARING`, timeout och service shutdown med processgruppsstädning, processrecovery, aktiva-run-gräns och lagringskvoter.
- `python3 -m py_compile sim/*.py tools/*.py`: PASS.
- `node --check webapp/app.js` och `node --check webapp/typed-editor.js`: PASS.
- `git diff --check`: PASS före commit.
- `python3 tools/browser_smoke.py`: **BLOCKED**; Playwright hittade inte Google Chrome på `/opt/google/chrome/chrome`. Chrome installerades inte.
- Chromium-körning av samma smoke-flöde med en temporär launcherändring (ingen tracked UI-ändring): **PASS**; topologiredigering, Save/Open, scenario workspace, förväntat engine-missing-avslag, råbevisnedladdning, v2 VLAN, v2 import, portar och asynkrona kontroller; `pageErrors=[]`. Detta är Chromium, inte Google Chrome, och saknar verklig motor i browserflödet.

R0:s lokala kör- och replaykrav samt R1:s täckta testinvarianter passerade. Råevidensen för motorkodcommit A finns nu tillgänglig i PR #2 utan upstream-motorbinärer. Extern replay har inte genomförts av en andra aktör; den kräver egen tillgång till exakt motorpin. SHA-manifestet är inte en digital attestering.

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
| H. Körstatus | `sim/app.py` validerar manifest/evidens innan accepterad status; `sim/assess.py` kräver scalars; `tools/verify_evidence.py` replayar arkiv. API-test `test_missing_engine_cannot_produce_a_verified_scenario` och runner-evidenstester täcker fail-closed-fall. | Statusgränser är betydligt starkare efter A15/A16. Kodcommit A:s råfiler är nu PR-tillgängliga; hashbaserad integritet ger ingen signatur/attestering och final-head-råfiler ligger lokalt. |

### Säkerhet och prestanda

- **Fokuserad dataintegritetssäkerhet: PASS, avgränsad.** 128 Python-tester passerade på kodrevision `aae49cde33d04d8d73c60e27c55f407f2546bcaf`, inklusive autentiserad loopback HTTP/CORS, symlänkar, arkivgränser, ZIP/XML-injektion/bomber, formler utan exekvering, samtidig Save, korrupt journal, kvoter och processgruppsstädning. Separat falsifieringsharness gav 20/20 väntade avslag efter en orörd positiv evidensbaslinje. Full penetrationstest/fuzzing av API/JSON/import/manifest: **NOT RUN**.
- **Avgränsat prestandaprov: PASS på commit `4f45c7ac6572e9cbbc47094b0e527c93247ed2b0`.** Ett enda switched-star-fall per storlek, ett 2 s sim-time-limit, 2 pings från första till sista värden, samma seed/motorpin. Compile-tid är median/p95 från 20 `compile_document`-anrop efter dokumentvalidering. Python-allokering är `tracemalloc`-peak för ett compile-anrop. Körningstid är en väggtid; CPU/RSS är process-trädssampling var 20 ms, inte en profilerings-grade mätning.

| Värdar | Länkar | Motorstatus | Ping assertions | Compile median / p95 | Python compile peak | Engine-run wall | Process-tree CPU / peak RSS |
|---:|---:|---|---:|---:|---:|---:|---:|
| 10 | 10 | `ENGINE_TESTED`, exit 0 | 4/4; sent 2, received 2, loss 0%, no-route 0 | 0.615 / 0.869 ms | 48 438 B | 2.617 s | 2.21 s / 124 156 KiB |
| 25 | 25 | `ENGINE_TESTED`, exit 0 | 4/4; sent 2, received 2, loss 0%, no-route 0 | 1.179 / 1.807 ms | 72 882 B | 2.748 s | 2.42 s / 132 624 KiB |
| 50 | 50 | `ENGINE_TESTED`, exit 0 | 4/4; sent 2, received 2, loss 0%, no-route 0 | 2.048 / 2.747 ms | 114 006 B | 3.602 s | 3.31 s / 146 908 KiB |

Råmanifest och sammanställning finns lokalt i `/workspace/Sim/work/pr2-scale-check-4f45c7a-final/`; `benchmark-results.json` binder mätningen till kodcommit B. Mätningen säger inget om andra topologier, projektöppning/Save, UI-rendering/portinteraktion, fler samtidiga körningar, större än 50 enheter eller reproducerbar statistisk variation. De delarna är **NOT RUN**.
- **Paketering/licens:** offline source archive existerar och exkluderar motorn. Ingen distribuerbar Linux-installatör eller kommersiell licensbedömning verifierades.

**Beslut: OMFORMA** runner/verifieringsgränsen och behåll motorn/repositoryt. Det falska positiva felet är reproducerat och riktat åtgärdat; det bevisar inte att OMNeT++/INET-grunden ska ersättas. Konfidens: hög för den konkreta verifierarreparationen, medel/låg för generell protokollbredd. G3/R3–R4 är fortfarande **BLOCKED** eftersom A/C-kraven, typed v2-bindning och fler kausala observationer saknas.

## Kvarstående blockerare

1. Reproducera den publicerade A-matrisen på en oberoende host med exakt OMNeT++/INET-pin. Källfilerna är PR-tillgängliga i den komprimerade evidensbilagan; inga engine-binära filer distribueras. Final-head-arkivet ligger lokalt och är knutet i `work/pr2-engine-matrix-final-head/suite-index.json`.
2. Bygg och verifiera typed v2→INET-bindningar för interface/IP, VLAN, statiska routes och OSPF med positiva, negativa och reparerade fall. Aktuell IPv4-projektion är en adress på `ethg[0]`; de övriga typade fakta är dokument-only eller explicit obundna.
3. Genomför statisk route-provet i två topologier och tre-router OSPF med neighbor/route-observation, länkfel och återhämtning. Lägg till irrelevant kontroll och same-seed-repair där oraklet stöder det.
4. Färdigställ ett verkligt incidentflöde i browsern som kör elevens ändrade dokument; Chromium-smoken bevisar inte motorbaserad träning. Google Chrome-jobbet är separat från den här arbetsmiljön.
5. Packet timeline/pause-step, import→motor full kedja för typed v2, omfattande säkerhetsfuzzing, UI/save/open performance, varierade topologier och mätningar över 50 värdar, installerare och licensgranskning är inte genomförda här. Ett enda switched-star-mikroprov på 10/25/50 värdar kördes som `ENGINE_TESTED`; se rapportens tabell för mått och gränser.

**Mergebeslut: `OPEN / BLOCKED`.** Behåll PR #2 som draft. Ingen merge, ny PR eller ändring av `main` har gjorts.
