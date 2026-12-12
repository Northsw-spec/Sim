# Sim – genomförd renovering och återstående acceptans

Datum: 2026-12-05. Granskningens ursprungliga HEAD: `1e6dcec44ce34f81c4a07613fcb15982791e071c`.
Denna status kompletterar den historiska PR #1-granskningen med faktisk verifiering av PR #2. PR #2 är den enda aktiva implementations-PR:n. PR #1 är stängd utan merge; `main` är oförändrad.

## 2026-12-06 — OMNeT++/INET lagrad i samma repository

PR #2:s branch `review/architecture-renovation-2026-12-05` innehåller nu en
återställningsbar, headless kopia av den befintliga OMNeT++ 6.4.0 / INET 4.7.0-
miljön. Motorarkivet byggdes inte om eller installerades om. Paketet hämtades
från en ny, ren GitHub-klon på testcommit
`16cb94fa11d404cec6ea9ac8e2063447eedc351d`; uppföljande ändringar i rapporten
och manifestet ändrar inte Sim-scenariokoden eller motordelarna. Originalet
`/workspace/Sim-engine` finns kvar. `activate.sh`, `opp_run` och `libINET.so`
finns där med samma SHA-256 som den tidigare inventeringen. Sim:s runner kör
originalet via `opp_env`; OMNeT++ avvisar rå `opp_run -v` utanför sitt
`opp_env`-skal.

- Arkiv: `third_party/sim_engine_linux_x86_64/chunks/engine.tar.xz.part000`–
  `part005`; sex vanliga Git-blobbar, ingen LFS. XZ-arkivet är 231 383 240 byte,
  SHA-256 `976591ff807fb968144b93b919dbd6050bc926b3af82acbd2b385cadcec80fc6`.
- Inventering: 35 437 filer/kataloger/länkar, 964 410 017 byte vanliga filer.
  Centrala binärhashar: `opp_run` `ec6682b0d26f3756d4cc1a173bf972547f0822d03e2a56aca5754e764c731913`,
  `libINET.so` `89dc037f8cce599ac74d0e84b1f7ce5a212fd87e1de7278fc8906b82caf45096`,
  `libSimStpObserver.so` `d3a507357477fb5a165aea6e2464825bf306f6b17354e2d0abe1b72f02ceb1ee`.
- Licenser: OMNeT++ APL 1.1 med full motsvarande OMNeT++-källkod och
  byggkonfiguration, INET LGPL-3.0 med källkod, opp_env LGPL-3.0, Python PSF-
  licens samt nästlade upstream-licenser för inkluderade beroenden. Exakta
  licenser och uppströmsmeddelanden finns i paketet och arkivets källträd.
- Git-klonen levererade sex vanliga blobbar (`100644`), alla under 40 MiB.
  Ingen LFS-pointer hittades. Direkt `raw.githubusercontent.com`-hämtning av
  del `part004` gav förväntad binärhash.
- Återställning från klon till `/workspace/Sim-engine-github-restore` gav
  `RESTORE_VERIFIED`: 35 437 poster och arkivhashen ovan verifierades.
  `ldd` rapporterade inga saknade beroenden för `opp_run`, `libINET.so` och
  observatören; `opp_env` startade OMNeT++ och `ctypes` laddade INET och
  observatören från den nya återställningsroten.
- **Körda riktiga motorprov på exakt testcommit `16cb94fa11d404cec6ea9ac8e2063447eedc351d`:**
  `direct-hosts` PASS med både original- och arkivmotorn; referensmatris 10/10;
  typed-v2 8/8; skalmatris 11/11; två samtidiga körningar av
  `direct-hosts`/`switched-hosts` och separat replay av båda; 206 Python-tester.
  Full matris byggde om C++-observatören från den utcheckade PR-källan och
  passerade RSTP-ring, RSTP utan loopkontroll, blandat gränssnitt samt negativa
  VLAN-/OSPF-fall. Separat körning av arkivets kompilerade observatör passerade
  RSTP-ring och replay med 13 råfiler och 7 assertioner.
- Byggmiljö: Debian GNU/Linux 13 x86_64, GCC 14.2.0, glibc 2.41. Manifestet
  anger ABI-golv och samtliga rapporterade delade beroenden. Paketerade ELF-filer
  har kvar `/workspace/Sim-engine` i `DT_RUNPATH` som fallback; verifierad
  aktivering/runner och `ldd`-kontroller laddade motorbiblioteken från den
  återställda roten. Annan distribution/arkitektur och en andra oberoende värd
  är inte testade. Qtenv/IDE ingår inte i headless-paketet.
- Licenskopiorna är byteidentiska med upstream-källornas licensfiler. Paketet
  innehåller full OMNeT++-/INET-källkod och respektive APL/LGPL-licenser,
  opp_env/Python-licenser samt nästlade beroendenotiser. OMNeT++ APL 1.1:s
  icke-kommersiella villkor gäller även när repositoryt är publikt; privat
  användning tar inte bort distributionskrav.

Detaljer, nedladdningskommandon, arkivhashar och beroenden finns i
[`third_party/sim_engine_linux_x86_64/README.md`](../third_party/sim_engine_linux_x86_64/README.md)
och dess `manifest.json`. Råa scenarioresultat är skapade i den rena klonens
ignorerade `work/`-katalog och är inte en fristående, incheckad bevisbilaga.
PR #2 förblir Draft; ingen ny PR, merge, force-push eller ändring av `main` har
gjorts.

## Senaste verifieringsuppdatering

Denna status har nyare faktisk kod- och motorverifiering än den historiska
R1+-sammanfattningen nedan. `sim/inet_ipv4_binding.py` rättar nod-till-global-
configurator-länken, ett fel som lät typed IP-konfiguration sakna effekt när
NED-modulnamnet inte var exakt `configurator`. Den genererade motorkonfigen
visar nu faktiska adresser/rutter och trafikbeteende. Åtta typed-v2-scenarier
inklusive negative controls och same-seed repair passerade på commit `163bd58`.

Minnesfelets reproducerade orsak är OMNeT++ output-vectorregistrering:
`registerVector()` reserverade 1 MiB per output vector innan simuleringen.
7 209 vectors gav cirka 7 GiB VMS och `ENOMEM`, medan RSS låg runt 129 MiB.
Generell compile-policy använder nu 4 KiB per vector plus 16 MiB total
sample-buffergräns. Ny scale-matris passerade 11/11 från 10 till 200 hosts;
200 hosts hade 14 409 vectors och cirka 443 MB samplad VMS. Två samtidiga
100-host-körningar passerade och replayades oberoende. Det är en testad lokal
resursbudget, inte ett obegränsat skalbarhetslöfte.

Se [motorverifieringen](ENGINE_VERIFICATION_2026-12-05.md) för historiska
allokeringsstackar och tidigare råbevis. De nya rena motorresultaten ovan är
separata och bundna till `16cb94fa11d404cec6ea9ac8e2063447eedc351d`.
Uppföljningscommiten med dessa testresultat, GitHub-länkar och manifestdata
ändrar inte körbar kod; matriserna avser den exakta rena kodrevisionen ovan.
**PR-rekommendation kvarstår: `DRAFT — BLOCKED`** för annan-host replay,
Firefox/Chromium var för sig och framtida protokoll-/produktgrindar.

## 2026-12-06 — integrerade källkods- och testgränskorrigeringar i samma PR #2

En adversariell granskning av `dc80b08...` fann att RSTP-observatören bara kontrollerade
cykler från nod 0, att OSPF-reparationens `ospf-area-only` tog bort hela
Area-element (och deras AddressRange-innehåll) före invariansjämförelsen och
att den typade IPv4-bindningen förväxlade orelaterade modulparametrar vid
kontroll av konkurrerande `config`-inställningar. Korrigeringarna bygger
en testbar C++-grafanalys för samtliga komponenter, strikt jämförelse av
oförändrade OSPF-range-/interfacedata och modulägd IPv4-konfigurationskontroll.
C++-huvudfilen inkluderas i extensionbygget, källhashbevis och offlinepaket.

GUI-körningen får nu välja en faktisk lokalt tillgänglig Chrome, Chromium eller
Firefox och ska inte blockeras enbart av saknad Chrome. Ett godkänt browser-E2E
i någon av dem uppfyller den gemensamma lokala grinden; kompatibilitet i alla
tre är fortfarande produktkrav. GitHub Actions har tidigare genomfört riktigt
Chrome-E2E på den syntetiska PR-merge-committen och det historiska påståendet
om helt saknad Chrome-verifiering ska inte återanvändas.

**Bevisgräns:** C++-grafens egna tester, Python-/browser-CI och statisk
invarianskontroll ersätter **inte** ombyggnad av den versionsbundna STP-extensionen
eller 10/10 motormatris på exakt den nya HEAD. Typed VLAN/OSPF, oberoende
andra-host replay, bred aktiv trafikskalning, kausal diagnos och produktsäkerhet
kvarstår som separata blockerare. Ingen merge, ny PR eller ändring av main.

## R1+ — arkitekturens fortsatta gränser efter det historiska R0-provet

Källkod efter R0 har byggts om inom **samma PR #2**, inte en ny PR. Den gamla
motormatrisen med 10/10 avser uttryckligen en tidigare commit; inga av de nya
bindningarna har ännu samma nivå av faktisk motorverifiering.

- **Processägarskap:** En gemensam `sim/processes.py` stoppar hela avsedda
  processgruppen, inklusive barn som överlever att föräldraprocessen avslutas.
  Linux-regressionen kontrollerar detta på riktiga underprocesser.
- **Körbevis och browser:** `webapp/app.js` binder aktiva körsvar till
  run-ID, workspace epoch och dokumentfingeravtryck. En försenad HTTP-poll får
  inte återfästa äldre resultat vid ändrad topologi. SVG-dragning uppdaterar
  bara berörd nod och dess incidenta länkar.
- **Elevreparationer:** `REPAIR_OUTCOME_PASSED/FAILED` betyder bara att en
  katalogbunden rubric passerades/misslyckades. Det är **inte ett bevis för
  elevens diagnos eller avsedd kausal reparation**. Fyra negativa övningar har
  begränsade, versionsbundna strukturregler som blockerar ersatta topologier
  och orelaterade konfigurationsändringar; andra övningar är outcome-only.
- **Semantiska bindningar:** `sim/binding_registry.py` är enda registret
  över fact-kind-ägarskap. Den separata `sim/inet_ipv4_binding.py` har en
  INET 4.7.0-specifik, explicit källa för IPv4 och static routes samt
  interface-mapping `ethg[n]→ethn`. VLAN, OSPF, tjänster, trafik och faults
  förblir dokument-only och avvisas vid exekvering; faktisk korrekthet hos
  den nya IPv4/route-adaptern är **ENGINE_REVALIDATION_REQUIRED**.
- **API och säkerhet:** `sim/json_contract.py` samlar strikt JSON-parse,
  duplicerade nycklar, NaN och gränser för djup/antal element. Projektlagring
  och runner använder samma grundkontrakt. De 1 274 NED-deklarationerna är
  fortsatt `DISCOVERED_UPSTREAM`, inte 1 274 simulerade produkter.
- **Skalning:** `sim/engine_memory.py` samplar virtuell/resident minnesstorlek
  och Linux commit pressure som *diagnostik*, inte som allokeringsbevis.
  Historiska 100/200-värdsprover med `std::bad_alloc` är **fortsatt olösta**.

### Blockerande verifiering

1. Kör ren 10/10-referensmatris på **den slutliga** HEAD med exakt befintlig,
   hashpinnad OMNeT++ 6.4.0/INET 4.7.0, inte bara statiska tester.
2. Verifiera den nya v2-adaptern med verklig INET-exekvering för multi-interface
   IPv4, minst två route-topologier, positiv/negativ kontroll och bevisad
   repair-effekt. NED/INI-generering räcker inte.
3. Isolera `std::bad_alloc` vid 100/200 värdar med process-VMS, commit,
   allokeringsstack/profil och kontrollerade topologivariationer. Höj inte
   minnesgränsen utan rotorsaksbevis. Kontrollera samtidigt resursbudget vid
   två samtidiga motorkörningar.
4. Genomför oberoende replay på en annan kompatibel host, extern granskning,
   kommersiell licensbedömning och skydda `main`/PR genom GitHub-inställningar.
5. Bredda och verifiera typed-v2 VLAN/OSPF/services/traffic/fault, kausala
   undervisningsflöden och Linux-installation.

**BESLUT: DRAFT — BLOCKED.** Source-only Python/Chrome-testning är en annan
grind än verklig nätverksmotor. Ingen merge, ingen ny PR och inga påståenden
om att alla tidigare G3/R1–R4-blockerare har lösts.


---

## Historisk verifiering på `d602b14` — ersatt av uppföljningen ovan

- **Git:** arbetsbranch `review/architecture-renovation-2026-12-05`; den publika evidensbilagans kodrevision är `d602b14ad47c25a3053f469dc2def872a78b3f96`. Exakt SHA och utfall för den senaste PR-HEAD-matrisen hålls i PR #2:s verifieringsavsnitt. PR #2 är öppen som Draft mot `main`; ingen merge eller ny PR har gjorts. GitHub Branch API rapporterar `protected: false` för både arbetsbranchen och `main`; branch protection kan inte bekräftas aktiv.
- **Källkod:** `python3 -m unittest discover -s tests -q` passerade 148 tester; Python-kompilering och `node --check` för båda UI-filerna passerade. `git diff --check` passerade.
- **Browser:** Chromium-smoke passerade 12/12 kontroller med `pageErrors=[]`. Detta är inte Google Chrome; lokal Chrome är inte installerad här.
- **Återanvänd motor:** `/workspace/Sim-engine/activate.sh`, OMNeT++ 6.4.0 `opp_run` och INET 4.7.0 `libINET.so` finns kvar och deras SHA-256-värden överensstämmer med inventariet. Motormatrisen använde befintlig installation utan upstream-installation eller upstream-ombyggnad.
- **Riktig motor:** 10/10 referensscenarier blev `SCENARIO_VERIFIED`, med rå `.sca/.vec/.vci`, hashkontroller och oberoende replay mot kodrevision `d602b14ad47c25a3053f469dc2def872a78b3f96`. Index: `work/pr2-engine-matrix-d602b14/suite-index.json`. Scenarier och seeds: `direct-hosts` (1), `switched-hosts` (7), `missing-route` (1), `vlan-two-switch` (11), `vlan-two-switch-bad-tag` (12), `ospfv2-path` (17), `ospfv2-area-mismatch` (19), `rstp-ring` (13), `rstp-disabled-loop-control` (13), `rstp-mixed-interface` (13). RSTP-fallen har 13 råfiler vardera; övriga har 10.
- **API-körning med avsiktligt felaktig egen assertion:** verklig loopback-API och motor gav `CUSTOM_ASSERTIONS_FAILED`; motorn avslutade med exit 0 och en falsk assertion (`Pings sent: 2`, förväntat minst 100) gav run-exit 1 efter oberoende replay. De andra två assertions passerade. Detta kontrollerar att godkänd motorstatus inte döljer underkända egna assertions.

### Avgränsad API-/motorskalning på 2026-12-05

Mätningarna använder den verkliga HTTP API:n, projekt-spara/öppna, kompilering, INET-motor, pollning och separat råbevis. En topologi per storlek kördes; detta är en mätserie, inte kapacitetslöfte.

| Topologinoder | Körstatus | Compile tid / Python peak | API väggtid | Motorprocess väggtid | CPU / max RSS | Råbevis |
|---:|---|---:|---:|---:|---:|---:|
| 11 (10 värdar + switch) | `CUSTOM_ASSERTIONS_PASSED`, 3/3 | 8 ms / 45 KB | 2.89 s | 0.91 s | 2.12 s / 89.2 MiB | 1.70 MB |
| 26 (25 värdar + switch) | `CUSTOM_ASSERTIONS_PASSED`, 3/3 | 27 ms / 64 KB | 3.41 s | 1.11 s | 2.42 s / 97.4 MiB | 3.94 MB |
| 51 (50 värdar + switch) | `CUSTOM_ASSERTIONS_PASSED`, 3/3 | 21 ms / 95 KB | 4.76 s | 1.32 s | 3.05 s / 110.9 MiB | 7.69 MB |
| 101 (100 värdar + switch) | `ENGINE_ERROR`, saknade scalars | 40 ms / 159 KB | 2.89 s | 1.42 s | 2.35 s / 116.0 MiB | 2.23 MB, ofullständigt |
| 201 (200 värdar + switch) | `ENGINE_ERROR`, saknade scalars | 90 ms / 285 KB | 4.34 s | 2.78 s | 3.90 s / 133.9 MiB | 2.44 MB, ofullständigt |

Vid 100 och 200 värdar loggade motorn `std::bad_alloc` och ingen `.sca` med förväntade scalars blev tillgänglig. Detta är ett faktiskt motorfel på dessa prov; den uppmätta RSS-toppen bevisar inte någon generell minnesgräns eller rotorsak. Save/Open låg mellan cirka 14–38 ms respektive 2–12 ms. UI-rendering och interaktion på dessa storlekar mättes inte. Mätfiler finns lokalt i `work/api-scale-d602b14a-10-25-50-100-200.json`; de kan inte ersätta reproduktion eller bredare variation.

En separat diagnostisk körning med 100 värdar höjde **endast i scratch-testet** processernas virtuella adressgräns till 6 GiB och sedan 7 GiB; båda proven misslyckades fortfarande med `std::bad_alloc`. `strace` registrerade anonyma `mmap`-anrop på cirka 1 MiB som returnerade `ENOMEM`. I 7-GiB-provet var högsta observerade process-VMS 6.915 GiB och RSS 129 MiB; hostens `CommitLimit` var 4.867 GiB och `Committed_AS`-topp under körningen 7.232 GiB. Det pekar mot stor virtuell/minnescommit-allokering, men fastställer inte vilken INET-/OMNeT++-datastruktur som orsakar begäran. Ingen motorkod, produktgräns eller host kernel-inställning ändrades för provet.

**Historisk slutstatus på `d602b14`: `DRAFT — BLOCKED`.** Den lokala
10-fallsmatrisen passerade, men den täckte inte senare typed-v2-adapter och
minnesfix. Denna status är ersatt av uppföljningen i dokumentets början;
PR #2 förblir Draft på grund av fortsatt Chrome, annan-host replay,
typed VLAN/OSPF och produktarbete.

Historiken nedan beskriver tidigare kodrevisioner och får inte tolkas som nyare än det uttryckliga resultatet ovan.

## Källkodsinkrementet före slutmatrisen (historisk pre-run-status)

Denna inkrementella omarbetning genomfördes på samma branch. Tabellen beskriver källkodsstatusen före den uppdaterade motormatrisen på `d602b14`; aktuell slutverifiering redovisas högst upp.

| Fynd | Status före slutmatrisen | Implementerad kontroll |
|---|---|---|
| F01 | SOURCE-CI PASS | `sim/projects.py` använder 4 MiB för serialiserade byte och samma schema-/referensvaliderare före publicering och vid Load; test av under/på/över gräns, återöppning, fsync-fel och misslyckad post-publicerings-Load |
| F02 | SOURCE-CI PASS | XLSX/ODS avvisar hela arbetsboken över 20 blad med `WORKSHEET_LIMIT`; 0/1/20/21 och korrupta arkiv/XML testas |
| F03 | SOURCE-CI PASS | V1/V2 och CSV/XLSX/ODS bevarar explicit kanaldata; ofullständig typ/parametrar avvisas, GUI Add/Edit har samma fail-closed kontroll |
| F07 | SOURCE-CI PASS | Lista validerar varje JSON-post, schema, typ, id, revision, layout, storlek och symlink isolerat; korrupta poster slår inte ut giltiga |
| F05/F09 | SOURCE-CI PASS; senare API-engine-prov PASS | Gemensam terminalstatusmängd testas mellan runner/backend/frontend; lyckade manifesttyper går genom samma oberoende verifierare; saknad eller duplicerad scalar ger `NOT_OBSERVABLE`; avsiktligt felaktig egen assertion blir `CUSTOM_ASSERTIONS_FAILED` efter replay |
| F06 | SOURCE-CI + API-engine-kontrakt PASS; skalningen har kända fel | Runner stdout är en liten versionsbunden kontrollpost; manifest skrivs atomiskt och öppnas via dirfd utan symlinkföljning, med digest och storlekskontroll |
| F08 | PARTIALLY FIXED | Source-only-paket har en committad exakt fil-allowlist; ett separat offentligt råevidensarkiv finns för d602-matrisen. Distribuerbart appflöde, oberoende replay och licensgranskning återstår |
| F10 | SOURCE-CI PASS | Export och radering delar per-run-lås; komprimering/radering sker utanför global run-manager-lock och race testas samtidigt med polling/cancel |
| F14 | ENGINE PASS på 10/10-matrisen | Saknat/icke-STP/okänt porttillstånd är inte forwarding; tree-/loopskalärer utelämnas när observationsgrafen är ofullständig; `rstp-mixed-interface` ingår i aktuell matris |

Source-sviten passerade 148 tester, Python-kompilering och JavaScript-syntaxkontroll. Det aktuella Chromium-röktestet passerade 12 kontroller med `pageErrors=[]`; detta är inte en Google Chrome-körning.

F04:s workspace-/dokumentepoch, F11:s kausala reparationskontrakt, F12:s verkliga v2-bindningar, F13:s skiljelinje mellan discovery och support samt F15:s GitHub-skydd är fortfarande separata blockerare/omgranskningspunkter och inte åtgärdade av inkrementet.

## Historisk PR #2-verifiering före `d602b14`

Den befintliga OMNeT++/INET-miljön återanvändes utan installation eller upstream-ombyggnad. Upstream ARPTest passerade med `opp_run` och laddade `libINET.so`. Den äldre kodrevisionen `aae49cde33d04d8d73c60e27c55f407f2546bcaf` verifierade 9/9 scenarier. Det äldre falsk-positiv-felet reparerades och 20 manipulerade kopior avvisades. Senare 10/10-matris och aktuell råevidensbilaga står högst upp i denna rapport och i [motorverifieringsrapporten](ENGINE_VERIFICATION_2026-12-05.md).

Råa scenariobevis för kodcommit A finns som en historisk bilaga i [docs/evidence](evidence/pr2-engine-evidence-aae49cde33d04d8d73c60e27c55f407f2546bcaf.tar.xz). Den innehåller inte OMNeT++/INET-motorbinärer. Den senaste publika 10-scenariersbilagan och dess SHA finns i aktuell verifiering ovan. Slutliga råbevis kräver kompatibel, hashpinnad installation för oberoende replay.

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
| Reproducerbar motorcheck | ENGINE PASS 10/10 på `d602b14` | `tools/run_engine_matrix.py` kör de tio scenarierna genom en enda runner och oberoende evidensverifierare med tidsgräns; se det publika paketet och indexvägen ovan |

## Verkliga återstående blockerare

1. **Oberoende replaymiljö.** Ett granskningsbart arkiv för aktuell 10-fallsmatris på kodcommit `d602b14` finns i PR #2. En andra aktör har inte gjort replay; detta kräver samma hashpinnade OMNeT++/INET-installation. Hosted CI saknar motorn. Statisk CI/Chromium är inte en ersättning.
2. **Full v2 GUI och verifierade modeller.** Browsern stöder nu native v2 för huvuddelen av nätverksfakta, stable interface-ID:n och säkra ändringar. Kvarstår: avancerad port-/protokollinspektion, bättre ValueMaps, konsistenta egenskapsformulär för alla typer, massiv topologi-UI och verifierad serverbindning för semantiska funktioner. Native v2 är ännu inte likvärdigt med full CPT-konfiguration.
3. **Protokollbindningar.** VLAN, static routes, OSPF och tjänster som lagras i v2 är ännu `NOT_SEMANTICALLY_BOUND` och kan inte användas som om de redan hade verifierade INET-bindningar.
4. **Rikare import till v2.** Implementerad explicit source-faithful import för devices, links, IPv4, VLAN, statiska routes och OSPF. Fortfarande saknas kompletta metadata-/relationstyper (t.ex. tjänster, trafik, fel) samt interaktiv konflikthantering och avancerade ValueMaps.
5. **Professionellt undervisningsflöde.** Reparationsrubrics och grundläggande JSON-incidentrapport finns, men ingen uthållig elevsessionsdatabas, komplett rubric med hypoteslogg, kontrollerad fault injection, historisk elevpoäng eller 20+ distinkta realistiska övningar.
6. **Interaktiv körkontroll.** Packet timeline, paus/steg och liveprotokollinspektion har ännu inte verifierad runtime-bridge.
7. **Distribution och licens.** En reproducerbar, offline källkodsarkivbyggare är implementerad men en verklig Linux-installatör med stöd för motorinstallation/uppgradering saknas. OMNeT++ Academic Public License måste bedömas separat innan kommersiell distribution.
8. **Mer omfattande säkerhet/skalning och oberoende slutgranskning.** Bounded rendering och explicit arkivradering har införts, men avancerad fuzzing, större topologiprestanda, modell-/parametertäckning, hotmodellgranskning och Legacy UI-pixeljämförelse kvarstår.

## Historiskt verifieringssammandrag på kodrevision A

De `128` Python-testerna och 9/9-matrisen avsåg kodrevision `aae49cde33d04d8d73c60e27c55f407f2546bcaf`. Nyare källkod/motorprov och aktuella begränsningar redovisas överst. Grönt source-only-resultat utan OMNeT++/INET innebär inte protokollverifiering.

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

## 2026-12-06 — oberoende motorgranskning och portabel CLI-evidens

En extern Debian 13-container återställde det Git-spårade 231 383 240-byte-arkivet
från PR #2. Samtliga sex SHA-256-delkoder, arkivets SHA-256 och 35 437
inventeringsposter verifierades. Den återställda OMNeT++ 6.4.0/INET 4.7.0
passerade 10/10 verkliga referensfall, 8/8 typed-v2 IPv4/static-route-fall,
11/11 skaltestfall (upp till 200 värdar) och två samtidiga kontrollfall med
oberoende replay på samma host. Både en ombyggd och en paketerad Sim RSTP
C++-observatör gav giltiga motorresultat. Detta är inte bevis för andra värdar,
full standardefterlevnad eller typade VLAN/OSPF-bindningar. GUI-E2E lokalt
blockerades av containeradministratörens webbläsarpolicy på även data-URL;
Google Chrome-E2E i GitHub Actions var godkänt tidigare.

Granskningen upptäckte dessutom att `tools/run_typed_v2_integration.py` och
`tools/run_engine_scale_matrix.py` felaktigt antog att `--output` låg under
repository-roten. Båda använder nu en gemensam, strikt verifierad relativ
evidenssökväg mot den *valda output-roten*. Rapporterna anger
`evidencePathBase=output-root`. Typed-v2-rapporten härleder branch från
verkligt motor-run-manifest i stället för en hårdkodad branch. Ett adversariellt
unit-test täcker godkända externa output-kataloger och blockerar path escape.

Rå evidens från denna externa körmiljö är separat från GitHub och ska inte
förväxlas med historiska Codex-rapporter eller påstås verifiera nya commits
som tillkom efter testkörningen. **PR #2 förblir Draft; ingen merge.**
