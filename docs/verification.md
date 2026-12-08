# Historisk verifieringsrapport – PR #1

> **VIKTIGT:** Denna rapport beskriver historiska observationer i arbetsytan för PR #1, inte en motorkörning av den aktuella renoverings-HEAD i PR #2. Refererade `work/`-filer och tar-paket finns inte i GitHub-repot, så en extern granskare kan inte oberoende reproducera dem utan att få de ursprungliga råfilerna. Aktuell katalogstatus är därför `ENGINE_REVALIDATION_REQUIRED`. Värden nedan är historiska rapporterade mätningar, inte nya verifierade resultat för PR #2. Se [aktuell renoveringsstatus](RENOVATION_STATUS_2026-12-05.md) för begränsningar och [arkitekturbeslut](ARCHITECTURE_DECISIONS.md) för godkännandegrindar.

Statussemantiken på den aktiva PR #2-grenen skiljer nu `SCENARIO_VERIFIED`, `CUSTOM_ASSERTIONS_PASSED`, `CUSTOM_ASSERTIONS_FAILED`, `ENGINE_TESTED`, `SCENARIO_REJECTED` och `NOT_OBSERVABLE`. Ändringarna är inte retroaktivt tillämpade på tabellerna nedan. Aktuell source-/motorstatus rapporteras i [PR #2-renoveringsstatus](RENOVATION_STATUS_2026-12-05.md) och den revisionsbundna [engine verification-rapporten](ENGINE_VERIFICATION_2026-12-05.md).

Den senaste uppföljningen innehåller nu färska typed-v2 IPv4/static-route
motorprov, bekräftad OMNeT++ output-vector-allokeringsorsak och en 10–200-host
skalmätning. De historiska PR #1-resultaten nedan gäller fortfarande sina
ursprungliga fixtures och revisionshashar; de ska inte användas som bevis för
aktuell typed VLAN/OSPF eller Google Chrome. Se den revisionsbundna
[PR #2-motoruppföljningen](ENGINE_VERIFICATION_2026-12-05.md#uppföljning-typed-ipv4-vektorminne-och-skalning).


Datum: 2026-12-05. Workspace-branch: `codex/network-simulator-foundation`. OMNeT++: 6.4.0, build `260506-2cf25223fe`. INET: source metadata `inet-4.7.0-dfe270b21f`, upstream commit `dfe270b21f38856874e3ba50ef964bd557e4bb99`. Bibliotek: `/workspace/Sim-engine/inet-4.7.0/src/libINET.so`, SHA-256 `89dc037f8cce599ac74d0e84b1f7ce5a212fd87e1de7278fc8906b82caf45096`.

The installed engine was reused with `--no-build`; no installation or engine rebuild was run. The INET source tree has three platform-macro compatibility edits and 24 upstream placeholder files absent. The library hash matches the local inventory, but the source tree is therefore not described as an untouched upstream checkout.

## Verified behavior

| Area | Observed result | Evidence/status |
|---|---|---|
| Reuse check | `activate.sh`, executable `opp_run`, `libINET.so` and `opp_env` present; upstream ARPTest exits 0 and loads the existing INET library | `work/reuse-check-20261205T035301Z`; engine reused |
| Ethernet / IPv4 | Direct and switched paths: 2 pings sent, 2 received, 0% loss; missing route: 2 sent, 0 received, 2 no-route drops | `work/g2-engine-20261205T035001Z/manifest.json`; all three `SCENARIO_VERIFIED` |
| VLAN / TCP | Valid VLAN path transfers 1,048,576 bytes; bad VLAN tag receives 0 and increments drop counter | `work/scenario-g3-vlan-two-switch-20261205T040041Z/manifest.json`; `...vlan-two-switch-bad-tag-20261205T040138Z/manifest.json`; `SCENARIO_VERIFIED` |
| OSPFv2 | Valid path: 10 requests and 10 replies; area-mismatch negative path: 10 sent, 0 replies, 10 no-route drops | `work/scenario-g3-ospfv2-path-20261205T041305Z/manifest.json`; `...ospfv2-area-mismatch-20261205T041259Z/manifest.json`; `SCENARIO_VERIFIED` |
| RSTP | Ring: 3 nodes, 1 discarding port, 2 forwarding links, connected loop-free tree. Disabled-loop-control control: 3 forwarding links and loop present | `work/scenario-g3-rstp-ring-20261205T043232Z/manifest.json`; `...rstp-disabled-loop-control-20261205T043232Z/manifest.json`; `SCENARIO_VERIFIED` |
| Local app run | Two UI-created hosts and an explicit cable were saved, reopened and run; 168 OMNeT++ scalars observed; no scenario assertions were claimed | `work/e2e-app-data-20261205/runs/9020b9aac8c647c09ec16d1b2c04616b/engine-evidence/scenario-network-27s7dn6-20261205T050639Z/manifest.json`; `ENGINE_TESTED` |
| Scenario in UI | The first scenario was launched from the browser and passed its actual scalar assertions | `work/e2e-app-data-20261205/runs/1549cb02d0a44f549ae9c7c41c38aa7d/engine-evidence/scenario-g2-direct-hosts-20261205T050641Z/manifest.json`; `SCENARIO_VERIFIED` |

Raw `.sca`, `.vec`, `.vci`, logs and manifests are preserved in ignored `work/` run directories in this workspace. They are intentionally not committed as large binary result bundles.

## Browser and import checks

Real Playwright E2E used `/usr/bin/chromium`, Chromium `156.0.8078.79`. Google Chrome was not installed in this environment, so Chrome itself has not been tested.

The browser flow created two hosts and an explicit link, saved and reopened revision 1, ran the custom document (`ENGINE_TESTED`), ran the verified direct-host exercise (`SCENARIO_VERIFIED`), inspected a CSV device table, cancelled once without changing the two-device project, and applied it once to add the third device. The preview showed `Devices.csv:R2C1`. A global `load-libs` setting was rejected before entering the document. No page JavaScript exceptions occurred. The observed 422 was the expected rejection for that unsafe setting.

Layout was checked at 1440×900, 1920×1080 and 800×800 in Chromium. Each size had no horizontal document overflow. A topbar overlap found at 800×800 was corrected and rechecked; the responsive topbar is 80px tall and the project crumb sits above the status bar.

## Unit and syntax checks

`python3 -m unittest discover -s tests -v`: 23 tests passed. Coverage includes strict coordinate-free document validation, deterministic compilation, unsupported models and gate references, unsafe global INI settings, CSV/XLSX/ODS inspection, formula non-execution, source cells, XML entity rejection, ZIP traversal and compression-ratio limits, stale project revision rejection and atomic import provenance.

`python3 -m py_compile sim/app.py sim/domain.py sim/importers.py tools/run_local.py tools/run_scenario.py` and `node --check webapp/app.js` passed.

## Historisk kapacitetsmatris för PR #1 (inte aktuell produktstatus)

| Capability | Current truthful status | Limit |
|---|---|---|
| INET declaration inventory | `DISCOVERED_UPSTREAM` for 1,274 declarations | Discovery does not imply compile or runtime support |
| Generic document compiler | `MODEL_COMPILES` for the tested fixtures | Limited to explicit module types, gates, links and typed scalar/map/list/XML settings |
| StandardHost, EthernetSwitch, OspfRouter profiles | `SCENARIO_VERIFIED` in the listed scenarios | Not a full interface/IP/routing editor |
| CSV/XLSX/ODS read-only inspection | `ENGINE_TESTED` by importer unit tests | No full strict workbook schema, ValueMaps or general transformation language |
| Device/link import with explicit mapping | `BINDING_IMPLEMENTED`; one CSV Apply/Cancel flow passed in browser E2E | No imported interfaces/IP/VLAN/route objects; no conflict-resolution UI |
| RSTP observer | `SCENARIO_VERIFIED` for one ring and one disabled control | Narrow read-only product module; no generic event timeline |
| Local save/open | Browser E2E passed for one project revision; custom document subsequently `ENGINE_TESTED` | Revision conflict checks exist; revision history/undo is not implemented |
| BGP, RIPv2, DHCP, IPv6/ND, Wi-Fi, MPLS, PPP, multicast/QoS | `DISCOVERED_UPSTREAM` or `NOT_IMPLEMENTED` | No verified product scenarios or editor bindings |
| Training library | 9 `SCENARIO_VERIFIED` files | Below the requested 20 distinct exercises; no student diagnosis/rubric/report workflow |
| Browser engine flow | `ENGINE_TESTED` in Chromium | Google Chrome and incident-report export not tested/implemented |
| Pause/step/live edits | `UNSUPPORTED` | No native interactive runtime bridge |

The nine scenario files are three Ethernet/IPv4, two VLAN/TCP, two OSPFv2 and two RSTP/control cases. They are not claimed as a complete curriculum.

## UI reference and license

The visual reference is pinned to YadiLab Legacy commit `aac82926ced3dbf4cac09242530762ac3da1fe80`. Its root has no `LICENSE`, `COPYING`, `NOTICE` or package license declaration. This implementation therefore recreates the dark three-panel layout, topbar, SVG canvas, inspector and modal visual language independently. It has not copied Legacy code or assets and has not performed a pixel-diff against a running Legacy build.

The INET checkout reports LGPL-3.0 in `LICENSE.md`; the OMNeT++ distribution reports Academic Public License 1.1. This matters for commercial use and distribution.

## Historiska produktbrister vid PR #1

- The requested first release target of at least 20 useful exercises is not met.
- The current topology model is not a full neutral network schema: interface state, IP/IPv6 addressing, VLAN membership, routes and services are mostly represented through model-specific INI/XML parameters rather than typed domain entities.
- Import supports explicit device/link mapping only; no coordinate input is required, but interfaces, addresses, routes, conflict decisions, ValueMaps and transformations are not implemented.
- No BGP/RIP/DHCP/IPv6/ND/wireless scenarios, protocol tables, packet timeline, incident diagnosis or before/after report workflow is implemented.
- Expert NED/INI use is inventory-checked and constrained; this is not yet a broad, typed safe binding layer for arbitrary INET models.
- The UI is an independent visual recreation, not reused Legacy code, and only Chromium has been tested.
- No full installation/package flow is provided. Runtime assumes the existing engine paths or an explicitly configured compatible installation.

**PRODUKTEN ÄR INTE KOMPLETT.**

## Historisk R0–R1-omkörning och integritetskontroller på PR #1

Datum: 2026-12-05. Detta tillägg avser den rena PR-head som anges i `index.json` i det genererade evidenspaketet `work/r0-r1-pr1-<commit-sha>.tar.gz`. Körningen använder den redan installerade miljön med `--no-build`; OMNeT++ eller INET installerades eller byggdes inte om.

Motoridentiteten kontrolleras mot inventariets SHA-256 för `activate.sh` (`1e8716da5103f87cc0c2855bd10eda285b88ab0f90d0f8274de8ae6b1de0d215`), `opp_env` (`f729fa4d17ed28227451f39a6df5bd46c444dea5917693aa5e4a3265e166abb2`), `opp_run` (`ec6682b0d26f3756d4cc1a173bf972547f0822d03e2a56aca5754e764c731913`) och `libINET.so` (`89dc037f8cce599ac74d0e84b1f7ce5a212fd87e1de7278fc8906b82caf45096`). OMNeT++ är 6.4.0, build `260506-2cf25223fe`; INET är 4.7.0 från `dfe270b21f38856874e3ba50ef964bd557e4bb99`.

| Grind / kontroll | Status | Resultat |
|---|---|---|
| R0 upstream-referens | `PASS` | INET `examples/ethernet/arptest`, konfiguration `ARPTest`, körd på samma engine-pin; exit 0 och loggen visar det pinnade `libINET.so`. Råresultat och upstream NED/INI/README ingår i paketet. |
| R0 Sim-scenarier | `PASS` | Alla nio fixtures omkörda på samma rena Sim-commit: direct-hosts, switched-hosts, missing-route, vlan-two-switch, vlan-two-switch-bad-tag, ospfv2-path, ospfv2-area-mismatch, rstp-ring och rstp-disabled-loop-control. Varje scenario verifieras separat från rå `.sca` och dess expectations. |
| R0 råbevis | `PASS_LOCAL` | Paketet innehåller körmanifest, logg, dokument, expectations, genererad NED/INI, `.sca/.vec/.vci` och relevanta extension-binära filer/källor. Verifieraren kontrollerar att hashlistan täcker alla filer och avslår saknade, ändrade eller extra/symboliska råfiler. Fingeravtrycket kan granskas med en engine-katalog på annan sökväg om binärhasharna är samma. |
| R0 falsifiering | `PASS` | Tester av falsk `opp_run` på `PATH`, fel/förfalskad INET-hash, ändrad environment-launcher, ändrad råfil och utelämnad råfil. Verifieraren är en hash-/konsistenskontroll; manifestet är inte digitalt signerat. |
| R0 PR-CI | `STATIC_ONLY` | `.github/workflows/static-ci.yml` kör source-only tester, Python-kompilering och JavaScript-syntax på PR. Den gör inget motoranspråk. GitHub Actions-resultat ska läsas från PR-checken efter push. |
| R1 projektsparning | `PASS` | Interprocess-lås täcker basrevision och atomiskt filbyte; fil och katalog fsyncas. Multiprocessprov med samma `baseRevision` ger exakt en vinnare och återöppning ger revision 2. Symlinkad projektfil avvisas. |
| R1 körlivscykel | `PASS` | Persistent `QUEUED/PREPARING/RUNNING/terminal`, återstart återför aktiva körningar till `INTERRUPTED`, max två aktiva körningar, högst 500 journaler, 256 MiB per körning, 4 GiB total evidenslagring och 128 KiB per körjournal. Körning och extension-förberedelse har CPU-, minnes-, filstorleks- och tidsgränser där Linux stöder det. Loggutdata begränsas och ingen automatisk retention raderar bevis. |
| R1 avbrott / shutdown | `PASS` | Cancel under `PREPARING`, timeout och HTTP-service shutdown avslutar processträd; TERM eskalerar till KILL. Tester omfattar ett barn som ignorerar TERM samt recovery av kvarvarande processgrupp. |
| Source-only verifiering | `PASS` | `python -m unittest discover -s tests -v`: 46 tester; `py_compile`, `node --check webapp/app.js` och `git diff --check` passerar. |

Evidenspaketet ligger i denna delade workspace under `work/` och har inte laddats upp till GitHub; en GitHub-granskare utan åtkomst till denna workspace kan därför inte hämta råfilerna direkt från PR:n. PR #1 är stängd utan merge; PR #2 är den aktiva draften och mergas inte automatiskt. Uppgifterna i detta dokument är historiska PR #1-resultat och får inte blandas ihop med PR #2:s motorprov. För varje aktuell omkörning ska exakt commit hämtas ur dess `suite-index.json` och manifest.

## Aktuell verifiering för PR #2

Aktuella R0/R1-resultat, källkodstester, arkitekturgranskning och uttryckliga blockerare finns i [motorverifieringsrapporten](ENGINE_VERIFICATION_2026-12-05.md) och [renoveringsstatusen](RENOVATION_STATUS_2026-12-05.md). På kodrevision `d602b14ad47c25a3053f469dc2def872a78b3f96` passerade den rena motormatrisen 10/10 och 148 Python-tester passerade. Den offentliga [10-scenariers evidensbilagan](evidence/pr2-engine-evidence-d602b14ad47c25a3053f469dc2def872a78b3f96.tar.xz) innehåller aktuella manifest och råfiler; en oberoende andra-aktörs replay återstår. API-skalningsproven passerade 10/25/50 värdar men gav `std::bad_alloc` vid 100/200; detta är dokumenterat som fel, inte kapacitetslöfte. PR #1-tabellerna ovan är historiska och inte ersättning för aktuella manifest.

## Stor topologi: verklig mushjulszoom före pointer-drag (2026-12-08)

Browser smoke-testet importerar 100 värdar och två switchar, applicerar
ELK-layout, sparar/återöppnar projektet och kontrollerar kablars portbundna
koordinater efter att **sex olika** noder har dragits med riktiga
Playwright-musgester. Vid `Anpassa` (zoom-fit) visas hela topologin som
översikt, vilket i 1440×900-testfönstret kan innebära omkring **6 %**
zoom. Den observerade originalskärmbilden från en misslyckad körning
visade detta. Ett synligt SVG-element är inte nödvändigtvis en praktiskt
användbar mus-träffyta vid den skalan.

Testet använder nu **riktiga mushjulshändelser, förankrade i aktuell
nodposition**, tills dess faktiska skärmavtryck är minst 8×8 CSS-pixlar.
Det validerar uttryckligen att `viewBox` ändras efter första zoomsteget;
ett icke reagerande zoomverktyg kan därför inte passera. Därefter körs
samma riktiga pointer-drag och samma 101 port-/kabelgeometriska
assertioner som tidigare. Ingen DOM-manipulation, mockad dragning eller
sänkt geometriacceptans används.

Tidigare intermittenta fel på identisk commit: GitHub Actions
Static CI push #48110155419 misslyckades på `host-000` vid
full-fit-översikt, medan Static CI PR #48110172017 och en riktad
omkörning av samma push-jobb passerade. Detta är en explicit
testrobusthetskorrigering efter analyserat originalutdata, inte en
tyst nedprioritering av den verkliga browserkontrollen. Den påverkar
inte `EngineIR`, OMNeT++/INET-motorn eller applikationens canvas.

## Stabil Playwright-dragprovning vid SVG-omrendering (2026-12-08)

En ny intermittent körning i [Static CI push #48115914633](https://github.com/Northsw-spec/Sim/actions/runs/48115914633)
misslyckades på `host-000` med `bounding_box() is None`
**omedelbart efter** `expect(node).to_be_visible()`.
Playwrights dokumentation beskriver `bounding_box()` som
`None` när ett element just då inte är synligt, medan
`to_be_visible` och locator kan vara korrekta på ett tidigare
renderat element. Den dynamiska ELK/SVG-omrenderingen är
en rimlig kapplöpningsorsak. Det är inte bevis för en trasig
nätverksmotor eller brist i IPv4-koden som ändrades samtidigt.

E2E-testets 100-host real-pointer-matris använder nu en liten
`live_node_box` som **återupplöser locatorn** och avläser dess
faktiska bounding box under högst 16 browser animation frames,
endast om ett tidigare avläst element tillfälligt saknade
skärmavtryck. Den verkliga musscrollens zoom, skärmyta på
minst 8×8 CSS-pixlar, riktiga musdrag, nodförflyttning samt
alla 101 port-/kabelgeometrier är **oförändrade** som
acceptanskrav. En permanent osynlig eller felrenderad nod
underkänns fortfarande; inga fiktiva DOM-transformer,
syntetiska paket eller test-skip infördes.

Upstream:
- https://playwright.dev/python/docs/actionability
- https://playwright.dev/python/docs/api/class-locator

## Versionslåst motor: OMNeT++ 6.4.0 och NED/INI-konflikter (2026-12-08)

En genomgång av den aktuella OMNeT++-manualen identifierade
`unused-entry-check` och `unused-entry-check-time` som ett attraktivt
sätt att göra verkningslösa INI-rader till körfel. En föregående
ändring införde dessa i genererad INI. **Den var versionsfelaktig**:
de två alternativen **infördes först i OMNeT++ 6.5.0**.
Projektets bevisade motor är däremot **OMNeT++ 6.4.0/INET 4.7.0**.
Detta har korrigerats: inga 6.5-only-optioner genereras och
källöverskrivningar som försöker införa dem underkänns.
Motorkompatibilitet får inte grundas på den senaste manualen
utan explicit versionskontroll.

För OMNeT++ 6.4.0 finns nu i stället en **source-only**
kontroll i `validate_engine_ir` för bevisbart motstridiga
**direkt adresserade** parameterauktoriteter: en fast
`EngineNode.parameters[name]` får inte motsägas av en
`module`-INI-inställning med samma `moduleId` och
`path=name`. **Exakt lika, typstrikt** NED/INI-värden
accepteras eftersom sedan tidigare körbara, motorverifierade
IPv4-fixturer avsiktligt deklarerar samma
`addStaticRoutes=False` på båda ställena. En tidigare för
bred version av kontrollen avvisade även dessa och ledde till
47 felande source-only-tester; den har omedelbart snävats in.
Olika värden eller olika datatyper (inklusive
`True` kontra `1`) ger `DUPLICATE_SEMANTIC_AUTHORITY`.

Universella och andra OMNeT++-wildcard-inställningar
**prövas inte** med en påhittad Python-matcher, eftersom
det skulle ge falska sammanträffanden för NED-parametrar på
modultyper där inställningen inte alls är tillämplig.
Fortsatt verifiering av eventuellt verkningslösa wildcards
kräver rätt version av motorn och separat råevidens.

Nya regressionstester täcker v1/v3-källornas
NED-/INI-ägarkonflikter, oförändrade giltiga motorinställningar
och avvisning av 6.5-only INI-optioner. Den existerande
riktiga pinned-native-matrisen är fortsatt obligatorisk
på varje ny HEAD; ingen uppgradering av motorn har gjorts.

Officiella källor:
- https://github.com/omnetpp/omnetpp/discussions/1531
  (OMNeT++ 6.5.0 release notes: `unused-entry-check` introduced)
- https://docs.omnetpp.org/api/APIChanges.html
  (OMNeT++ 6.5 `cConfigurationEx::getUnusedEntries()`)
- https://doc.omnetpp.org/manual/ch-config-sim
  (aktuell manual, **inte** automatiskt giltig för 6.4)

## Korrekt prioritet för INI-wildcards i OMNeT++ 6.4 (2026-12-08)

En adversariell granskning av `sim/compiler.py` fann en
**reell ordningsrisk**: inställningar sorterades alfabetiskt
efter den fullständiga INI-nyckeln, och exempelvis
`**.numApps` hamnade då **före** `*.host.numApps`.
OMNeT++ använder dock **första matchande wildcard** när en
parameter får sin INI-inställning. En generisk catch-all
kunde således vinna över en uttryckligt angiven
modulparameter trots att källmodellen skilde dem åt.

Den versionslåsta kompilatorn använder nu en
**deklarativ företrädesklass** innan stabil nyckelsortering:
1. `module`-scope, explicit adresserad inställning på en
   namngiven modul;
2. `pattern`-scope med annat selector-mönster än `**`;
3. `pattern="**"`, universellt catch-all;
4. `global`-scope för options som inte är per-modulparametrar.

Ordningen är reproducerbar även när källdokumentets
listor permuteras. Korrigeringen är avgränsad:
**ingen egen wildcardmatchare eller slutsats om överlapp**
mellan två godtyckliga mer avgränsade patterns införs.
De behöver framtida versionsbunden motorverifiering.
Den rättar däremot den entydigt felaktiga föregående
alfabetiska prioriteringen utan att ändra det
protokollneutrala `EngineIR` eller källkontrakten.

Nya source-only-regressionstester provar explicit host
`numApps` kontra avgränsat pattern kontra `**`,
verifierar deterministiskt utdata under omkastade
source-inställningar samt catch-all-stabilitet.
Hela OMNeT++/INET-matrisen måste fortfarande passera
på exakt nya HEAD för att denna ändring ska betraktas
som fullständigt testad.

Primärkällor:
- https://doc.omnetpp.org/manual/ch-config-sim
  (Matching Wildcards, first matching entry wins)
- https://docs.omnetpp.org/6.4/userguide/ini-editor
  (6.4-specifik INI-konfiguration)

## Exakt NED-resolverad INI-aliasering avvisas (2026-12-08)

En ytterligare deterministisk konflikt återstår efter den
protokollneutrala `EngineIR`-valideringen: dess dublettnyckel
är `(scope, source-target, path)`. Två giltiga source-rader
kan använda olika `scope` (`module` respektive
`pattern`) men bli **exakt samma utskrivna INI-nyckel**
efter att `moduleId` har mappats till det versionsbundna
och eventuellt nästlade NED-instansnamnet, exempelvis
`*.m_<hash>.numApps`.

`sim/compiler.py` verifierar nu unikheten hos **samtliga
färdiga INI-nycklar efter namnupplösning men före sortering
och serialisering**. Två olika source-anspråk som leder
till identisk utskriftsnyckel nekas med kontrollerad
`DUPLICATE_SETTING` och båda källradernas
`$.settings[index]`-positioner. Regeln omfattar både
ärvda v1/v2-dokument och nativ/migrerad v3 samt oberoende
av det faktiska värdet.

Adversariella source-only-regressionstester provar en
`module`-inställning kontra en `pattern`-inställning
för *samma slutliga NED-nyckel* i både v1 och migrerad v3.
En positiv kontroll verifierar att host A och host B med
samma parameter**namn** men skilda modul**vägar**
fortfarande kompileras. Detta skydd försöker **inte**
avgöra om två *olika* wildcard-mönster ändå matchar samma
parameter vid körning — sådan versionsbunden motorsemantik
kräver ytterligare evidens.

Upstream:
- https://doc.omnetpp.org/manual/ch-config-sim
  (OMNeT++ INI-första träff, avsedda NED-instansvägar)
- https://docs.omnetpp.org/6.4/api/classomnetpp_1_1cConfigurationEx
  (pinnad 6.4 konfigurator och parameteruppslag)
