# Sim – aktuell fas och verifierade checkpoints

**Senast avslutade fas:** `P0-CI-GOVERNANCE` — **DONE**  
**Aktiv produktfas** `P1-INTEGRATED-ACCEPTANCE` — **IN_PROGRESS**  
**P3:** `NOT_STARTED`

## Verifierad main-checkpoint efter PR #32

På `main@5225beebc37702bc50e3a1c597374ac3a93ad575` passerade
[Static CI](https://github.com/Northsw-spec/Sim/actions/runs/51190676104),
[Linuxpaketering och attestering](https://github.com/Northsw-spec/Sim/actions/runs/51190676359)
och [pinned native OMNeT++/INET](https://github.com/Northsw-spec/Sim/actions/runs/51190676119).
Linux-arkivens OIDC/Sigstore-attestering passerade. Native verifierade
41/41 scenarier och 36/36 rättningar med oberoende evidensreplay.
[Originalbevis](https://github.com/Northsw-spec/Sim/actions/runs/51190676119/artifacts/17602608702).
PR #32:s produktträd och merge-commitens träd är identiska. P1 förblir
IN_PROGRESS och P3 NOT_STARTED.

## Verifierad main-checkpoint efter PR #31

På `main@850f3febbeb70c43fbb22c4bdd3b0e94c2531e61` passerade
[Static CI](https://github.com/Northsw-spec/Sim/actions/runs/51180291646),
[Linuxpaketering och attestering](https://github.com/Northsw-spec/Sim/actions/runs/51180291590)
och [pinned native OMNeT++/INET](https://github.com/Northsw-spec/Sim/actions/runs/51180291807).
Linux-arkivens OIDC/Sigstore-attestering passerade. Native verifierade
35/35 scenarier och 30/30 rättningar med oberoende evidensreplay.
[Originalbevis](https://github.com/Northsw-spec/Sim/actions/runs/51180291807/artifacts/17600081661).
PR #31:s produktträd och merge-commitens träd är identiska. P1 förblir
IN_PROGRESS och P3 NOT_STARTED.

**Ägarbeslut 2026-12-22.** Ägaren har gett stående tillstånd att merga
Sim-PR:er när tillämpliga krav och kontroller är uppfyllda. Branchskydd,
review och exakta HEAD-grindar ska följas. Inga skyddsregler kringgås.

**Genomfört i PR #32.** Studentkatalogen utökades med fel i routingtabeller,
transitadresser och fysiska switch- och routerlänkar.

## Verifierad main-checkpoint efter PR #30

På `main@19324ca79920f4133e0ee56c60ed3ef7ae57095f` är Static CI
[51043012122](https://github.com/Northsw-spec/Sim/actions/runs/51043012122),
Linuxpaketering och arkivattestering
[51043012063](https://github.com/Northsw-spec/Sim/actions/runs/51043012063) samt
pinned native OMNeT++/INET
[51043012067](https://github.com/Northsw-spec/Sim/actions/runs/51043012067)
**PASS**. Native-jobbet körde alla 54 steg, inklusive omvalidering av den då
14 scenarier långa referenskatalogen. Linux-körningens digestkontroll och
GitHub OIDC/Sigstore-attestering passerade. PR #30 utökade endast
träningskatalogen och lade inte till protokolladapter eller protokollfamilj.
Denna checkpoint ändrar inte P1-statusen.

## Verifierad main-checkpoint efter PR #28

På `main@b2a3e76a27d2ca787a44abc802312646065d7141` passerade
[Static CI](https://github.com/Northsw-spec/Sim/actions/runs/51029704268)
med browser-smoke. Pushen ändrade bara dokumentation. Linux och native
startades inte om av sökvägsfiltren. På PR #28:s exakta HEAD passerade
[Static](https://github.com/Northsw-spec/Sim/actions/runs/51026894836),
[Linux](https://github.com/Northsw-spec/Sim/actions/runs/51026894656) och
[native](https://github.com/Northsw-spec/Sim/actions/runs/51026894580).
Native-jobbet körde alla 54 steg. Linux-attesteringen var `SKIPPED` på
PR-eventet. PR:ns produktkod och mergeade `main` har identisk källkod.

## P1-arkitekturprövning

[Den appomfattande prövningen](P1_ARCHITECTURE_REVIEW.md) är
**PARTIALLY_VERIFIED** på `main@b2a3e76a27d2ca787a44abc802312646065d7141`,
före PR #30. Två tidigare arkitekturgap,
native-root-appägarskap och compile-manifest, är åtgärdade. Granskningen
reproducerade inget nytt strukturellt fel. P1 förblir **IN_PROGRESS**.
Nästa P1-steg är en avgränsad evidensprövning av resurs- och säkerhetsgränser
utan långvarig soak. Import- och protokollbreddning föregår den.

## Verifierad main-checkpoint efter PR #27

På `main@65156716006362f30321acfd23eb248efcadceb1` passerade
[Static](https://github.com/Northsw-spec/Sim/actions/runs/50937661813),
[Linux](https://github.com/Northsw-spec/Sim/actions/runs/50937661883) och
[native](https://github.com/Northsw-spec/Sim/actions/runs/50937661765).
Browserjobbet kördes. Static:s PR-head-orkestrering var SKIPPED på push.
Linux-arkivens attestering passerade och native-jobbet körde alla 54 steg.
Resultaten gäller den angivna revisionen.

## Nästa P1-uppgift

Genomför den appomfattande arkitekturprövningen enligt
[MASTERPROMPT.md §6.1](../MASTERPROMPT.md). Dokumentera en evidensbunden
vision→förmåga→arkitektur→bevis-matris och klassificera arkitekturgränser,
kritiska gap, falsifierande prov och korrigeringsstrategi. P1 förblir
**IN_PROGRESS** och §6.1 **PARTIAL** tills kraven är belagda. Ny protokoll-
eller importbreddning föregår inte den prövningen.

## Verifierad main-checkpoint efter PR #26

På `main@c8fa876d6adab0562474ccb418d3609e9ffb6af2` passerade
[Static](https://github.com/Northsw-spec/Sim/actions/runs/50930590574),
[Linux](https://github.com/Northsw-spec/Sim/actions/runs/50930590006) och
[native](https://github.com/Northsw-spec/Sim/actions/runs/50930590745).
Browserjobbet kördes. Static:s PR-head-orkestrering var SKIPPED på push.
Linux-arkivens attestering passerade och native-jobbet körde alla 54 steg.
Resultaten gäller den angivna revisionen.

## Verifierad main-checkpoint efter PR #25

På `main@8cac850d8d75da3b166a48b3dc8dd695200b7f6f` passerade
[Static](https://github.com/Northsw-spec/Sim/actions/runs/50922558439),
[Linux](https://github.com/Northsw-spec/Sim/actions/runs/50922558516) och
[native](https://github.com/Northsw-spec/Sim/actions/runs/50922558395).
Browserjobbet kördes. Static:s PR-head-orkestrering var SKIPPED på push.
Linux-arkivens attestering passerade och native-jobbet körde alla 54 steg.
Resultaten gäller den angivna revisionen.

## Verifierad main-checkpoint efter PR #24

På `main@798001d6f9e5cbce30ee6a9a66097a9de8d9a3c1` passerade
[Static](https://github.com/Northsw-spec/Sim/actions/runs/50914126142),
[Linux](https://github.com/Northsw-spec/Sim/actions/runs/50914126196) och
[native](https://github.com/Northsw-spec/Sim/actions/runs/50914126164).
Browserjobbet kördes. Static:s PR-head-orkestrering var SKIPPED på push.
Linux-arkivens attestering passerade och native-jobbet körde alla 54 steg.
Resultaten gäller den angivna revisionen.

## Verifierad main-checkpoint efter PR #23

På `main@8deda175c23a7624aafcfe17c11dcacd392c933c` passerade
[Static](https://github.com/Northsw-spec/Sim/actions/runs/50856248883),
[Linux](https://github.com/Northsw-spec/Sim/actions/runs/50856248881) och
[native](https://github.com/Northsw-spec/Sim/actions/runs/50856248759).
Browserjobbet kördes. Static:s PR-head-orkestrering var SKIPPED på push.
Linux-jobbets arkivattestering passerade och native-jobbet körde alla 54 steg.
Resultaten gäller den angivna revisionen.

`sim/import_contract.py` äger importens gemensamma feltyp, gränser och
expansionsbudget. `sim/import_coverage.py` validerar källmappningar och
registrerar uttryckliga undantag. `sim/importers.py` läser CSV, XLSX och ODS
och behåller befintliga importer för anropare.

## Verifierad main-checkpoint efter PR #22

På `main@2ff618586ae16bf8257baa3cd6b431b76a7e29de` passerade
[Static](https://github.com/Northsw-spec/Sim/actions/runs/50845319970),
[Linux](https://github.com/Northsw-spec/Sim/actions/runs/50845841011) och
[native](https://github.com/Northsw-spec/Sim/actions/runs/50846139807).
Linux kördes manuellt och releaseattesteringen var SKIPPED. Den kördes vid
produktkodens merge enligt checkpointen nedan.

Projektlagringens låsning, publicering och kraschåterställning ägs av
`sim/project_transactions.py`. `sim/projects.py` äger projekt- och
layoutvalidering samt Save/Open och använder samma transaktionskontrakt.
Aktuella PR-kontroller hämtas från GitHub.

## Verifierad main-checkpoint för produktkoden efter PR #21

PR #21 squash-mergades till `main@ad74bb7894f5325fd36331a6e12c387944890c17`.
Den delade upp YadiLabs initiering i editor- och körmoduler. På exakt denna
main-HEAD passerade [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/50839190428)
med båda jobben, [Linux](https://github.com/Northsw-spec/Sim/actions/runs/50839190436)
med paketjobb och arkivattestering samt [native OMNeT++/INET](https://github.com/Northsw-spec/Sim/actions/runs/50839190459)
med alla 54 steg. Static:s PR-head-orkestrering var villkorligt överhoppad
på push och räknas inte som ett eget testpass. Resultaten gäller denna revision.

## Historisk main-checkpoint efter PR #20

PR #20 squash-mergades till `main@561c542ccef290d13926b40aa27017619b057581`.
På exakt denna main-HEAD passerade [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/50833700867)
med båda jobben, [Linux](https://github.com/Northsw-spec/Sim/actions/runs/50833700914)
med paketjobb och arkivattestering samt [native OMNeT++/INET](https://github.com/Northsw-spec/Sim/actions/runs/50833700791)
med alla 54 steg. Static:s PR-head-orkestrering var villkorligt överhoppad på
push och räknas inte som ett eget testpass. Resultaten gäller denna revision.

## Historisk main-checkpoint efter PR #19

PR #19 squash-mergades till `main@d7f919ecc9a2bc1bffaf2ded6cf4f12be0a87822`.
Katalogetiketterna beskriver referensscenarier. Aktuellt motorutfall kräver
en ny körning och oberoende verifiering.

På exakt denna main-HEAD passerade [Static CI 50822173006](https://github.com/Northsw-spec/Sim/actions/runs/50822173006)
med båda jobben, [Linux 50822173199](https://github.com/Northsw-spec/Sim/actions/runs/50822173199)
med releasearkivets attestering och [native OMNeT++/INET 50822173087](https://github.com/Northsw-spec/Sim/actions/runs/50822173087)
med alla 54 steg. Resultaten gäller denna revision och de namngivna proven.
Live GitHub-data visar senare HEAD och kontroller.

## Historisk main-checkpoint efter PR #18

PR #18 lades till på `main@19a37b1263928aad01b5a0aeebba95c9561720bd` med
squash-merge. Den tillförde ett elfte lärscenario för en avgränsad DHCPv4-felbild.

På exakt denna main-HEAD passerade de tre relevanta workflowfamiljerna:

- [Static CI 50816330899](https://github.com/Northsw-spec/Sim/actions/runs/50816330899) —
  **PASS**. Källkontroller och browser-smoke passerade. PR-head-orkestreringen
  var villkorligt **SKIPPED** på push och räknas inte som ett eget testpass.
- [Linuxpaketering 50816330952](https://github.com/Northsw-spec/Sim/actions/runs/50816330952) —
  **PASS**. Det extraherade Linuxpaketet startades och kördes med pinned INET,
  oberoende evidensreplay passerade och main-arkivets attestering kördes och
  passerade.
- [Pinned OMNeT++/INET 50816330909](https://github.com/Northsw-spec/Sim/actions/runs/50816330909) —
  **PASS**, alla 54 jobbsteg passerade. Proof-kontraktet omfattade 137
  obligatoriska nativefall. Den versionlåsta scenariokatalogen passerade
  **11/11**, inklusive sex godkända repair outcomes. Verifierade binärer var
  OMNeT++ 6.4.0 och INET 4.7.0. SHA-256 för `oppRun` var
  `ec6682b0d26f3756d4cc1a173bf972547f0822d03e2a56aca5754e764c731913` och
  INET-biblioteket `4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0`.

Detta verifierar de specificerade fallen på den angivna revisionen. Det visar
inte generell protokoll- eller leverantörskonformitet och certifierar inte
framtida commits.

## Historisk main-bas före underhålls-PR #16

PR #15 var PR #16:s main-bas på `main@714519376db6d0a24c19e856a4c01476a88003e4`.
De tre relevanta post-merge-kontrollerna passerade på samma HEAD:

- [Static CI 50720303509](https://github.com/Northsw-spec/Sim/actions/runs/50720303509) — **PASS**, inklusive käll- och browser-kontroller. Ett villkorat PR-head-orkestreringssteg var överhoppat på push-eventet och räknas inte som testpass.
- [Linuxpaketering och releasearkiv-attestering 50720303495](https://github.com/Northsw-spec/Sim/actions/runs/50720303495) — **PASS**, inga steg överhoppades.
- [Pinned OMNeT++/INET 50720303577](https://github.com/Northsw-spec/Sim/actions/runs/50720303577) — **PASS**, alla 54 native-steg kördes utan överhoppade steg.

Detta är en verifierad checkpoint, inte ett intyg för senare HEAD:ar.
Live GitHub-data är den auktoritativa källan för aktiv branch, PR och kontroller.
Statusfilerna anger fas och verifierade SHA:er, inte ett löpande PR-register.

## Kodägarskap och kvalitetsarbete

`sim/app.py` är startpunkt och processlivscykel med bibehållna publika importer.
`sim/app_state.py` komponerar och initierar `AppState`, `sim/http_handler.py`
äger HTTP- och säkerhetsgränsen och `sim/http_server.py` äger lokal bindning
och serverns livscykel.
`sim/engine_run_setup.py` äger motoridentitet och körningsindata,
`sim/engine_run_worker.py` äger native-arbetarens processlivscykel och
evidenskontroll, och `sim/engine_run_api.py` äger körningsantagning och
källbundna prober. YadiLabs `sim-ui.js` är en liten browser-entrypoint.
`ui/workbench-runtime.js` samordnar initieringen. `ui/workbench-execution.js`
kopplar motor, körbevis och träning, `ui/workbench-editor.js` kopplar canvas,
inspektör och layout, och `ui/workbench-controls.js` binder UI-händelser.
HTTP-/CSRF-gränsen och
körnings-/evidenssemantiken ska bevaras vid vidare renovering.

## Protokollkoppling och bevisgränser

Sim:s avgränsade SNMPv2c GET, RFC 5424 Syslog, NTPv4 unicast och TFTP
octet-read körs som Sim-ägda C++/NED-appar med INET:s UDP-socketgränssnitt.
De är inte upstream-implementeringar av dessa applikationsprotokoll. Varje
profil har namngivna nativefall och oberoende replay. Skrivning, traps, bulk
och SNMPv3 ingår inte i SNMP-profilen. Syslog över TCP/TLS och beständig
lagring ingår inte. NTP-klockdisciplin, autentisering och multicast ingår inte.
TFTP-skrivning, optionsförhandling och återhämtning vid paketförlust ingår inte.

Det maskinläsbara proof-kontraktet kräver **47 faktatyper**, **29 sviter** och
**137 obligatoriska nativefall**. Varje registrerad faktatyp ska finnas i
`capabilities/fact-model-v3.json` och proof-kontraktet. Varje adapterägd
Sim-modul ska finnas i INET-produktinventeringen, och dess NED/C++-källor ska
finnas i releasekällmanifestet med matchande SHA-256. Ett enhetstest kontrollerar
denna kedja.

`REFERENCE_SCENARIO` beskriver katalogpostens typ, inte ett motorutfall
eller en motorvarning. Träningspanelen visar etiketten `Referensscenario · kör
för aktuellt utfall`. Den användarinitierade INET-bedömningen visas i panelen
först efter körning. Native CI-bevis är separat och bundet till den exakta
källrevisionen som testades. Varje scenario styrker bara sina namngivna
assertions.

P1 förblir `IN_PROGRESS`. §6.1 är inte fullständigt godkänd och P3 förblir
`NOT_STARTED`. Ändra inte fasstatus utan att samtliga definierade exit-grindar
är verifierade.

## Historiska verifieringsregister

Raderna nedanför är historiska uppgifter bundna till angivna revisions-SHA:er.
De är inte en aktuell lista över öppna pull requests.

## Historisk NAT-status 2026-12-19

Basen är `main@ba3560b40fe81958831dad29b1c3b9c134641ba5`. PR #6 squash-mergades till denna SHA efter godkända exact-head-kontroller. P1 är fortfarande `IN_PROGRESS`, P3 är `NOT_STARTED`, och ruleset 29378914 är oförändrat.

På produktkod-HEAD `9b338b5c816a3fd7b8d254c13a9ef34803533087` passerade de tre obligatoriska PR-arbetsflödena:

- [Static CI 50526550817](https://github.com/Northsw-spec/Sim/actions/runs/50526550817) — **PASS**, inklusive källtester och browser smoke.
- [Linuxpaketering 50526550825](https://github.com/Northsw-spec/Sim/actions/runs/50526550825) — **PASS**, inklusive start av den extraherade appen, verklig motorverifiering och Chromium-prov.
- [Pinned OMNeT++/INET 50526550805](https://github.com/Northsw-spec/Sim/actions/runs/50526550805) — **PASS**. Den avgränsade NAT @1-sviten passerade både positivt statiskt UDP-map-fall och matchat fall utan NAT-fakta, med oberoende PCAP-replay. OSPFv3:s två avgränsade fall passerade också. NAT-profilen gäller en statisk adressmappning för UDP-trafik på alla portar och styrker inte TCP, stateful NAT, PAT, ACL, flera maps eller generell RFC-konformitet. Native-körningens råbevis finns i [artefakt 17325218622](https://github.com/Northsw-spec/Sim/actions/runs/50526550805/artifacts/17325218622).

Historiskt PR #7-checkpoint: vid det dåvarande kontrolltillfället var PR #7 Draft på `fix/main-release-artifact-layout`, mot samma `main`-bas. Den omfattade rättningen av releasearkivens layout, den avgränsade OSPFv3 @1-profilen och statisk IPv4 UDP-adressöversättning @1. Linuxarkivet för produktkod-HEAD finns i [artefakt 17325716015](https://github.com/Northsw-spec/Sim/actions/runs/50526550825/artifacts/17325716015), 241 818 778 byte, tillgängligt till 2027-01-18. Main-only-attesteringen var **SKIPPED** på PR-event och räknas inte som PASS. Den historiska PR #7-checken ändrar inte aktuell fas eller branchstatus. Senare merge-checkpoints anges ovan och aktuell PR-status hämtas live från GitHub.

De första OSPFv3-körningarna hade två fel som nu är historik. Först var simuleringstiden kortare än INET:s broadcast-DR-väntan med standardtimers, vilket gav noll ICMP-svar. Efter att Hello/Dead-intervallen blev typade fakta och testtiden anpassades nådde proven replaygrinden. Den krävde sedan felaktigt exakt ett Hello-paket. Verifieraren accepterar nu upprepade konsekventa Hello-paket och kontrollerar alla fångade Hello-paket mot typade timer- och prioritetsfakta. Det slutliga OSPFv3-resultatet finns i arbetsflödet för exakt SHA ovan.

## Historisk status före PR #6-merge 2026-12-19

Vid statuskontrollen före merge var `main` på `15f470e85670546fb59a8fb57d0e173a073410f1`. P1 IN_PROGRESS och Draft [PR #6](https://github.com/Northsw-spec/Sim/pull/6) på `feature/p1-integrated-acceptance` var då det enda aktiva utvecklingsspåret. Den bas-SHA:n blev parent till mergecommitten ovan och beskriver inte aktuell `main`. PR #6:s [historiska checkar](https://github.com/Northsw-spec/Sim/pull/6/checks) gäller endast respektive PR-head. Merge genomfördes senare efter ägarens villkorade beslut och godkända exact-head-kontroller.

## Historisk exact-head-verifiering av RIPv2 före PR #6-merge 2026-12-19

PR #6 stod öppen som Draft på produktkod-HEAD `ccc49c0fba1770cef26ddc0035c91cc169865e3a`. På exakt den SHA passerade de tre obligatoriska PR-workflowfamiljerna: [Static CI 50481787675](https://github.com/Northsw-spec/Sim/actions/runs/50481787675), [Linuxpaketering 50481787628](https://github.com/Northsw-spec/Sim/actions/runs/50481787628) och [pinned OMNeT++/INET 50481787623](https://github.com/Northsw-spec/Sim/actions/runs/50481787623). Main-only-attesteringen var korrekt `SKIPPED` på PR-eventet och räknas inte som PASS.

RIPv2-adaptern är begränsad till två direktanslutna routrar, explicita interface-policyer och varsin StandardHost. Positivt fall skickade och tog emot 6 ICMP-paket; före pingstart fanns `192.168.2.0/24` via `192.168.60.2` på `eth1`. I den kausala NoRIP-kontrollen skickades 6 och togs emot 0, och rutten saknades. Oberoende replay verifierade båda originalkörningarna. Den råa artefakten är [17307128534](https://github.com/Northsw-spec/Sim/actions/runs/50481787623/artifacts/17307128534), SHA-256 `2d990f4288d63470545205824adaa309c677fcf2c8ddfe0bcd432ac29e6a347f`.

Efter RIPv2-checkpointen i PR #6 omfattade kontraktet 35 faktatyper, 22 sviter och 120 fall. OSPFv3 @1 lade därefter till två faktatyper, en svit och två fall. PR #7:s exakt verifierade OSPFv3-HEAD `98b3715fb492e1d821c255b5c7bcf21248a9c547` passerade samtliga tre obligatoriska arbetsflöden. NAT @1 utökade därefter kontraktet med en faktatyp, en svit och två fall. Dessa 38/24/124 är historiska checkpoint-siffror. Det aktuella kontraktet har 47 faktatyper, 29 sviter och 137 obligatoriska fall enligt statusen ovan. Täckningssiffror är krav, inte påståenden om beteende utanför respektive nativebevis. P3 är fortsatt formellt `NOT_STARTED` och fasstatus ändras inte automatiskt.

Soak- och långvariga viloprofiler är avvecklade. De riktade proven styrker inte långvarig minnes- eller resursstabilitet och visar inte frånvaro av minnesläckor. PR #6 omfattade 340 filer, 278 commits, 32 956 tillägg och 16 121 borttagningar vid mergegranskningen. En granskningskarta har lagts till i PR-beskrivningen för att underlätta navigering. Den ersätter inte rad-för-rad-granskning.

## P2 – avgränsat ägarbeslut 2026-12-18, genomfört inom PR #6

Detta beslut avgränsade IPv6/NDP, RA/SLAAC och DHCPv6-arbetet som genomfördes inom PR #6. Den statiska profilen omfattar direkta Ethernet-/64-länkar, explicita statiska unicast-rutter och ICMPv6 Echo. RA/SLAAC-profilen omfattar en direkt Ethernet-länk mellan Router och StandardHost med ett annonserat /64-prefix. Värden får sin globala adress via INET. Native-grinden kräver observerad RA, global DAD och matchande ekotrafik samt ett negativt prov med avstängd autonom flagga. DHCPv6-profilen omfattar link-local Information-request/Reply med DNS-option och negativ kontroll utan DNS-förfrågan. Den separata IA_NA-profilen omfattar direkt Solicit/Advertise/Request/Reply och INET DAD före T1, med ett negativt prov utan erbjudande. En separat version av IA_NA-profilen omfattar T1-förnyelse, T2-rebind och adressutgång under en avgränsad cykel. Relä, prefixdelegering, återförsök och dynamisk IPv6-routning ingick inte i dessa P2-profiler. Den avgränsade OSPFv3-profilen i PR #7 har eget kontrakt och passerade nativegrinden på den dokumenterade exact HEAD ovan. Vid beslutet 2026-12-18 var P1 IN_PROGRESS och merge ännu inte godkänd. Ägarens senare villkorade beslut och merge redovisas i aktuell status ovan.

## Arkitektur och verifiering

NetworkDocument v3 är enda produktdokumentet. ViewLayout är separat. Versionsbundna adaptrar äger protokollsemantik och native-root-applikationernas källkopplingar. Compile-manifestet identifierar varje faktiskt konfigurerad applikationsplats och avvisar saknade eller dubbla ägare. OMNeT++/INET är enda simuleringsmotorn. Kompilerad konfiguration är inget bevis för observerat paketbeteende.

På ägarens beslut är långvariga upprepnings- och viloprofiler borttagna från projekt och CI. Behåll riktade positiva och negativa produktprov, riktig motorverifiering, oberoende replay och verkliga UI-/Linux-prov. Skyddsregler ändras inte. Redovisa endast faktiskt utförda kontroller på exakt SHA. Historiskt passerade Static-, Linux- och native-grindarna på exact HEAD `ccc49c0`. Dessa resultat gäller den SHA:n och ersätts för main-status av kontrollerna ovan. §6.1 förblir PARTIAL för de egenskaper som inte styrks av dessa avgränsade kontroller, däribland långvarig minnes- och resursstabilitet. Historisk evidens finns i [P1_INTEGRATED_ACCEPTANCE.md](P1_INTEGRATED_ACCEPTANCE.md) och gäller respektive revision.

## Baslinje vid granskningens start 2026-12-18

Vid granskningens start var PR #6-head `3fc70b37f96d945a5e18447259b468bfe2c9ac97`. På exakt den SHA passerade [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/50392983271), [Linuxpaketering](https://github.com/Northsw-spec/Sim/actions/runs/50392983060) och [pinned OMNeT++/INET](https://github.com/Northsw-spec/Sim/actions/runs/50392983081). Native-jobbet inkluderade DHCPv6-positive/negative IA_NA-prover, T1, T2 och utgång. P1 förblir IN_PROGRESS och P2-profilerna verifieras bara inom sina uttryckliga gränser.

Den fulla kodgranskningen fann att en äldre elvafallsmatris dubblade den nuvarande v3-skalkörningen. Den separata körfilen, dess isolerade tester och CI-steget har tagits bort. Den befintliga `run_v3_scale_integration.py`-matrisen och dess native-evidens/replay behålls. Soak-acceptansfilerna och grindarna är borttagna ur aktiv kod och CI; gamla mätresultat i daterad historik är inte aktiva tester.

Ägaren godkände DNS som nästa versionsbundna adapter i samma PR. Produktkod-HEAD `173399b5f8180d6ea9fbd9334d3d119021bca356` byggdes mot pinned INET och passerade positivt A-svar, NXDOMAIN samt oberoende PCAP-replay i [pinned native-körningen](https://github.com/Northsw-spec/Sim/actions/runs/50401117988). Samma SHA passerade [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/50401118093) och [Linuxpaketering](https://github.com/Northsw-spec/Sim/actions/runs/50401117970). Profilens gränser och frånvaro av generell DNS-konformitet står kvar. Detta ändrar inte automatiskt P1/P2-status eller godkänner merge.

## Historisk checkpoint: verifierad versionsbunden eBGPv4-adapter 2026-12-19

Exakt PR-head `5c5e3db618b7737751cbde7b38a0d62ba9df9d7f` passerade [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/50418438403), [Linuxpaketering](https://github.com/Northsw-spec/Sim/actions/runs/50418438378) och [pinned OMNeT++/INET](https://github.com/Northsw-spec/Sim/actions/runs/50418438391). Den native BGP-grinden ingick i den godkända native-körningen och verifierade OPEN/UPDATE, ICMP före/under/efter peer-länkbortfall, route install/withdraw/reinstall och oberoende replay av INET:s hashbundna routingtabell. En efterföljande källändring i samma PR avvisar lika `connectRetryTime`-värden och har en riktad negativ regression. Det nya exact-head-utfallet ska läsas från [PR #6 live-checkar](https://github.com/Northsw-spec/Sim/pull/6/checks). Tidigare PASS flyttas inte till en ny SHA.

Adaptern stöder endast två direktanslutna eBGPv4-routrar på Ethernet-/30 och ett explicit anslutet IPv4-prefix per router. I INET 4.7.0 måste typat `routerId` matcha lokal peer-interfaceadress eftersom IPv4 BGP Identifier skapas från TCP-sessionens lokala adress. Peer-fakta måste ha olika `connectRetryTime`, vilket undviker samtidiga aktiva återförsök som INET 4.7.0 inte löser. iBGP, policyfilter, multipath, redistribution, alternativ failoverväg, IPv6/MP-BGP och generell BGP/RFC-konformitet ingår inte. Vid den eBGP-checkpointen förblev P1 aktiv, P3 var inte formellt startad och PR:n var Draft utan mergegodkännande.

Vid DNS-checkpointen `173399b5f8180d6ea9fbd9334d3d119021bca356` var täckningen 32 faktatyper, 20 native-sviter och 117 namngivna fall. eBGPv4 lade till en typ, en svit och ett fall, vilket gav 33/21/118 vid den checkpointen. RIPv2 lade till två faktatyper, en svit och två fall. OSPFv3 @1 lade senare till två faktatyper, en svit och två fall och dess obligatoriska nativegrind passerade på `98b3715fb492e1d821c255b5c7bcf21248a9c547`. Den begränsade NAT @1-profilen lade sedan till en faktatyp, en svit och två fall, vilket gav 38/24/124 vid den checkpointen. Dessa siffror är historiska och har ersatts av aktuella 47/29/137 ovan. Den redundanta äldre 11-fallsmatrisen är borttagen. Inga Soak-profiler eller Soak-grindar är aktiva.

Utbyggnadsgränsen har ett syntetiskt källschema och adapterprov i
`tests/test_semantic_layer_architecture.py`. Provet omfattar
källvalidering, oberoende effektkontroll och avvisning av saknat schema
eller adapter. Det syntetiska provet bevisar inte IPv6/NDP. IPv6:s avgränsade direkta Ethernet-/64-profil har en separat native-grind i PR #6. Nya resultat gäller endast den SHA som faktiskt testats. Införandekontraktet finns i MASTERPROMPT.md §4.3.

## Fasordning

| Fas | Status | Omfattning |
|---|---|---|
| `P0-CI-GOVERNANCE` | **DONE** | Historiskt verifierad CI och main-skydd |
| `P1-INTEGRATED-ACCEPTANCE` | **IN_PROGRESS** | Integrerad v3-produkt, arkitektur och verifiering |
| P2-IPV6-NDP | IN_PROGRESS | Ethernet-/64, statiska IPv6-rutter, ICMPv6 Echo, NDP, avgränsad RA/SLAAC och DHCPv6 DNS-information samt IA_NA med förnyelse och rebind |
| P3-PROTOCOL-BREADTH | NOT_STARTED | Prioriterade ytterligare protokoll |
| P4-SCALE-RELEASE | NOT_STARTED | Avgränsade skalnings-, säkerhets- och leveransprov |

P3-statusen anger formell fasordning, inte frånvaro av adapterkod. Protokolladaptrar som införts genom uttryckliga P1/P2-beslut stannar i dessa faser tills en separat P3-övergång beslutas.

## Permanent Git-policy: `main` + högst en tillfällig utvecklingsbranch

**Bindande användarbeslut 2026-12-12.** Denna regel gäller för hela den fortsatta utvecklingen av Sim, oavsett arbetsfas, ny konversation eller AI-agent. **`main` är repositoryts enda permanenta branch.** Under ett aktivt arbete får det finnas **högst en** tillfällig utvecklingsbranch utöver `main`; normalt motsvarar den exakt **en öppen implementations-PR** mot `main` (även Draft räknas). Inga parallella, staplade eller långlivade feature-/release-/sidobrancher utan ett nytt uttryckligt användarbeslut.

**Arbetscykel för varje etapp:**

1. Läs denna status och verifiera GitHub live: `main` HEAD, branchlista, alla öppna PR inklusive Draft, aktuell CI och skyddsregler. Finns redan en aktiv tillfällig branch/PR: fortsätt där för samma uppdrag; skapa inte en till.
2. Efter att föregående PR avslutats och uppdaterad `main` verifierats: skapa **en ny, kortlivad branch från aktuell `main`** för nästa avgränsade uppgift, och öppna **en** Draft-PR mot `main`. Detta arbetsflöde är ett stående användargodkännande för **en** sådan branch i taget; inte för merge eller direkta ändringar på `main`.
3. Utför alla ändringar i den temporära branchen. Verifiera exakt PR-head SHA i relevanta käll-, browser-, Linux- och riktiga OMNeT++/INET-jobb; redovisa även överhoppade/ej exekverade jobb som **ej godkända**. Gör kodgranskning och bevara källbundna råbevis.
4. **Merge kräver varje gång repoägarens uttryckliga godkännande.** Det stående beslutet 2026-12-22 gäller PR:er som uppfyller samtliga tillämpliga grindar. Ingen direktpush till `main`, force-push, skyddsregel-bypass eller automatisk merge. `main` ska vara skyddad med PR-/review- och tillämpliga obligatoriska CI-regler; relevanta path-filtrerade jobb får inte felaktigt räknas som godkända om de saknas.
5. Efter godkänd merge: verifiera ny `main` HEAD, relevanta CI-resultat och att PR:ns ändringar verkligen finns i `main`. **Radera därefter den tillfälliga remote-branchen** och rensa eventuella lokala kopior när inga omrgade ändringar/andra beroenden finns. Bevara PR, commit-historik, råbevis och spårbara statuslänkar. Vid osäkerhet eller ändringar som saknas i `main`: radera inte.
6. Återgå till **endast `main`** mellan etapperna. Uppdatera fas och nästa enda uppgift i denna fil; starta först därefter nästa tillfälliga branch/PR. Slutläget med endast `main` upprepas så många gånger som behövs för att färdigutveckla appen.

**Tillämpning i P1:** PR #9–#13 är mergade och deras tillfälliga brancher har raderats. Efter PR #13 passerade Static- och Linux-kontrollerna på `main@49635e914ab7477967d05448f12ce458c8c6e489`; native-grinden är dokumenterad ovan som misslyckad före motorproven. Endast `main` återstod innan PR #14:s enda tillfälliga branch skapades.

## P0 – avslutad CI-reparation och leveransstyrning (DONE)

**Slutbeslut 2026-12-12:** P0:s sex definierade exitvillkor har verifierats. PR #4 mergades med användarens uttryckliga godkännande genom squash-commit `a52bed225581fbc9bc2712317bcf1b1961e5aba5`. PR #4:s sista verifierade HEAD var `897b1d60ab1cdd6d9304490e143a8edb4c9661f4`. Dessa SHA:er är olika; efter merge kördes samtliga tre relevanta workflowfamiljer igen på exakt `main`-SHA:n.

**Verkliga post-merge-kontroller på `main`:**

| Grind | Resultat på `a52bed225581fbc9bc2712317bcf1b1961e5aba5` | Länk |
|---|---|---|
| Static CI, Python-kontrakt och riktig browser-smoke | **PASS** (båda jobben exekverade och godkända) | [Run 48992124746](https://github.com/Northsw-spec/Sim/actions/runs/48992124746) |
| Körbar Linux-app och paketering | **PASS** (verkligt jobb exekverat) | [Run 48992124696](https://github.com/Northsw-spec/Sim/actions/runs/48992124696) |
| Pinned OMNeT++ 6.4.0 / INET 4.7.0 | **PASS** (verkligt motorjobb exekverat) | [Run 48992124758](https://github.com/Northsw-spec/Sim/actions/runs/48992124758) |
| Motorbevis bevarade | **JA**; `v3-pinned-raw-evidence-48992124758`, ca 21,8 MB; uppgiven expiration 2027-01-11 UTC | [Artifacts – run 48992124758](https://github.com/Northsw-spec/Sim/actions/runs/48992124758) |

**Main-skydd:** [GitHub ruleset 29378914](https://github.com/Northsw-spec/Sim/rules/29378914), namn `main`, `enforcement: active`, inkluderar default-branch och ingen bypass. Reglerna blockerar radering och icke-fast-forward, kräver Pull Request, tillåter linjär historik och obligatoriska två Static CI-kontexter:
- `Python contracts and static checks (no engine claimed)`
- `Real supported browser UI smoke (engine unavailable on purpose)`

Antalet obligatoriska godkännande-reviews är **0** (ägaren kan använda samma enda-PR-flöde). Path-filtrerade Linux-/native-jobb är **inte alltid obligatoriska statuskontexter i ruleset** men måste utföras och passera för tillämpliga produkt-/motorändringar enligt styrdokumenten. Ett saknat, överhoppat eller rött relevant jobb är aldrig ett leveransbevis.

**Historisk branch-städning:** Efter PR #4 återstod enbart `main`. PR #5 använde `docs/p0-closeout-phase-sync` för statussynkronisering. Den branchen raderades efter merge.

**Evidensgräns:** Historisk PR #3 native-acceptans omfattade 97 fall: 90 beteendeassertade och 7 `ENGINE_TESTED` konstruktion-only. Den nya EthernetHub-utökningen har två ytterligare native-beteendefall men bevisar inte allmän medie- eller vendor-fidelitet. En grön post-merge-matris betyder inte att ej testade protokoll eller leverantörsbeteenden fungerar. Produkten är fortfarande inte fullständig; säkerhets- och omfattningsgrindar består. **Kommersiellt bruk är uttryckligen utanför produktens mål.**

**Historisk övergång till P1.** PR #5 mergades och dess tillfälliga branch raderades. PR #6 var därefter P1:s utvecklingsspår och är nu mergad. P1 förblir IN_PROGRESS; den aktuella uppgiften och fasgrindarna finns ovan.
