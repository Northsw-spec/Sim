# Sim – aktuell fas

**Senast avslutade fas:** `P0-CI-GOVERNANCE` — **DONE**
**Aktiv produktfas** `P1-INTEGRATED-ACCEPTANCE` — **IN_PROGRESS**

## P1 – integrerad acceptans

## Aktuell status 2026-12-19

Basen är `main@ba3560b40fe81958831dad29b1c3b9c134641ba5`. PR #6 squash-mergades till `main` med denna SHA efter godkända exact-head-kontroller. Funktionsgrenen raderades. Vid live-kontrollen efter raderingen, före uppföljningen, fanns endast den skyddade `main`-branchen och inga öppna PR:er. P1 är fortfarande `IN_PROGRESS`, P3 är `NOT_STARTED`, och ruleset 29378914 är oförändrat.

Post-merge-kontroller genomfördes på exakt `main@ba3560b40fe81958831dad29b1c3b9c134641ba5`.

- [Static CI 50487470858](https://github.com/Northsw-spec/Sim/actions/runs/50487470858) — **PASS**.
- [Pinned OMNeT++/INET 50487470813](https://github.com/Northsw-spec/Sim/actions/runs/50487470813) — **PASS**.
- [Linuxpaketering 50487470819](https://github.com/Northsw-spec/Sim/actions/runs/50487470819) — arbetsflödet **FAIL**. Appbygget och paketeringsjobbet `155782551899` **PASS**. Main-only-jobbet `155783922794` **FAIL** i digest-verifieringen. Sigstore-attesteringen kördes inte.

Rotorsaken var kataloglayouten vid nedladdning. Den pinnade `actions/download-artifact` v4.3.0 placerade en artefakt vald via ID i en artefaktnamngiven undermapp, medan verifieringen läste direkt från `$RUNNER_TEMP/dist`. PR #7 anger `merge-multiple: true` och behåller filnamns-, antal- och SHA-256-kontrollerna. Rättningen behöver fortfarande verifieras i ett main-only-pushjobb. Se även [actions/download-artifact v5 release notes](https://github.com/actions/download-artifact/releases/tag/v5.0.0), som beskriver ändringen av sökvägsbeteende och den tidigare v4-layouten.

[PR #7](https://github.com/Northsw-spec/Sim/pull/7) är fortsatt öppen som Draft på `fix/main-release-artifact-layout`, baserad på denna `main`. Den innehåller en releaseattesteringsrättning och en avgränsad OSPFv3 @1-adapter.

På exakt HEAD `08ec30b094c13fb0b5a7227557c399a3e12856ef` passerade [Linuxpaketeringen 50507782623](https://github.com/Northsw-spec/Sim/actions/runs/50507782623). Källkontrollerna i Static CI passerade, men dess slutgrind [50507782542](https://github.com/Northsw-spec/Sim/actions/runs/50507782542) föll när den väntade på det felande [native-jobbet 50507782562](https://github.com/Northsw-spec/Sim/actions/runs/50507782562). Main-only-attesteringen körs inte på PR-event.

Den första native-körningen startade motorn men misslyckades med 0 ping-svar och 100 % förlust i det positiva fallet. Hashbundna rå-PCAP-filer visar att pinned INET sände Hello med 10 sekunders Hello Interval och 40 sekunders Dead Interval. Broadcast-DR-valet väntar dead interval, medan profilen avslutades efter 24 sekunder och skickade prober mellan 14 och 20 sekunder. Detta var ett verkligt nativebeteendefel i provets tidsmodell.

Den aktuella ändringen gör Hello- och Dead Interval till explicita interfacefakta, kräver matchande värden på transitlänkens båda routrar, använder 1/4 sekunder i det avgränsade native-fixturet och verifierar annonserade timers mot fångade Hello-paket. Fortsatt replaygranskning fann även att paketidentitet och hopgränser inte räckte för att binda framåtvägens observationer i tidsordning. Replayen kräver nu en sammanhängande, tidsordnad begäran och svar över båda routrarna. 58 berörda källtester passerar lokalt. Exact-head-verifiering återstår, och tidigare kontroller på timerrevisionen får inte räknas som verifiering av den nya replayrättningen. Ingen merge av PR #7 eller fasövergång är godkänd.

## Historisk status före PR #6-merge 2026-12-19

Vid statuskontrollen före merge var `main` på `15f470e85670546fb59a8fb57d0e173a073410f1`. P1 IN_PROGRESS och Draft [PR #6](https://github.com/Northsw-spec/Sim/pull/6) på `feature/p1-integrated-acceptance` var då det enda aktiva utvecklingsspåret. Den bas-SHA:n blev parent till mergecommitten ovan och beskriver inte aktuell `main`. PR #6:s [historiska checkar](https://github.com/Northsw-spec/Sim/pull/6/checks) gäller endast respektive PR-head. Merge genomfördes senare efter ägarens villkorade beslut och godkända exact-head-kontroller.

## Historisk exact-head-verifiering av RIPv2 före PR #6-merge 2026-12-19

PR #6 stod öppen som Draft på produktkod-HEAD `ccc49c0fba1770cef26ddc0035c91cc169865e3a`. På exakt den SHA passerade de tre obligatoriska PR-workflowfamiljerna: [Static CI 50481787675](https://github.com/Northsw-spec/Sim/actions/runs/50481787675), [Linuxpaketering 50481787628](https://github.com/Northsw-spec/Sim/actions/runs/50481787628) och [pinned OMNeT++/INET 50481787623](https://github.com/Northsw-spec/Sim/actions/runs/50481787623). Main-only-attesteringen var korrekt `SKIPPED` på PR-eventet och räknas inte som PASS.

RIPv2-adaptern är begränsad till två direktanslutna routrar, explicita interface-policyer och varsin StandardHost. Positivt fall skickade och tog emot 6 ICMP-paket; före pingstart fanns `192.168.2.0/24` via `192.168.60.2` på `eth1`. I den kausala NoRIP-kontrollen skickades 6 och togs emot 0, och rutten saknades. Oberoende replay verifierade båda originalkörningarna. Den råa artefakten är [17307128534](https://github.com/Northsw-spec/Sim/actions/runs/50481787623/artifacts/17307128534), SHA-256 `2d990f4288d63470545205824adaa309c677fcf2c8ddfe0bcd432ac29e6a347f`.

Coverage-manifestet anger nu 37 exekverbara faktatyper, 23 källägda sviter och 122 obligatoriska nativefall. OSPFv3-svitens två fall är nya releasekrav, och nativebevis på PR #7:s aktuella HEAD återstår. Siffrorna beskriver täckningskontraktet, inte godkänt beteendestöd. P3 är fortsatt formellt `NOT_STARTED`: RIPv2 och andra adapterarbeten har införts inom avgränsade P1/P2-uppgifter och fasstatus ändras inte automatiskt.

Soak- och långvariga viloprofiler är avvecklade. De riktade proven styrker inte långvarig minnes- eller resursstabilitet och visar inte frånvaro av minnesläckor. PR #6 omfattade 340 filer, 278 commits, 32 956 tillägg och 16 121 borttagningar vid mergegranskningen. En granskningskarta har lagts till i PR-beskrivningen för att underlätta navigering. Den ersätter inte rad-för-rad-granskning.

## P2 – avgränsat ägarbeslut 2026-12-18, genomfört inom PR #6

Detta beslut avgränsade IPv6/NDP, RA/SLAAC och DHCPv6-arbetet som genomfördes inom PR #6. Den statiska profilen omfattar direkta Ethernet-/64-länkar, explicita statiska unicast-rutter och ICMPv6 Echo. RA/SLAAC-profilen omfattar en direkt Ethernet-länk mellan Router och StandardHost med ett annonserat /64-prefix. Värden får sin globala adress via INET. Native-grinden kräver observerad RA, global DAD och matchande ekotrafik samt ett negativt prov med avstängd autonom flagga. DHCPv6-profilen omfattar link-local Information-request/Reply med DNS-option och negativ kontroll utan DNS-förfrågan. Den separata IA_NA-profilen omfattar direkt Solicit/Advertise/Request/Reply och INET DAD före T1, med ett negativt prov utan erbjudande. En separat version av IA_NA-profilen omfattar T1-förnyelse, T2-rebind och adressutgång under en avgränsad cykel. Relä, prefixdelegering, återförsök och dynamisk IPv6-routning ingick inte i dessa P2-profiler. Den separata OSPFv3-profilen som nu utvecklas inom PR #7 har eget kontrakt och väntar på nativebevis. Vid beslutet 2026-12-18 var P1 IN_PROGRESS och merge ännu inte godkänd. Ägarens senare villkorade beslut och merge redovisas i aktuell status ovan.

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

Vid DNS-checkpointen `173399b5f8180d6ea9fbd9334d3d119021bca356` var täckningen 32 faktatyper, 20 native-sviter och 117 namngivna fall. eBGPv4 lade till en typ, en svit och ett fall, vilket gav 33/21/118 vid den checkpointen. RIPv2 har därefter lagt till två faktatyper, en svit och två fall. Efter RIPv2-checkpointen har OSPFv3 @1 lagt till två faktatyper, en svit och två fall. Det aktuella coverage-kontraktet är därför 37 faktatyper, 23 sviter och 122 fall enligt manifestet. OSPFv3-resultat kräver native-verifiering på ny exact HEAD; registrering och lokala tester räknas inte som sådan verifiering. Den redundanta äldre 11-fallsmatrisen är borttagen. Inga Soak-profiler eller Soak-grindar är aktiva.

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
4. **Merge kräver varje gång repoägarens uttryckliga godkännande.** Ingen direktpush till `main`, force-push, skyddsregel-bypass eller automatisk merge. `main` ska vara skyddad med PR-/review- och tillämpliga obligatoriska CI-regler; relevanta path-filtrerade jobb får inte felaktigt räknas som godkända om de saknas.
5. Efter godkänd merge: verifiera ny `main` HEAD, relevanta CI-resultat och att PR:ns ändringar verkligen finns i `main`. **Radera därefter den tillfälliga remote-branchen** och rensa eventuella lokala kopior när inga omrgade ändringar/andra beroenden finns. Bevara PR, commit-historik, råbevis och spårbara statuslänkar. Vid osäkerhet eller ändringar som saknas i `main`: radera inte.
6. Återgå till **endast `main`** mellan etapperna. Uppdatera fas och nästa enda uppgift i denna fil; starta först därefter nästa tillfälliga branch/PR. Slutläget med endast `main` upprepas så många gånger som behövs för att färdigutveckla appen.

**Tillämpning i P1:** PR #5 och PR #6 är mergade och deras tillfälliga brancher är borttagna. Efter PR #6-merge verifierades endast `main` och inga öppna PR:er. Den aktuella uppföljningen av attestfelet följer samma en-branch-policy.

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
