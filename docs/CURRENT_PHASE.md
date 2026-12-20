# Sim – aktuell fas

**Senast avslutade fas:** `P0-CI-GOVERNANCE` — **DONE**
**Aktiv produktfas** `P1-INTEGRATED-ACCEPTANCE` — **IN_PROGRESS**

## P1 – integrerad acceptans

## Pågående arbete i PR #7

Den gemensamma faktavalideraren hanterar nu deklarativa stränggränser, ASCII och utskrivbara ASCII-tecken. SNMP-systemnamn och syslogtext avvisas vid validering om de bryter mot protokollens gränser, innan kompilering startar.

SNMPv2c @1 införs som en avgränsad GET-profil över IPv4/UDP på en direkt Ethernet-länk. Native-grinden kräver sysName.0 och ett okänt OID med noSuchObject. Oberoende replay kontrollerar BER, ändpunkter och svar. Skrivning, traps, bulk och SNMPv3 ingår inte. Se [live-checkarna](https://github.com/Northsw-spec/Sim/pull/7/checks). P1 förblir IN_PROGRESS och PR:n är Draft.

Syslog @1 införs som en avgränsad RFC 5424-profil över IPv4/UDP på en direkt Ethernet-länk. Native-grinden kräver leverans och en kontroll där mottagarens allvarlighetsfilter stoppar meddelandet. Oberoende replay kontrollerar header, nyttolast, ändpunkter och tid. TCP, TLS och beständig lagring ingår inte. Status för aktuell revision framgår av [live-checkarna](https://github.com/Northsw-spec/Sim/pull/7/checks). P1 förblir IN_PROGRESS och PR:n är Draft.

NTPv4 @2 införs som avgränsad IPv4/UDP-unicast över en direkt Ethernet-länk. Native-grinden kräver två klockoffsetfall och en tyst server som kausal kontroll. Oberoende replay kontrollerar paket, ursprungstidsstämpel och fyratidsstämpelberäkning. Klockdisciplin, autentisering och multicast ingår inte. Se [live-checkarna](https://github.com/Northsw-spec/Sim/pull/7/checks) för exakt HEAD.

TFTP @1 införs som en avgränsad IPv4/UDP-profil för läsning i octet-läge på en direkt Ethernet-länk. Native-grinden kräver ett litet svar, ett 512-byte-fall med avslutande tomt datablock och en kontroll för saknad fil. Oberoende replay kontrollerar RRQ, DATA, ACK, ERROR och transferidentifierare. Skrivning, optionsförhandling och återhämtning vid paketförlust ingår inte. Resultat gäller endast exakt HEAD i [live-checkarna](https://github.com/Northsw-spec/Sim/pull/7/checks). P1 förblir IN_PROGRESS och PR:n är Draft.

PR #7 är öppen som Draft på `fix/main-release-artifact-layout`. Produktkod `9b338b5c816a3fd7d8d254c13a9ef34803533087` och dokumentrevision `02ef899fc39aa053bceeee8687cee9474eebbac9` passerade de tre obligatoriska arbetsflödena. NAT:s två fall och OSPFv3 verifierades i den pinnade native-körningen. Se [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/50528448031), [Linux](https://github.com/Northsw-spec/Sim/actions/runs/50528448028) och [native](https://github.com/Northsw-spec/Sim/actions/runs/50528448040).

Nästa avgränsade profil är IPv4 UDP egress ACL @1. Den använder INET 4.7.0:s utgående IPsec-policyhook för en discard-regel med bypass som standard. Tre native-fall och oberoende PCAP-replay krävs. Implementeringens status är **PARTIAL** tills aktuell SHA har passerat native-grinden. Kraven är nu 39 faktatyper, 25 sviter och 127 fall. Kontrollera [live-checkarna](https://github.com/Northsw-spec/Sim/pull/7/checks). P1 förblir IN_PROGRESS och P3 NOT_STARTED. Ingen merge eller fasövergång är godkänd.

## Historisk NAT-status 2026-12-19

Basen är `main@ba3560b40fe81958831dad29b1c3b9c134641ba5`. PR #6 squash-mergades till denna SHA efter godkända exact-head-kontroller. P1 är fortfarande `IN_PROGRESS`, P3 är `NOT_STARTED`, och ruleset 29378914 är oförändrat.

På produktkod-HEAD `9b338b5c816a3fd7b8d254c13a9ef34803533087` passerade de tre obligatoriska PR-arbetsflödena:

- [Static CI 50526550817](https://github.com/Northsw-spec/Sim/actions/runs/50526550817) — **PASS**, inklusive källtester och browser smoke.
- [Linuxpaketering 50526550825](https://github.com/Northsw-spec/Sim/actions/runs/50526550825) — **PASS**, inklusive start av den extraherade appen, verklig motorverifiering och Chromium-prov.
- [Pinned OMNeT++/INET 50526550805](https://github.com/Northsw-spec/Sim/actions/runs/50526550805) — **PASS**. Den avgränsade NAT @1-sviten passerade både positivt statiskt UDP-map-fall och matchat fall utan NAT-fakta, med oberoende PCAP-replay. OSPFv3:s två avgränsade fall passerade också. NAT-profilen gäller en statisk adressmappning för UDP-trafik på alla portar och styrker inte TCP, stateful NAT, PAT, ACL, flera maps eller generell RFC-konformitet. Native-körningens råbevis finns i [artefakt 17325218622](https://github.com/Northsw-spec/Sim/actions/runs/50526550805/artifacts/17325218622).

PR #7 förblir öppen som Draft på `fix/main-release-artifact-layout`, mot samma `main`-bas. Den omfattar rättningen av releasearkivens layout, den avgränsade OSPFv3 @1-profilen och statisk IPv4 UDP-adressöversättning @1. Linuxarkivet för produktkod-HEAD finns i [artefakt 17325716015](https://github.com/Northsw-spec/Sim/actions/runs/50526550825/artifacts/17325716015), 241 818 778 byte, tillgängligt till 2027-01-18. Main-only-attesteringen var **SKIPPED** på PR-event och räknas inte som PASS. Denna dokumentuppdatering ändrar inte produktkod; kontrollera [PR #7:s live-checkar](https://github.com/Northsw-spec/Sim/pull/7/checks) för kontroller på aktuell exakt HEAD. Adapterregistrering eller lokala källtester räknas inte som native-stöd. Ingen merge eller fasövergång är godkänd.

De första OSPFv3-körningarna hade två fel som nu är historik. Först var simuleringstiden kortare än INET:s broadcast-DR-väntan med standardtimers, vilket gav noll ICMP-svar. Efter att Hello/Dead-intervallen blev typade fakta och testtiden anpassades nådde proven replaygrinden. Den krävde sedan felaktigt exakt ett Hello-paket. Verifieraren accepterar nu upprepade konsekventa Hello-paket och kontrollerar alla fångade Hello-paket mot typade timer- och prioritetsfakta. Det slutliga OSPFv3-resultatet finns i arbetsflödet för exakt SHA ovan.

## Historisk status före PR #6-merge 2026-12-19

Vid statuskontrollen före merge var `main` på `15f470e85670546fb59a8fb57d0e173a073410f1`. P1 IN_PROGRESS och Draft [PR #6](https://github.com/Northsw-spec/Sim/pull/6) på `feature/p1-integrated-acceptance` var då det enda aktiva utvecklingsspåret. Den bas-SHA:n blev parent till mergecommitten ovan och beskriver inte aktuell `main`. PR #6:s [historiska checkar](https://github.com/Northsw-spec/Sim/pull/6/checks) gäller endast respektive PR-head. Merge genomfördes senare efter ägarens villkorade beslut och godkända exact-head-kontroller.

## Historisk exact-head-verifiering av RIPv2 före PR #6-merge 2026-12-19

PR #6 stod öppen som Draft på produktkod-HEAD `ccc49c0fba1770cef26ddc0035c91cc169865e3a`. På exakt den SHA passerade de tre obligatoriska PR-workflowfamiljerna: [Static CI 50481787675](https://github.com/Northsw-spec/Sim/actions/runs/50481787675), [Linuxpaketering 50481787628](https://github.com/Northsw-spec/Sim/actions/runs/50481787628) och [pinned OMNeT++/INET 50481787623](https://github.com/Northsw-spec/Sim/actions/runs/50481787623). Main-only-attesteringen var korrekt `SKIPPED` på PR-eventet och räknas inte som PASS.

RIPv2-adaptern är begränsad till två direktanslutna routrar, explicita interface-policyer och varsin StandardHost. Positivt fall skickade och tog emot 6 ICMP-paket; före pingstart fanns `192.168.2.0/24` via `192.168.60.2` på `eth1`. I den kausala NoRIP-kontrollen skickades 6 och togs emot 0, och rutten saknades. Oberoende replay verifierade båda originalkörningarna. Den råa artefakten är [17307128534](https://github.com/Northsw-spec/Sim/actions/runs/50481787623/artifacts/17307128534), SHA-256 `2d990f4288d63470545205824adaa309c677fcf2c8ddfe0bcd432ac29e6a347f`.

Efter RIPv2-checkpointen i PR #6 omfattade kontraktet 35 faktatyper, 22 sviter och 120 fall. OSPFv3 @1 lade därefter till två faktatyper, en svit och två fall. PR #7:s exakt verifierade OSPFv3-HEAD `98b3715fb492e1d821c255b5c7bcf21248a9c547` passerade samtliga tre obligatoriska arbetsflöden. Den efterföljande NAT @1-profilen lägger till en faktatyp, en svit och två obligatoriska fall. Manifestet anger därför 38 faktatyper, 24 sviter och 124 fall. Täckningssiffrorna är krav, inte ett påstående om beteende utanför de respektive nativebevisen. P3 är fortsatt formellt `NOT_STARTED`: RIPv2 och andra adapterarbeten har införts inom avgränsade P1/P2-uppgifter och fasstatus ändras inte automatiskt.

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

Vid DNS-checkpointen `173399b5f8180d6ea9fbd9334d3d119021bca356` var täckningen 32 faktatyper, 20 native-sviter och 117 namngivna fall. eBGPv4 lade till en typ, en svit och ett fall, vilket gav 33/21/118 vid den checkpointen. RIPv2 lade till två faktatyper, en svit och två fall. OSPFv3 @1 lade senare till två faktatyper, en svit och två fall och dess obligatoriska nativegrind passerade på `98b3715fb492e1d821c255b5c7bcf21248a9c547`. Den begränsade NAT @1-profilen lägger till en ytterligare faktatyp, en svit och två fall. Aktuellt krav är därför 38 faktatyper, 24 sviter och 124 fall. Senare NAT-resultat ska läsas från exact-head-kontrollerna på PR #7. Den redundanta äldre 11-fallsmatrisen är borttagen. Inga Soak-profiler eller Soak-grindar är aktiva.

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
