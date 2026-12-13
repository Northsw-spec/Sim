# Sim – CURRENT PHASE / auktoritativt arbetsläge

- **Uppdaterad** 2026-12-13
- **Gäller** `Northsw-spec/Sim`
- **Senast verifierade integrerade baslinje** `main` @ `15f470e85670546fb59a8fb57d0e173a073410f1`, squash-merge av [PR #5](https://github.com/Northsw-spec/Sim/pull/5). Den tidigare tillfälliga branchen är borttagen.
- **Senast avslutade fas:** `P0-CI-GOVERNANCE` — **DONE**.
- **Aktiv produktfas** `P1-INTEGRATED-ACCEPTANCE` — **IN_PROGRESS**.
- **Aktiv PR** [Draft #6](https://github.com/Northsw-spec/Sim/pull/6), `feature/p1-integrated-acceptance` → `main`.
- **Beslutat användningsomfång 2026-12-13** **gratis och icke-kommersiell Sim**. Kommersiell licens, kommersiell distribution och yrkesmässig användning är utanför utvecklingsplanen och **inte P1-blockerare**. Befintliga OMNeT++/INET-licensnotiser, motsvarande källkod och relevanta villkor vid eventuell spridning ska alltjämt respekteras; avgränsningen är inget undantag från villkoren.
- **Aktuell HEAD och CI** GitHub visar exakt HEAD i [commitlistan](https://github.com/Northsw-spec/Sim/pull/6/commits) och grindarnas resultat i [Checks](https://github.com/Northsw-spec/Sim/pull/6/checks). Resultat från den integrerade baslinjen tillhör basens SHA.
- **Basens CI** [Static CI](https://github.com/Northsw-spec/Sim/actions/runs/49019636790), [Linux-bygge](https://github.com/Northsw-spec/Sim/actions/runs/49019636546) och [pinned OMNeT++/INET](https://github.com/Northsw-spec/Sim/actions/runs/49019637065) exekverade och passerade på bas-SHA:n.
- **Öppna grindar** P1:s appomfattande arkitektur- och livscykelacceptans enligt masterprompt §6/§6.1. CSV/XLSX/ODS-import, v1/v2-migrering, Save/Open, korrupt-/lagringsfel, samtidiga körningar och replay har sammanhängande paketerade browserfall. En bounded native soak finns i pinned CI; soakens historiska lokala körning är på en äldre commit. Extended A/B/D **PASS** på `827d7020935bd794549032834a292bc0ba938540` ([körning](https://github.com/Northsw-spec/Sim/actions/runs/49138879814), [rådata](https://github.com/Northsw-spec/Sim/actions/runs/49138879814/artifacts/16688437412)). A körde 120 batch, 60 live och 30 par. B raderade 30 av 30 efter replay. D upprepade CI-profilen i ny process. RSS ökade i A från 37,15 till 169,83 MiB och i B från 36,59 till 65,15 MiB trots tom historik. Ingen bevisad läcka eller långtidsplatå. Resultaten gäller enbart angiven revision. OSPF-grinden omfattar den korrigerade tvåsidiga point-to-point Ethernet-profilen och upprepade verkliga länkned-/uppcykler; upstreamhash och ostödda profiler förblir blockerade. Same-state carrier-dubbelnotifiering saknar direkt runtime-injektionsväg och redovisas som partiell.
- **Senast fullt verifierade produktkod-head före omfattningsbeslutet** `500302a9f58ec335a76882e976df3636bb6a5e8a`: [Static CI 49040654866](https://github.com/Northsw-spec/Sim/actions/runs/49040654866) **PASS** (1 172 Python-tester och Chromium), [Linux-bygge 49040654832](https://github.com/Northsw-spec/Sim/actions/runs/49040654832) **PASS** med paketerat Chromium/native och [pinned OMNeT++/INET 49040654765](https://github.com/Northsw-spec/Sim/actions/runs/49040654765) **PASS**. Basens 97 obligatoriska nativefall förblir 90 beteendeassertade + 7 konstruktionstestade; två särskilda beteendeassertade EthernetHub-positiv/negativfall tillkom utanför basens 97. [Råbevis](https://github.com/Northsw-spec/Sim/actions/runs/49040654765/artifacts/16645476231) 30 879 718 byte, retention 2027-01-11 UTC. Senare enbart dokumentära commitar på PR-head är inte nya motorbevis och ska inte redovisas som sådana.
- **Kod- och teststatus** 1 172 source-only Python-regressioner och Chromium-smoke passerade på `500302a9`; samma produktträd passerade Linux-bygge och riktig motor. Ett nytt källgranskat EthernetHub-`ethg[]`-portkontrakt och två verkliga positiva/negativa nativefall är verifierade utan en mediefamiljswitch i centralkompilatorn. Bevisen gäller exakt testad produktkod-head.
- **Liveinspektion** På `87f1808a302bac40b965d6d3ebfe6e38dcc73b08` passerade lokal HTTP-inspektion av PPP/Ethernet, statisk IPv4-routing, kabelbrott vid 0,5 s och paketerad Chromium 156 med replay. Se [kontrakt och gränser](P1_INTEGRATED_ACCEPTANCE.md#interaktiv-motorstyrning). Slutlig HEAD kräver egna CI-resultat.
- **Soak-underlag** Den historiska lokala körningen på `ca518fcd8a652e94e998b02fc482a98d8b0d8d04` innehöll 30 batchruns, 15 live-sessioner, 10 samtidighetsgrupper/20 samtidiga runs, 300 simulerade sekunder, 76 unika run-ID:n och 45 replay-verifierade lyckade runs; 214 resursprov under 276,307 s. RSS ökade ca 24,0 MB och peakade på 53,5 MB; detta bevisar inte en minnesplatå. Den rapporten hör till sin egen commit och ersätter inte extended-evidens på aktuell PR-head. Se [native soak-protokollet](../tests/NATIVE_SOAK.md) samt PR #6 för aktuell commitbunden rårapport och CI-status.
- **§6.1 – gränssnittsblockeraren tekniskt åtgärdad** på `6407f9499f5282acd132406da5ab9ac05f0f5189`. [Static och browser](https://github.com/Northsw-spec/Sim/actions/runs/49156938275), [Linux, Chromium och replay](https://github.com/Northsw-spec/Sim/actions/runs/49156938305) samt [pinnad native och bounded soak](https://github.com/Northsw-spec/Sim/actions/runs/49156938292) PASS. [Native-råbevis](https://github.com/Northsw-spec/Sim/actions/runs/49156938292/artifacts/16695035242). Extended A/B/D kördes endast på tidigare `827d702`. Aktuell slutrevision och dess egna körningar redovisas i [Draft PR #6](https://github.com/Northsw-spec/Sim/pull/6). Hela §6.1 är fortsatt PARTIAL och P1 IN_PROGRESS.
- **Nästa prioritet** Verifiera kvarvarande arkitekturkrav och importens designgrind före ny importbredd. G5-DOC gäller dokumentationsprofilen, G5-SIM endast explicit mappade körbara dokument. Se integrationsrapporten. P1 förblir `IN_PROGRESS` tills ägaren uttryckligen godkänner avslut.

> **Läs detta dokument FÖRST i varje ny konversation eller agentkörning.** Verifiera därefter live-tillstånd i GitHub (standardbranch, HEAD, öppna PR, check runs, branch protection). Detta dokument är en *versionshanterad plan och senast dokumenterad status*, inte en ersättning för API-observationer. Om GitHub avviker: redovisa skillnaden, uppdatera denna fil i den enda aktiva PR:n och låt aldrig en gammal fasrad övertrumfa verkligheten. Planen gäller från 2026-12-12 och ersätter äldre PR #3-instruktioner om fortsatt arbete i den numera raderade branchen. Produkt-/säkerhetskraven i `MASTERPROMPT.md` och `STYRDOKUMENT.md` består.

## Permanent Git-policy: `main` + högst en tillfällig utvecklingsbranch

**Bindande användarbeslut 2026-12-12.** Denna regel gäller för hela den fortsatta utvecklingen av Sim, oavsett arbetsfas, ny konversation eller AI-agent. **`main` är repositoryts enda permanenta branch.** Under ett aktivt arbete får det finnas **högst en** tillfällig utvecklingsbranch utöver `main`; normalt motsvarar den exakt **en öppen implementations-PR** mot `main` (även Draft räknas). Inga parallella, staplade eller långlivade feature-/release-/sidobrancher utan ett nytt uttryckligt användarbeslut.

**Arbetscykel för varje etapp:**

1. Läs denna status och verifiera GitHub live: `main` HEAD, branchlista, alla öppna PR inklusive Draft, aktuell CI och skyddsregler. Finns redan en aktiv tillfällig branch/PR: fortsätt där för samma uppdrag; skapa inte en till.
2. Efter att föregående PR avslutats och uppdaterad `main` verifierats: skapa **en ny, kortlivad branch från aktuell `main`** för nästa avgränsade uppgift, och öppna **en** Draft-PR mot `main`. Detta arbetsflöde är ett stående användargodkännande för **en** sådan branch i taget; inte för merge eller direkta ändringar på `main`.
3. Utför alla ändringar i den temporära branchen. Verifiera exakt PR-head SHA i relevanta käll-, browser-, Linux- och riktiga OMNeT++/INET-jobb; redovisa även överhoppade/ej exekverade jobb som **ej godkända**. Gör kodgranskning och bevara källbundna råbevis.
4. **Merge kräver varje gång repoägarens uttryckliga godkännande.** Ingen direktpush till `main`, force-push, skyddsregel-bypass eller automatisk merge. `main` ska vara skyddad med PR-/review- och tillämpliga obligatoriska CI-regler; relevanta path-filtrerade jobb får inte felaktigt räknas som godkända om de saknas.
5. Efter godkänd merge: verifiera ny `main` HEAD, relevanta CI-resultat och att PR:ns ändringar verkligen finns i `main`. **Radera därefter den tillfälliga remote-branchen** och rensa eventuella lokala kopior när inga omrgade ändringar/andra beroenden finns. Bevara PR, commit-historik, råbevis och spårbara statuslänkar. Vid osäkerhet eller ändringar som saknas i `main`: radera inte.
6. Återgå till **endast `main`** mellan etapperna. Uppdatera fas och nästa enda uppgift i denna fil; starta först därefter nästa tillfälliga branch/PR. Slutläget med endast `main` upprepas så många gånger som behövs för att färdigutveckla appen.

**Tillämpning vid fasövergången:** PR #4 mergades på `a52bed225581fbc9bc2712317bcf1b1961e5aba5`. Dess tillfälliga branch raderades; GitHub visade därefter endast `main`. PR #5 är ändringsspåret för denna statusövergång och får inte ha en parallell branch. **Om PR #5 fortfarande är öppen:** fortsätt bara där; **om den är mergad:** kontrollera ny `main`-SHA och att tillfällig branch raderats innan en P1-PR öppnas. Denna stående branchpolicy upphäver äldre påståenden om att all framtida utveckling måste ske i den gamla PR #3 eller kräver en permanent extra branch. Den upphäver **inte** förbuden mot gissade nätverksfakta, alternativa simulatorer och falsk native-evidens.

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

**Branch-städning:** Efter PR #4 visade GitHub endast `main`, inga öppna PR och skyddad default-branch. PR #5 använder `docs/p0-closeout-phase-sync` enbart för statussynkronisering. Läs GitHubs aktuella branchlista för att avgöra om denna branch fortfarande finns eller redan har raderats.

**Evidensgräns:** Historisk PR #3 native-acceptans omfattade 97 fall: 90 beteendeassertade och 7 `ENGINE_TESTED` konstruktion-only. Den nya EthernetHub-utökningen har två ytterligare native-beteendefall men bevisar inte allmän medie- eller vendor-fidelitet. En grön post-merge-matris betyder inte att ej testade protokoll eller leverantörsbeteenden fungerar. Produkten är fortfarande inte fullständig; säkerhets- och omfattningsgrindar består. **Kommersiellt bruk är uttryckligen utanför produktens mål.**

**Övergång till P1.** PR #5 är mergad, dess tillfälliga branch är borttagen och PR #6 är det enda aktiva utvecklingsspåret. Protokollutbyggnad väntar på P1:s arkitekturgrind.

## Köordning efter P0

| Fas | Status nu | Syfte | Exit-grind |
|---|---|---|---|
| `P0-CI-GOVERNANCE` | **DONE** | CI, styrdokument och `main`-skydd verifierade på exakt commit | Slutbevis och ruleset redovisade ovan |
| `P1-INTEGRATED-ACCEPTANCE` | **IN_PROGRESS** | Appomfattande verifiering av v3-UI, import/migrering/Save/Open, verkliga OMNeT++/INET-scenarier, evidens, Linux-paketering och negativa säkerhets-/livscykelprov | Alla tillämpliga jobb passerar på exakt slutlig PR-head; A–D och importkedjan har råreplay; adapter-/runtime-begränsningar redovisas; icke-kommersiell scope är fastställd. P1 förblir öppet tills resterande partial/blockers har beslutats och ägaren uttryckligen godkänner exit. |
| `P2-IPV6-NDP` | NOT_STARTED | Första större nya protokollfamiljen IPv6/ICMPv6/NDP genom kanonisk v3 → versionsbundna adaptrar → EngineIR → verklig native-motor | Positiva/negativa native-paket- och tillståndsassertioner, UI/API och oberoende replay; ingen fabricerad paketsemantik |
| `P3-PROTOCOL-BREADTH` | NOT_STARTED | Prioriterad utbyggnad av DNS, NAT/PAT, ACL, DHCP, BGP m.fl. efter en funktion åt gången | Varje kapabilitet källförankrad, testad och dokumenterad; unsupported förblir fail-closed |
| `P4-SCALE-RELEASE` | NOT_STARTED | Skalning, säkerhets-/försörjningskedjegranskning och robust gratis icke-kommersiell leverans | Verkliga mätningar, hotmodell, binärproveniens och tillämpliga komponentvillkor; **ingen kommersiell release ingår i planen** |

P1:s fulla arkitektur- och produktgrind kan blockera P2; prioritering är inte förhandsgodkännande av arkitektur eller protokollstöd. Importens befintliga faser A/B/C och G0–G6 i masterprompten är **separata produkt-/kvalitetsgrindar**, inte ersättare för dessa arbetsfaser. Dokumenterade krav på ingen gissning, produkt-only och en riktig OMNeT++/INET-motor gäller alltid.

## Statusprotokoll för nästa konversation

1. Läs `docs/CURRENT_PHASE.md`, `MASTERPROMPT.md`, `STYRDOKUMENT.md`, relevanta tekniska statusrapporter och aktuell PR-beskrivning; läs inte gamla PR-fastexter som ny auktoritet.
2. Verifiera live `main`-SHA, brancher, ALLA öppna PR (inklusive Draft), workflow-triggerdefinitioner, CI-utfall på *exakt* head SHA, testjobbs faktiska exekvering, råbevis och branchskydd.
3. Redovisa `ACTIVE_PHASE`, `STATUS`, `CURRENT_PR`, `BASE_SHA`, `TESTED_HEAD_SHA`, `BLOCKERS`, `NEXT_ACTION` i den aktuella PR:n och uppdatera detta dokument när något faktiskt ändras.
4. Vid varje fasbyte: uppdatera denna fil **i samma PR som flyttar fasen**, sätt föregående fas till DONE först efter exit-grind, dokumentera länkar till verkliga körningar/commit, nästa ägare och beslut. Saknas verifiering: `IN_PROGRESS` eller `BLOCKED`, aldrig påhittad DONE.
5. En aktiv implementations-PR åt gången. Merga inte utan uttryckligt användargodkännande. Skapa nästa PR först efter att föregående avslutats och uppdaterad `main` verifierats. Ingen ny funktion i ett endast CI-/styrnings-PR.
