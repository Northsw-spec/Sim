# Sim – CURRENT PHASE / auktoritativt arbetsläge

**Uppdaterad:** 2026-12-12  
**Gäller:** `Northsw-spec/Sim`  
**Senast verifierade integrerade baslinje:** `main` @ `538753d56858ea62556aaa27cf5a20bf63d157f6` (squash-merge av PR #3, 2026-12-12).  
**Föregående utvecklingsspår:** PR #3 mergad; `feature/protocol-neutral-domain-v3` raderad.  
**Aktiv fas:** `P0-CI-GOVERNANCE`  
**Fasstatus:** `IN_PROGRESS` – **inte levererad**.  
**Aktivt implementationsspår:** [PR #4](https://github.com/Northsw-spec/Sim/pull/4) (Draft), `maintenance/post-merge-ci-governance` → `main`.  
**Produktstatus:** Teknisk baslinje integrerad; **inte produktionsklar eller Packet Tracer-ekvivalent**.

> **Läs detta dokument FÖRST i varje ny konversation eller agentkörning.** Verifiera därefter live-tillstånd i GitHub (standardbranch, HEAD, öppna PR, check runs, branch protection). Detta dokument är en *versionshanterad plan och senast dokumenterad status*, inte en ersättning för API-observationer. Om GitHub avviker: redovisa skillnaden, uppdatera denna fil i den enda aktiva PR:n och låt aldrig en gammal fasrad övertrumfa verkligheten. Planen gäller från 2026-12-12 och ersätter äldre PR #3-instruktioner om fortsatt arbete i den numera raderade branchen. Produkt-/säkerhetskraven i `MASTERPROMPT.md` och `STYRDOKUMENT.md` består.

## Permanent Git-policy: `main` + högst en tillfällig utvecklingsbranch

**Bindande användarbeslut 2026-12-12.** Denna regel gäller för hela den fortsatta utvecklingen av Sim, oavsett arbetsfas, ny konversation eller AI-agent. **`main` är repositoryts enda permanenta branch.** Under ett aktivt arbete får det finnas **högst en** tillfällig utvecklingsbranch utöver `main`; normalt motsvarar den exakt **en öppen implementations-PR** mot `main` (även Draft räknas). Inga parallella, staplade eller långlivade feature-/release-/experimentbrancher utan ett nytt uttryckligt användarbeslut.

**Arbetscykel för varje etapp:**

1. Läs denna status och verifiera GitHub live: `main` HEAD, branchlista, alla öppna PR inklusive Draft, aktuell CI och skyddsregler. Finns redan en aktiv tillfällig branch/PR: fortsätt där för samma uppdrag; skapa inte en till.
2. Efter att föregående PR avslutats och uppdaterad `main` verifierats: skapa **en ny, kortlivad branch från aktuell `main`** för nästa avgränsade uppgift, och öppna **en** Draft-PR mot `main`. Detta arbetsflöde är ett stående användargodkännande för **en** sådan branch i taget; inte för merge eller direkta ändringar på `main`.
3. Utför alla ändringar i den temporära branchen. Verifiera exakt PR-head SHA i relevanta käll-, browser-, Linux- och riktiga OMNeT++/INET-jobb; redovisa även överhoppade/ej exekverade jobb som **ej godkända**. Gör kodgranskning och bevara källbundna råbevis.
4. **Merge kräver varje gång repoägarens uttryckliga godkännande.** Ingen direktpush till `main`, force-push, skyddsregel-bypass eller automatisk merge. `main` ska vara skyddad med PR-/review- och tillämpliga obligatoriska CI-regler; relevanta path-filtrerade jobb får inte felaktigt räknas som godkända om de saknas.
5. Efter godkänd merge: verifiera ny `main` HEAD, relevanta CI-resultat och att PR:ns ändringar verkligen finns i `main`. **Radera därefter den tillfälliga remote-branchen** och rensa eventuella lokala kopior när inga omrgade ändringar/andra beroenden finns. Bevara PR, commit-historik, råbevis och spårbara statuslänkar. Vid osäkerhet eller ändringar som saknas i `main`: radera inte.
6. Återgå till **endast `main`** mellan etapperna. Uppdatera fas och nästa enda uppgift i denna fil; starta först därefter nästa tillfälliga branch/PR. Slutläget med endast `main` upprepas så många gånger som behövs för att färdigutveckla appen.

**Aktuell tillämpning:** `main` + `maintenance/post-merge-ci-governance` (PR #4 Draft). Behåll just denna tillfälliga branch tills PR #4 är färdiggranskad, uttryckligen godkänd för merge, mergad och efterverifierad. Skapa ingen parallell branch. Denna stående branchpolicy upphäver äldre påståenden om att all framtida utveckling måste ske i den gamla PR #3 eller kräver en permanent extra branch. Den upphäver **inte** förbuden mot gissade nätverksfakta, alternativa simulatorer och falsk native-evidens.

## Pågående arbete: P0 – CI-reparation och leveransstyrning

**Mål:** Återställa branchoberoende CI efter squash-merge/radering av PR #3-branchen, uppdatera styrdokumentens status och etablera skyddad förändringskontroll för `main`.

**Verifierade baslinjeobservationer 2026-12-12:**
- Efter raderingen är `main` enda tidigare kvarvarande branch. Ny underhållsbranch skapad specifikt för detta uppdrag.
- `main` @ `538753d` och tidigare verifierad PR #3 HEAD `6fe549c57d36e0189aa0d02ba8500a7faa71165d` har identiska Git-träd men **olika commit-SHA** (squash). Ingen av de äldre HEAD-testerna är ett test på den nya `main`-SHA:n.
- Historiska CI-resultat på `6fe549c`: Static CI, Linux-bygge och pinned engine **PASS**; native-acceptansmatris enligt `docs/CAPABILITY_STATUS_2026-12-12.md`: 97 fall, **90 beteendeassertade + 7 `ENGINE_TESTED`**. De 7 är inte beteendebevis.
- Före P0-arbetet pekade tre Actions-workflows på den raderade branchen eller krävde dess namn och `main` saknade branchskydd.

**P0-acceptans (alla måste vara verifierade innan DONE):**
1. Static CI kör vid PR mot `main` och push till `main`; inga villkor refererar till raderad feature-branch.
2. Linux-appbuild och riktig pinned OMNeT++/INET-matris kör på relevanta PR-ändringar mot `main`, med explicit verifierad source-SHA och fulla råbevis; tillämpliga push-körningar på `main` går också att utlösa. Ett hoppat över jobb är **inte PASS**.
3. En regression blockerar framtida workflow-konfigurationer med gamla branchberoenden och kontrollerar att relevanta PR-/push-triggers och SHA-val finns.
4. README, MASTERPROMPT, STYRDOKUMENT och statusrapport länkar hit och behandlar PR #3 som **mergad historik**, inte aktuell draft.
5. Underhålls-PR är granskad, samtliga relevanta workflow-jobb avslutade gröna på korrekt HEAD, råbevis sparade; **ägaren godkänner uttryckligen merge**.
6. Efter godkänd merge kontrolleras `main` på dess faktiska nya SHA genom riktiga CI-körningar (Static, Linux och pinned engine). Branch protection/ruleset för `main` är aktiverat med PR-krav och obligatoriska checks. Om behörighet saknas: **P0 förblir BLOCKED**, inte DONE.

**Beslutsägare:** repoägaren för merge, regler och ändrad prioritet. **Ingen automatisk merge, ingen force-push, inga parallella implementations-PR:er.**

## Köordning efter P0

| Fas | Status nu | Syfte | Exit-grind |
|---|---|---|---|
| `P0-CI-GOVERNANCE` | **IN_PROGRESS** | Reparera CI, styrdokument och `main`-skydd | Alla P0-kriterier ovan uppfyllda |
| `P1-INTEGRATED-ACCEPTANCE` | NOT_STARTED | Appomfattande verifikation av v3-UI, verkliga OMNeT++/INET-scenarier, källbundna observationer, referensscenario-katalog, Linux-installation/paket och valda negativa/skal-/säkerhetsprov | Reproducerbara resultat på exakt HEAD; tydlig matris över VERIFIED/PARTIAL/BLOCKED och åtgärdade kritiska fel |
| `P2-IPV6-NDP` | NOT_STARTED | Första större nya protokollfamiljen IPv6/ICMPv6/NDP genom kanonisk v3 → versionsbundna adaptrar → EngineIR → verklig native-motor | Positiva/negativa native-paket- och tillståndsassertioner, UI/API och oberoende replay; ingen fabricerad paketsemantik |
| `P3-PROTOCOL-BREADTH` | NOT_STARTED | Prioriterad utbyggnad av DNS, NAT/PAT, ACL, DHCP, BGP m.fl. efter en funktion åt gången | Varje kapabilitet källförankrad, testad och dokumenterad; unsupported förblir fail-closed |
| `P4-SCALE-RELEASE` | NOT_STARTED | Skalning, säkerhets-/försörjningskedjegranskning och distribution | Verkliga mätningar, hotmodell, binärproveniens, licensbeslut; **ingen automatisk kommersiell release** |

P1:s fulla arkitektur- och produktgrind kan blockera P2; prioritering är inte förhandsgodkännande av arkitektur eller protokollstöd. Importens befintliga faser A/B/C och G0–G6 i masterprompten är **separata produkt-/kvalitetsgrindar**, inte ersättare för dessa arbetsfaser. Dokumenterade krav på ingen gissning, produkt-only och en riktig OMNeT++/INET-motor gäller alltid.

## Statusprotokoll för nästa konversation

1. Läs `docs/CURRENT_PHASE.md`, `MASTERPROMPT.md`, `STYRDOKUMENT.md`, relevanta tekniska statusrapporter och aktuell PR-beskrivning; läs inte gamla PR-fastexter som ny auktoritet.
2. Verifiera live `main`-SHA, brancher, ALLA öppna PR (inklusive Draft), workflow-triggerdefinitioner, CI-utfall på *exakt* head SHA, testjobbs faktiska exekvering, råbevis och branchskydd.
3. Redovisa `ACTIVE_PHASE`, `STATUS`, `CURRENT_PR`, `BASE_SHA`, `TESTED_HEAD_SHA`, `BLOCKERS`, `NEXT_ACTION` i den aktuella PR:n och uppdatera detta dokument när något faktiskt ändras.
4. Vid varje fasbyte: uppdatera denna fil **i samma PR som flyttar fasen**, sätt föregående fas till DONE först efter exit-grind, dokumentera länkar till verkliga körningar/commit, nästa ägare och beslut. Saknas verifiering: `IN_PROGRESS` eller `BLOCKED`, aldrig påhittad DONE.
5. En aktiv implementations-PR åt gången. Merga inte utan uttryckligt användargodkännande. Skapa nästa PR först efter att föregående avslutats och uppdaterad `main` verifierats. Ingen ny funktion i ett endast CI-/styrnings-PR.
