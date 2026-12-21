# Källtrogen v3-rendering och stora topologier

## Aktuell produktgräns

Endast YadiLab (`webapp/legacy/`) är publikt UI. `webapp/legacy/sim-adapter.js` projicerar NetworkDocument v3 till visuella objekt utan att skapa nätverksfakta; `webapp/legacy/canvas.js` renderar topologin. Projekt-, import- och körningsflöden ligger i motsvarande `sim-*`-moduler i samma katalog. Källfakta och serverns validering är auktoritativa. Se [CURRENT_PHASE.md](CURRENT_PHASE.md) för aktuella bevis och begränsningar.

## Historisk renderingsdokumentation (2026-12-12)

**Hela återstoden av dokumentet är historisk**, från innan Classic och det separata formulärbaserade v3-gränssnittet avvecklades. Filer som `webapp/v3.js`, `v3-renderer.js` och Classic-moduler kan ha tagits bort; deras renderingsalgoritmer, paging och äldre mätningar är inte aktuella YadiLab-kapabiliteter. Detta dokument bevarar historisk presentationsarkitektur, inte simuleringsmotorns prestanda.

## Produktgräns

`NetworkDocument v3` är enda sanningen om enheter,
grupper, portar, fysiska länkar och protokollfakta.
`webapp/v3.js` får visa, filtrera, ordna och redigera
objekt men aldrig skapa implicit nätverkssemantik från deras
ritade placering. Validering och körbarhet bestäms av
serverns källmodell och dess verkliga adapterregister.

## Rendering i tre kostnadsnivåer

1. **Metadata:** Projekttitel, namn, simulationsinställningar
   och osparad markering uppdateras varje gång `render()`
   anropas, utan att nätverksvyn rekonstrueras.
2. **Källobjektlistor:** Element, relationer och fakta har
   separata JSON-signaturer. En lista byggs bara om när
   faktiska källvärden eller hur många poster som visas
   har förändrats. Den första omgången omfattar 160 poster;
   `Visa fler` utökar listan med ytterligare 160. Det
   fullständiga källdokumentet hålls alltid intakt.
3. **Graf:** Ett sammanvägt fingeravtryck omfattar
   explicita element, relationer, fakta samt layoutpositioner
   och zoom. Oförändrade grafer ritas inte om. Vid verklig
   ändring byggs alla SVG-objekt i ett frikopplat
   `DocumentFragment` och publiceras atomiskt med
   `svg.replaceChildren(fragment)`.

Signaturerna bygger på **innehåll** i stället för enbart
JavaScript-referenser. Därför får inte en mutation inom ett
befintligt objekt tyst hoppa över en nödvändig omritning.

## Kontrollerat åtkomst- och evidensbeteende

- En begränsad lista är **inte** ett begränsat dokument.
  Att klicka på `Visa fler` får inte starta en motorkörning,
  ta bort källobjekt eller ändra dokumentrevisionen.
- Hela den ritbara grafen fortsätter att innehålla
  explicit deklarerade grupper, moduler, enheter,
  relationer och portmarkörer. Relationer får inte
  härledas ur skärmkoordinater.
- HTTP-inloggning, CSRF, projektlagring och den
  riktiga OMNeT++/INET-motorn är oförändrade.

## Riktiga webbläsaracceptanstester

`tools/browser_smoke.py` verifierar i den lokala appen:

1. En presentationsändring efter två verkliga
   källredigeringar bevarar identiteten hos ett redan
   renderat objektkort och en SVG-nod.
2. Ett projekt med **175 explicita `network.group`-objekt**
   sparas av ordinarie projektlagring, öppnas med autentiserad
   UI och visar initialt **160** listkort.
3. Ett klick på `Visa fler` visar **175** listkort,
   utan att förlora originala källobjekt.
4. SVG:n innehåller alla **175** grupper, oberoende
   av den stegvist visade objektlistan.
5. En senare titeländring efter utökning av listan
   bevarar identiteten på oförändrade DOM-noder.

Detta är en faktisk DOM-/funktionalitetstest och
inte en mätning av maximalt antal INET-enheter eller
grafikkortsminne.
För mycket stora nät kan ytterligare culling,
viewport-rendering och profilerad layout behövas,
men aldrig med förlust av käll- eller motordata.

### Mätprofil för webbläsarens UI

`tools/browser_smoke.py` mäter också legacy-canvasen i Chromium
156.0.8078.79 vid 1440×900. Varje storlek körs en gång som uppvärmning
och därefter tre gånger. Tiden omfattar kloning av källdokumentet,
full SVG-rendering, val av enhet och en positionsuppdatering via samma
UI-funktion som används vid drag. Ingen simulering startas. Tabellen visar
median och min–max för de tre mätningarna; det är observationer från en
lokal miljö, inte en jämförelse med en äldre revision eller en generell
prestandagaranti.

| Källdokumentets enheter | Renderade enheter | Noder som skär viewporten | SVG-element | DOM-element totalt | Klon + render + val + flytt (median; min–max) |
|---:|---:|---:|---:|---:|---:|
| 50 | 50 | 49 | 409 | 1 399 | 9,8 ms; 9,7–11,1 ms |
| 175 | 175 | 138 | 1 409 | 3 149 | 47,3 ms; 34,2–50,6 ms |
| 200 | 200 | 154 | 1 609 | 3 499 | 28,2 ms; 25,0–46,4 ms |
| 500 | 500 | 366 | 4 009 | 7 699 | 85,6 ms; 58,6–86,4 ms |
| 1 000 | 1 000 | 718 | 8 009 | 14 699 | 134,8 ms; 117,1–159,3 ms |

`rendered` räknar aktiva SVG-nodobjekt. `Noder som skär viewporten`
räknar nodkort vars skärmrektangel korsar canvasens rektangel; det är ingen
viewport-culling. DOM-räkningen omfattar hela dokumentet, inte bara grafen.
En separat v3-mätning öppnade ett sparat dokument med 175 grupper via den
vanliga projektväljaren: 160 listkort och 175 SVG-grupper var synliga i den
första uppdateringen, med 878 element under graf-SVG:n och 2 158 DOM-element
totalt. Uppackningen från klick på Öppna till detta DOM-tillstånd tog 317,5 ms
i samma körning; den tiden inkluderar API-anrop och validering och är därför
inte en isolerad renderartid.

Profilen belastar den befintliga v2-canvasrenderaren. Den ger ingen före/efter-
jämförelse och motiverar inte i sig en optimering. De separata v3-kontrollerna
fortsätter att verifiera stegvis listvisning, fullständig grafrepresentation
och identitetsbevarande för oförändrade DOM-element.


## Explicit native construction vs observed behavior

The classic and v3 browser editors now share `run-proof-label.js`, a
display-only status classifier. `ENGINE_TESTED` is labeled construction
only, never proof of packet delivery. Positive verification statuses receive
a behavior-evidence label only when the returned manifest contains explicit
assertions all marked passed. A success-like status without such evidence
is flagged as missing behavior evidence, not silently called verified.

The v3 DHCP capture reporter and file UI have been moved into
`v3-dhcp.js` with injected DOM, API and status callbacks. This is purely
a browser UI module; its PCAP observations are not OMNeT++ behavior proof.
Both assets are explicitly served by the local app and loaded before
the editor consumers. Source-only Node tests and the real browser smoke
exercise their integration. No network protocol behavior is synthesized.

## Editor module ownership

The classic v1/v2 workspace keeps its existing deferred-script entrypoint.
`api-client.js` owns authenticated HTTP, JSON error translation and binary
evidence downloads; it does not mutate editor state. When no transport is
injected, it resolves the current browser `fetch` at request time so tests and
other same-origin interceptors can deliberately control delayed responses.
`classic-document.js` owns pure v1/v2 document projections and interface
reconciliation. `classic-document-controller.js` owns validated candidate
commits and stale-candidate rejection; layout-only edits made during
validation remain in the presentation state. `classic-canvas.js` owns
inventory and SVG projection, explicit-link geometry, default positions and
incremental drag updates. `classic-runs.js` owns run start and polling, run
history, evidence export, training evidence summaries and run-result
rendering. `classic-projects.js` owns save, open, import, export, migration
and reset flows, including revision and stale-response checks.
`classic-import.js` owns spreadsheet inspection, explicit field mapping,
candidate review and apply. `classic-inspector.js` owns selected-object
projection, field validation, candidate validation and edit/delete flows.
`classic-scenarios.js` owns catalogue presentation and stale-safe loading of a
scenario copy into the workspace. `classic-models.js` owns the discovered
INET catalogue search, filters, pagination and contract display.
These modules receive validation, API and workspace callbacks from `app.js`.
The workspace still owns the current document and invalidates an in-flight run
when its content or epoch changes; the run controller rechecks that context
after each awaited response.

The classic entrypoint loads these modules before `app.js` and serves them
through the same local static-asset map. The legacy entrypoint reuses only the
shared API transport while retaining its ES-module component graph. The v3
entrypoint continues to use its existing DHCP, run and native-root modules.
`v3-renderer.js` owns the signature-cached source lists and source-backed SVG
projection; the 160-record paging, SVG fragment commit and stable DOM identities
remain part of that boundary. `v3.js` continues to own canonical state,
validation and editor workflows.
These boundaries keep presentation and transport reusable while the server's
canonical document validation and OMNeT++/INET execution remain authoritative.

The legacy entrypoint also delegates project and file lifecycles to
`webapp/legacy/sim-projects.js`. That controller owns project import, save,
open, migration, list refresh and spreadsheet/JSON export. It commits through
the shell's validated `setSource` callback. Project loads use a latest-request
generation plus workspace and document revision checks;
stale project responses and file reads cannot replace the current workspace.
Concurrent saves are coalesced, and project-list responses are generation
checked. The legacy UI remains an ES-module entrypoint and keeps its existing
canvas, import review, fault lab, training and kernel replay modules.

`webapp/legacy/sim-inspector.js` owns legacy inventory lists and inspector
projection for nodes, links, groups, ports, IPv4 facts, static routes and VLAN
membership/policy. It submits source edits only through the shell's validated
document mutation callback, then redraws from the committed projection.

`webapp/legacy/sim-documentation.js` owns source-only overview filtering,
validated saved paths, documented graph-route lookup and guided reading of
source relationships. Its panel labels each result as documentation; the
guided reading only changes CSS classes and a cancellable timer. It never calls
the canvas packet animator or an INET run endpoint.

`webapp/legacy/sim-run-evidence.js` owns validation and presentation for ICMP
reply counters, ARP counters, Ethernet PCAP observations and raw evidence
downloads. It uses the shared API client's binary transport. Each result is
checked against the current run identity, workspace epoch, source revision and
source digest before it updates the page. `sim-run-timeline.js` owns the
motor-vector observation panel and playback timer; workspace changes invalidate
pending timeline reads and stop playback. Its screen timing remains separate
from simulator time and packet-delivery claims.

`webapp/legacy/sim-run-controller.js` owns the legacy ICMP run request,
polling and local run-history presentation. It saves the run's source
document ID, revision, digest and workspace epoch at submission, then drops
polling updates when the workspace or run identity changes.


## Importens UI-moduler

`webapp/legacy/sim-import.js` samordnar importdelarna och binder dem till arbetsytan. `sim-import-inspection.js` äger källinspektion, förhandsgranskning och inspektionskandidater. `sim-import-guided-documentation.js` äger den guidade dokumentationsdialogen, dess kandidatbygge och uttryckliga godkännande. `sim-import-documentation.js` äger profiligenkänning och beslut om tabeller och kolumner. `sim-import-coverage.js` äger mappningstäckning och radbeslut. `sim-import-mapping.js` äger MappingView-kontroller och bindningsschema. `sim-import-source-evidence.js` äger profiler, importkvitton och källpaket. Komponenterna använder injicerade callbacks och delar samma generations-, epoch- och godkännandekontroller.

`webapp/legacy/sim-inspector-node-editor.js` äger val av nod- och porteditorer samt nod-/portåtgärder. Modulen tar emot editorfunktioner och mutationscallbacks från `sim-inspector.js`, och kontrollerar protokollpaneler mot det aktiva faktaregistret före rendering. `sim-inspector.js` behåller inventeringslistor, vald objekts projektion och sammansättning av editorfabriker.
