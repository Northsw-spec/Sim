# Källtrogen v3-rendering och stora topologier

Datum: 2026-12-11. Detta dokument beskriver webbläsarens
presentationsarkitektur, inte simuleringsmotorns prestanda.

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
inte en mätning av maximalt antal INET-enheter,
grafikkortsminne eller tidsåtgång i millisekunder.
För mycket stora nät kan ytterligare culling,
viewport-rendering och profilerad layout behövas,
men aldrig med förlust av käll- eller motordata.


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
