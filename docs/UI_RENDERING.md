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
