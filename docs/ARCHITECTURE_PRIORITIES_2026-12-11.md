# Arkitekturprioritering för PR #3 (2026-12-11)

**Historisk arkitekturprioritering från PR #3 (nu mergad).** Punkterna nedan
beskriver då identifierade tekniska förbättringsområden och är **inte den
aktuella arbetsordningen**. Läs [CURRENT_PHASE.md](CURRENT_PHASE.md) för
aktiv fas, aktuell PR, färdiga/väntande grindar och nästa uppgift.

Detta är en kort prioritering utifrån kod och den pinnade INET 4.7.0-källan
vid dokumentets ursprungliga datum, inte ett intyg om fullständig produkt-
eller protokolltäckning.

1. **Behåll källinventeringen fullständig och sanningsenlig.**
   `tools/inventory_ned_ast.py` läser nu även direkta och grupperade NED-anslutningar,
   deras uttryck, villkor och kanalparametrar. Den pinnade AST-exporten matchar
   1 274 av 1 274 befintliga deklarationer; 153 innehåller ett
   `connections`-block. Nästa steg är att inventera effektiv arvsemantik,
   deklarerade signaler/statistik och explicita modellberoenden. Inga av dessa
   upptäckter ger automatiskt exekveringsstatus.
2. **Bygg en avgränsad generell NED/INI-väg.**
   `sim/binding_registry.py` registrerar typade adaptrar, medan
   `sim/compiler.py` och `sim/engine_ir.py` redan är protokollneutrala. En
   inventerad modell behöver en betrodd, validerad strukturell väg till dessa
   lager, med maskinläsbara skäl när den inte kan instansieras. Behåll de
   typade adaptrarnas oberoende källkontrakt.
3. **Mät kostnaden för adapterprojektion på större grafer.**
   `sim/adapter_stage.py` isolerar muterbara dokument, IR och inventarium med
   flera djupkopior per adapter. Profilera 10–100 noder och en blandad
   adapterkedja innan kopiering eller validering ersätts; bevara skyddet mot
   att en adapter muterar andra adaptrars bevisunderlag.
4. **Verifiera beteende separat från strukturell täckning.**
   Kompilerade NED/INI-filer och lyckade körningar bevisar olika saker.
   Lägg positiva och negativa native-scenarier samt observerade paket och
   tillstånd till varje ny typad protokollfunktion. Redovisa exakt testad SHA.
