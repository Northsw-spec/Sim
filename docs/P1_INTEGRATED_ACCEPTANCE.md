# P1 – integrerad acceptans

[Draft PR #6](https://github.com/Northsw-spec/Sim/pull/6) samlar arbetet på `feature/p1-integrated-acceptance`. Basen är `15f470e85670546fb59a8fb57d0e173a073410f1`.

## Prioriterade fynd

| Prioritet | Område | Reproduktion och orsak | Åtgärd |
|---|---|---|---|
| P1 | Körningsstatus | I [`AppState._run_worker`](../sim/app.py) signalerar övervakaren stopp via samma fil som avbrytning från UI. Vid två övervakningspollningar hann nästa poll klassificera resurs- och tidsstopp som `CANCELLED`. | Behåll första stopporsaken. Regressionen provocerar diskgräns, utdata­gräns och tidsgräns, med användaravbrott som kontroll. |
| P1 | Slutförande och råbevis | Anropa export så snart körningen blir terminal. Statusen kunde publiceras före processstädning och borttagning ur worker-registret, medan [bevislagret](../sim/run_evidence_store.py) fortfarande avvisade export. | Publicera terminal status och frigör worker-platsen under samma lås efter processstädningen. Regressionen kontrollerar att export blockeras under städningen och går igenom efter terminalstatus. |
| P1 | Avancerad arbetsyta | Kör ett giltigt v3-projekt i [`/advanced`](../webapp/v3.html). Vyn visade status men saknade åtkomst till API:ts motorobservationer och råbevis. | Läs verifierade motorvektorer och ladda ned råbevis från den aktuella körningen genom befintliga autentiserade API:er. Omdirigerade, misslyckade och gamla svar visas utan observationsanspråk. |
| P1 | Acceptansgrind | Det paketerade Linux-jobbet kontrollerade start och körde native-prover från paketet via kommandorad. Det följde inte samma projekt genom browser, API och separat replay. | [Paketerad browseracceptans](../tests/packaged_browser_acceptance.py) går via `/advanced`, redigerar, sparar och öppnar ett projekt, kör pinned INET, hämtar observationer och återspelar den exporterade körningen. |

## Evidens och avgränsning

- Körstatus `ENGINE_TESTED` innebär att paketet körde native-modellen. Browserprovet kontrollerar den specifika ICMP-topologins svar separat från UI-statusen.
- Den befintliga pinned-matrisen omfattar 16 sviter med 97 obligatoriska fall. 90 har beteendeassertioner och 7 är `ENGINE_TESTED`. Resultat och råbevis gäller på exakt körd SHA.
- Kontroller för v3-redigering, behörighet, paketstart, runner, observationer och bevisexport har särskilda provgrindar. Katalogens övriga referensscenarier behåller `ENGINE_REVALIDATION_REQUIRED`.

## Öppna granskningsområden

- Fullständig källgranskning av import, migrering och projektsparande samt återhämtning vid lagringsfel.
- Verifiera modell, adaptertäckning och observerad protokollsemantik för arkitekturproverna A–D i masterprompten.
- Koppla referensscenarier till separata produktkörningar och negativa kontroller.
- Mät validering, kompilation, större motorfall, resursåtgång och browserrespons. Fastställ flaskhalsar före optimering.
