# P1 – integrerad acceptans

[Draft PR #6](https://github.com/Northsw-spec/Sim/pull/6) samlar arbetet på `feature/p1-integrated-acceptance`. Basen är `15f470e85670546fb59a8fb57d0e173a073410f1`.

## Prioriterade fynd

| Prioritet | Område | Reproduktion och orsak | Åtgärd |
|---|---|---|---|
| P0 | Native routeevidens | INET:s `RoutingTableRecorder` kunde få filnamn från ett författat dokument genom NED-parametrar eller INI. Filsökvägen hör till körningens egen resultatkatalog. | Tillåt en recorder per genererad topologi och behåll upstreams pinnade standardväg. Blockera författade filnamnsöverskrivningar före exekvering. Nativeprovet verifierar `.rt` tillsammans med paketräknare och råfilens SHA-256. |
| P0 | Motorinstallation | Återställ motorn direkt med `restore_engine.py` utan launcherns miljö. Upprepad installerad verifiering underkände bytekoden för `opp_env/__init__.py` efter första körningen. | Inaktivera skrivning av Python-bytecode hos restaureringens verifierare, scenariorunner och tilläggsbyggare. Pinned CI verifierar hela installationen igen efter native-matris och tilläggsbyggen. |
| P1 | Avstängning | Starta avstängning mellan registrering och start av ett körningsjobb. `shutdown()` försökte vänta på en ännu ostartad tråd. | Starta tråden under registreringslåset och ta en låst ögonblicksbild vid avstängning. Testet håller isär registrering och start. |
| P1 | Journal vid slutstatus | Ett skrivfel vid sista journaluppdateringen kunde lämna en aktiv körning utan worker. | Visa exekveringsfelet i tjänsten, frigör platsen och återta den senaste skrivna journalen som avbruten vid omstart. |
| P1 | Körningsstatus | I [`AppState._run_worker`](../sim/app.py) signalerar övervakaren stopp via samma fil som avbrytning från UI. Vid två övervakningspollningar hann nästa poll klassificera resurs- och tidsstopp som `CANCELLED`. | Behåll första stopporsaken. Regressionen provocerar diskgräns, utdata­gräns och tidsgräns, med användaravbrott som kontroll. |
| P1 | Slutförande och råbevis | Anropa export så snart körningen blir terminal. Statusen kunde publiceras före processstädning och borttagning ur worker-registret, medan [bevislagret](../sim/run_evidence_store.py) fortfarande avvisade export. | Publicera terminal status och frigör worker-platsen under samma lås efter processstädningen. Regressionen kontrollerar att export blockeras under städningen och går igenom efter terminalstatus. |
| P1 | Avancerad arbetsyta | Kör ett giltigt v3-projekt i [`/advanced`](../webapp/v3.html). Vyn visade status men saknade åtkomst till API:ts motorobservationer och råbevis. | Läs verifierade motorvektorer och ladda ned råbevis från den aktuella körningen genom befintliga autentiserade API:er. Svar för en annan körning, misslyckade och gamla svar visas utan observationsanspråk. |
| P1 | Acceptansgrind | Det paketerade Linux-jobbet kontrollerade start och körde native-prover från paketet via kommandorad. Det följde inte samma projekt genom browser, API och separat replay. | [Paketerad browseracceptans](../tests/packaged_browser_acceptance.py) går via `/advanced`, redigerar, sparar och öppnar ett projekt, kör pinned INET, hämtar observationer och återspelar den exporterade körningen. |

## Evidens och avgränsning

- Körstatus `ENGINE_TESTED` innebär att paketet körde native-modellen. Browserprovet kontrollerar den specifika ICMP-topologins svar separat från UI-statusen.
- Den befintliga pinned-matrisen omfattar 16 sviter med 97 obligatoriska fall. 90 har beteendeassertioner och 7 är `ENGINE_TESTED`. Resultat och råbevis gäller på exakt körd SHA.
- De tio katalogscenarierna körs separat från de 97 obligatoriska v3-fallen. `tools/run_engine_matrix.py` använder respektive katalogkälla och rubricering, verifierar originalfilerna och sparar ett SHA-bundet index. Katalogens deklarerade status kräver aktuell omverifiering.
- Den lokala paketprovningen på `910836bce960087309254aedac313d84008cad92` använde Chromium 156.0.8078.79. Den exporterade körningen kunde återspelas oberoende och `pingRxSeq:count` var 4. Samma källrevision gav 10/10 verifierade katalogscenarier. Slutlig PR-HEAD verifieras separat.

## Arkitekturbedömning

| Gräns | Bedömning | Bevis och kvarstående arbete |
|---|---|---|
| Källdomän, layout och lagring | DELVIS VERIFIERAD | [`validate_v3`](../sim/semantic_v3.py) kontrollerar topologi, fakta och fysisk IR. [Projektlagret](../sim/projects.py) kontrollerar dokument- och layoutrevisioner separat och verifierar publicerade projekt. Browserprovet utövar författad graf, negativ validering och Save/Open. Import och migrering behöver bredare sammansatta fall med källdokument, vylayout och återläsning. |
| EngineIR och adapterägarskap | DELVIS VERIFIERAD | [`EngineIR`](../sim/engine_ir.py) bär identiteter, riktade kopplingar och typade effekter. [Projektionen](../sim/protocol_projection.py) styr adapterordning och källägarskap. [Kompilatorn](../sim/compiler.py) har fortfarande gemensamma INET-grindar för fysiska länkar och radio. Nya medier behöver ett bevis för att de kan läggas till utan återkommande ändring av kompilatorn. |
| Protokoll- och applikationskomposition | DELVIS VERIFIERAD | Nativefallen täcker definierade profiler för Ethernet/IPv4, RSTP, VLAN, OSPFv2, DHCPv4, TCP, UDP, ICMP, PPP och WLAN. Det separata OSPF-provet verifierar trafik över tre routrar och uteblivna svar efter avbrott på transitlänken. Återkonvergens, grannobservationer och generell radio- och vendor-funktion återstår. |
| Runner, journal och bevisgräns | DELVIS VERIFIERAD | [Runnern](../tools/run_scenario.py) använder faktisk OMNeT++/INET och [replay](../tools/verify_evidence.py) läser originalutdata. Positiva observationssvar kräver en slutförd och oberoende verifierbar körning. Webbarbetarens tilläggsbygge använder fortfarande `preexec_fn`; CPython avråder från detta i flertrådade processer. Ett test måste visa att processisolering och resursgränser bevaras vid ändring. |
| Produktpaket och UI | DELVIS VERIFIERAD | Browserflödet återanvänder de autentiserade API:erna i Debian 13 och använder den pinnade motorinstallationen. Källbevis, verifierade vektorer och konstruktionsstatus har skilda betydelser. Uppgradering, full browserkompatibilitet, extern granskning och licensbeslut återstår. |

**Riktning** Fortsätt med den befintliga v3/IR/native-kedjan och rätta verifierade gränsfel. Utbyggnad till nya protokollfamiljer väntar på de appomfattande arkitekturproverna.

## Kvarstående OSPF-blockerare

Kör `python3 tests/three_router_ospf_acceptance.py --engine-root <pinned-motor> --output <beviskatalog>`. Provet bevarar topologi, seed och ICMP-arbetslast över tre tidsfönster. På den intakta vägen ska alla tre PingApps få svar. Med en avbruten transitlänk ska enbart det första tidsfönstret få svar. I båda fallen verifieras den aktuella rutten till destinationsnätet vid början av vart och ett av samma tidsfönster mot native-motorns `.rt`-fil. Kontrollfallet med fysisk återanslutning måste fortfarande avvisas av [den versionsbundna grinden](../sim/runtime_interactions.py). INET 4.7.0 hanterar förlorad länkstatus i `Ospfv2::receiveSignal`, medan återkommen länkstatus saknar en motsvarande återstart av det nedstängda OSPF-gränssnittet. P1:s arkitekturprov C förblir öppet tills en stödd produktväg visar grannskap, faktisk route-installation och leverans före och efter ingreppet. Se [pinnad programkälla](https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/routing/ospfv2/Ospfv2.cc).

## Uppmätta kostnader

Lokalt, Debian 13 och Python 3.12 på `86012817b1b409c86c7d4d4cc80d0fdb32a2b375`. Fem CPU-tidsmätningar per operation efter en uppvärmningskörning med tvåswitchdokument från `build_typed_scale_document`. Mät in-process med `time.process_time_ns()` runt varje separat anrop.

| Värdar | Validering, median | Kompilering, median |
|---:|---:|---:|
| 25 | 1,79 ms | 27,03 ms |
| 100 | 5,78 ms | 56,07 ms |
| 500 | 28,42 ms | 267,43 ms |

`python tools/run_v3_scale_integration.py --engine-root <pinned-motor> --output <beviskatalog> --timeout 45` körde tio nativefall på samma revision på 49,90 s sammanlagt. Fallet med 500 värdar gav 36 063 vektorer och som mest cirka 402 MiB samplad RSS i motorprocessgruppen. Det är en observerad punkt, och måttet påverkas av när utvecklingsmiljön samplar gruppen. Ingen semantik eller gräns ändrades i syfte att förbättra mätvärdena.

## Öppna granskningsområden

- Fullständig källgranskning av import, migrering och projektsparande samt återhämtning vid lagringsfel.
- Verifiera modell, adaptertäckning och observerad protokollsemantik för arkitekturproverna A–D i masterprompten.
- Komplettera katalogens redan körda referenser med paketerat UI-flöde för reparation och jämförelse med referens.
- Mät långvarig och samtidig användning, inklusive upprepade bevisexporter och större importfiler.
