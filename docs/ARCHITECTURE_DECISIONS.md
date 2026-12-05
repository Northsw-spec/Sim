# Sim – arkitekturbeslut och accepterade gränser

*Datum: 2026-12-05. Status: renovering på PR #2, inte slutligt färdig produkt.*

## Beslut och ansvar

| ADR | Beslut | Varför | Kontrakt |
|---|---|---|---|
| A1 | **En enda diskret händelsemotor**: OMNeT++ 6.4.0 + INET 4.7.0 | Ingen duplicerad protokollsimulator i Python/JS | Endast motorkörningen avgör verkliga protokollobservationer |
| A2 | **NetworkDocument v2 är domänens sanningskälla** | Säkra stabila ID:n och relationer för interface/protokoll/konfiguration | Renderingsprojektioner till v1-format är read-only; mutera inte dem |
| A3 | **Legacy v1 bevaras** | Reproducerbara befintliga scenarier och migrerbarhet | Alla nio fixture-dokument måste migrera v1→v2→v1 utan att NED/INI ändras |
| A4 | **Schema-validitet är inte motorförmåga** | Hindrar att UI visar ett dokument som simulatorstödd protokollfunktion | `/api/projects/validate` ger `engineCompilable` och `engineBlocker`; icke-bundna fakta ger aldrig verifieringsstatus |
| A5 | **Compiler/runner och verifierare har olika ansvar** | Negativa kontrolltester av bevisens sanningshalt | Oracle använder skalärer, inte enbart loggtext; verifieraren återspelar rådata och NED/INI |
| A6 | **ViewLayout är presentation** | Drag, zoom och auto-layout får inte ändra nätverksfakta | Endast `viewLayout` får innehålla koordinater |
| A7 | **Rå INET-overrides är explicit expertläge** | Förhindra tyst överskrivning när typad modell utvecklas | Typad IPv4 + expertkonfigurator-XML får inte ha dubbel auktoritet |
| A8 | **Import är opt-in, source-faithful och atomisk** | Undvika att kalkylblad formulerar eller fabricerar nätverk | Formler körs inte, länkar/inferenser skapas inte automatiskt, SHA och källcell sparas |
| A9 | **Körbevis är förstaklassobjekt** | Möjliggöra omprövning och ansvarsfull felsökning | Komplett råartefakt behålls lokalt tills användaren uttryckligen raderar ett färdigt arkiv |
| A10 | **UI:s dokumentrevision knyts till körningen** | Ett gammalt paketresultat får inte validera ny topologi | Körningen tar snapshot; senare mutation gör aktuell visning obekräftad |
| A11 | **Offlinepaket bygger endast appkällkod** | Ingen otillåten omskeppning av motorer | Licensgranskning av OMNeT++/INET före kommersiell distribution |
| A12 | **Referensscenario är inte ett körbevis** | Hindrar falskt godkända scenarier efter källkodsändringar | Katalogen har `ENGINE_REVALIDATION_REQUIRED` tills en aktuell, råverifierad körning har producerat bevis |
| A13 | **Preflight före köplacering** | Undviker meningslösa motorförsök och vilseledande status | Källkompilering och rubrikens module-ID-kontroll måste passera före run-ID |
| A14 | **Råevidens exporterbar, men inte signerad** | Oberoende insyn i experimentet utan att förväxla integritet med autenticitet | Avslutade körningar kan hämtas som tar.gz; verifiera mot aktuell motor och commit, inga statiska katalog-pass |
| A15 | **Verifierad status binds till katalogens indata och rubric** | En reproducerad falsk positiv tillät egenmodifierade förväntningar efter omhashning | Arkivera källfilerna; verifiera originalhashar mot den committade scenario-/repairrubriken; egna assertions blir `CUSTOM_ASSERTIONS_PASSED` eller `CUSTOM_ASSERTIONS_FAILED`; båda statusarna replayas oberoende och kan inte bli katalogverifiering |
| A16 | **Råresultat omfattar skalärer, vektorer och index** | En `.sca` ensam kunde lämna paketaktivitet och saknade `.vec/.vci` okontrollerade | Kräv exakt ett validerat `.sca/.vec/.vci`-set; återspela vektorstruktur och index; positiv paketvektor krävs när rubriken påstår trafik |
| A17 | **Save publicerar endast återöppningsbara projektbytes** | Serialize och Load hade olika gränser och kunde lämna ett sparat projekt som Load avvisade | En namngiven 4 MiB-gräns och samma schema-/referensvaliderare gäller före och efter atomisk publicering; Save misslyckas om verifierande Load misslyckas |
| A18 | **Runnerns kontrollkanal är liten; manifestet är en fil** | Fulla scalarobservationer på stdout kunde överskrida appens runner-outputbudget | Versionerad kontrollpost innehåller bara körkatalog-ID, status, exitkod och manifesthash; manifestet skrivs atomiskt och öppnas via dirfd utan symlinkföljning |
| A19 | **Okänt STP-porttillstånd är inte forwarding** | Saknad portdata tolkades som aktiv länk och kunde ge ett påhittat loopfritt träd | Observatören skiljer känd forwarding, blockerat, icke-STP och okänt; loop-/trädskalärer publiceras endast för en komplett observerad forwarding-graf |

## Modulgränser

```text
NetworkDocument v1/v2
  ├─ sim/domain.py + sim/semantic.py        validering, identitet, invariants
  ├─ sim/compiler.py                       v2 bindning -> versionlåst NED/INI
  ├─ sim/importers.py + sim/import_v2.py   läsbar källdata -> explicit, transaktionell kandidat
  ├─ sim/projects.py                       atomisk, storleksbunden lokal projektpersistens
  └─ sim/app.py                            minimal HTTP/auth och körkoordinator
        ├─ sim/runner_protocol.py           säkert manifest + litet runnerkontrollsvar
        ├─ tools/run_scenario.py           extern OMNeT++/INET-körning
        ├─ sim/assess.py                   explicit scalar-/loggorakel
        ├─ tools/verify_evidence.py        oberoende evidensreplay
        └─ tools/run_engine_matrix.py      reproducerbara motorgrindar

webapp/app.js + webapp/typed-editor.js       GUI, snapshot, read-only rendering
````

## Invarianter som måste behållas

1. Ett `device.id` är stabilt och får inte bytas vid redigering utan en explicit relationstransaktion.
2. Varje `interface.id` refererar en existerande enhet, unik giltig NED-gate och index. Alla deklarerade gates ska matchas.
3. En fysisk port får ingå i högst en kabel. Länkar skapas aldrig av position/layout.
4. VLAN-nummer är unika; accessport får inte samtidigt vara medlem i en annan access/trunk-VLAN. Trunk får förekomma i flera VLAN.
5. OSPF-interface tillhör rätt enhet och samma ID kan inte förekomma dubbelt i en instans.
6. Råa excelceller utanför rubrikens dokumenterade bredd får inte tyst tappas bort.
7. Saknat/duplicerat råskalärvärde är `NOT_OBSERVABLE`; logg-only kontroll och enbart EXIT=0 får aldrig ge `SCENARIO_VERIFIED`.
8. Vid en asynkron kollisionssituation får UI inte skriva över senare data med tidigare spar-/valideringssvar.
9. Varken import eller v2-redigering får tyst reducera dokumentets fält för att passa en v1-editor.
10. En källcommit utan faktisk engine-evidens är en **source-/browser-verifierad implementation**, inte en bevisat fungerande protokollsimulator.

## Slutlig acceptans och blockers

- Real engine: Kör rena versionlåsta 10/10 referensfixturer med oberoende råbevis på samma commit. Senaste engine-provet (`d602b14ad47c25a3053f469dc2def872a78b3f96`) passerade; detta gör inte typed v2-bindningarna generellt verifierade.
- Semantisk korrekthet: Individuellt verifierade INET-bindningar för fler protokoll, inte inventariet som ersättning för stöd.
- Pedagogisk täckning: Tillräckligt många verkliga felsökningsövningar med bevisade felorsaker, reparationsrubrics och negativa kontroller.
- UI/produktionskvalitet: belastningstest på större topologier, säkerhetstester, installationspaket och upphovsrätts-/licensgranskning.
- Gate: Fortsätt med Draft-PR tills alla kritiska krav är verifierade.

## Aktuell arkitekturbedömning

**OMFORMA — riktad ändring av evidensgränsen, behåll motorn och repositoryt.** På PR #2:s verifieringsarbete reproducerades en falsk positiv: verifieraren godtog en försvagad expectation efter att manifestets interna hashfält räknats om. Därefter upptäcktes att råresultatsgranskningen inte krävde `.vec/.vci` eller paketvektoraktivitet för rubrics som hävdar trafik. ADR A15–A16 dokumenterar den tidigare reparationen; A17–A19 dokumenterar den aktuella persistens-, runner- och STP-grinden. Dessa är konkreta fel vid modulgränser, inte bevis för att OMNeT++/INET-motorn eller den neutrala domänmodellen måste ersättas.

Förtroendet för att fortsätta bredda arkitekturen är **lågt tills G3/R3–R4-proven är kompletta**: befintliga scenarier ger verkligt stöd för Ethernet/ARP/IPv4/ICMP, tvåswitchars VLAN/TCP, tvårouter-OSPF och RSTP-observatören, men de täcker inte två statiska-routingtopologier med kausal reparation, tre OSPF-routrar med konvergens/återhämtning eller typad v2→INET-bindning av VLAN/routes/OSPF. Se [motorverifieringsrapporten](ENGINE_VERIFICATION_2026-12-05.md) för SHA, råbevis och testnivåer. `OMFORMA` gäller den felaktiga evidensgränsen; G3:s generella bindningsarkitektur är ännu **BLOCKED**, inte godkänd.


## ADR A20–A24: efter historisk R0-motormatriskontroll

A20. **Processer:** en gemensam processgruppslivscykel ansvarar för
SIGTERM→grace→SIGKILL på samtliga gruppmedlemmar, inte bara Python-leadern.

A21. **Fördröjda körsvar:** ett körresultat är ett bevis för ett immutable
kör-ID/dokumentsnapshot, inte för den senast renderade topologin.

A22. **Reparationssemantik:** skilj uttryckligt verifierat trafikutfall från
bevis på en avsedd kausal reparation; strukturella invarianter kan begränsa
vilka ändringar som är tillåtna men kan inte ensamma bevisa diagnos.

A23. **Adapterregistrering:** endast versionerade, explicit ägda faktatyper får
projekteras till verklig INET-konfiguration. En insamlad NED-deklaration eller
källkodskompilering innebär aldrig automatiskt motorstöd. IPv4/static route
är en första explicit adapter, motortester saknas för den nya vägen.

A24. **Minnesdiagnostik:** logga mätbar process-VMS/RSS och systemets
commit pressure på Linux; ändra inte RLIMIT_AS eller simuleringens semantik
innan rotorsaken till 100/200-värdsfelet verifierats.

[Blockerare och aktuell arbetsgräns](ARCHITECTURE_RENOVATION_POST_R0.md).
