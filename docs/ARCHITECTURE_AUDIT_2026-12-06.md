# Sim – adversiell arkitekturgranskning och status för Draft PR #3

Datum: 2026-12-06

## Beslut

**Behåll PR #3 som Draft. Merga inte.** Denna revision ersätter den äldre fysiska
v1-kompilatorgränsen för v3 med en fristående typad `EngineIR`. Det gör inte
hela nätverkssimulatorn komplett och bevisar inte alla protokoll.

## Granskad omvandlingskedja

1. **Sanningskälla:** `NetworkDocument v3` innehåller `elements`,
   `relations`, versionerade `facts`. Okända fakta är bevarbara men
   inexekverbara.
2. **Validering:** `validate_v3` prövar grafreferenser och byggd
   `EngineIR` direkt. `validate_engine_ir` prövar NED-typ, gate-budget,
   kabelbeläggning, kanaler, INI-överlagringar, XML-referenser och
   modulidentiteter. V1-konvertering används inte i denna körväg.
3. **Kompilering:** `compile_document(v3)` tar `EngineIR`; gemensam
   renderer skriver NED/INI. V1/v2 kan bara nå denna renderer genom en
   avgränsad kompatibilitetsingång.
4. **Protokollgrind:** `GRAPH_BINDINGS` äger versionspinnade kontrakt för
   IPv4/statisk route, ICMP @2, OSPFv2 area/instans/interface, RSTP och
   specifik INET VLAN-policy. Delad `_ipv4_settings` genererar IPv4-konfiguration.
   Alla återstående schema-/protokollkategorier förblir blockerade vid körning.
   Bindningskoden har separata verkliga motoracceptansgrindar.
5. **Kompatibilitet:** NED-namnens historiska hash beräknas av ett
   renodlat, legacy-kompatibelt digest-payload. Detta är **inte**
   dokumentmodellen eller kompilatorns arbetsrepresentation. Explicit
   `project_v3_physical_only` bevaras endast för migrationstestning.

## Kontroller och regressioner

- V1-fixturens exakta hash och v3/v1-samma NED/INI kontrolleras där
  v3-körningen är uttryckligen bunden. Äldre egenkonfigurator-XML får inte
  smygköras via v3.
- Tester underkänner osäkra memory/INI-optioner och dokument med
  oförutsedda bindningsfält, felaktiga fälttyper och gate-budgetöverträdelse.
- En separat regression mockar `_legacy_topology` till undantag och
  kräver att v3-validering och v3-kompilering fortfarande fungerar.
- CI, verifierad motorevidens och versionsbunden råresultatreplay ska
  alltid rapporteras på **exakt testad HEAD**; resultat från tidigare
  commits kan inte ärvas.

## Kvarstående merge-blockerare (inte implementerade eller godkända)

1. **V3-native UI:** Separat `/v3` är nu implementerad och har browser-smoke
   för graf-CRUD och explicit tabellimport. Fortfarande krävs bredare manuella
   användnings-/tillgänglighets- och stora grafscenarier. V1/v2-UI:t förblir
   isolerat och får aldrig redigera en v3-graf via legacyprojektion.
2. **Protokolladaptrar:** Typade source-adaptrar för VLAN-policy, RSTP,
   OSPFv2 och ICMP finns nu. Verkligt körda positiva/negativa motorfall,
   oberoende evidensreplay och bredare modell-/porttäckning krävs fortfarande
   för en fullständig acceptans. Ren schemavalidering räcker aldrig.
3. **Generisk feldiagnostik:** `sim/diagnostics.py` ger strikt
   kontrollinterventionsjämförelse med oberoende replay och samma motorproveniens,
   men kan bara klassificera association; tillförlitligt automatiskt bevis för
   unika rotorsaker, flera samtidiga fel och alternativa hypoteser saknas.
4. **Utökad grafprövning:** generella logiska medier, flera fysiska
   portfamiljer, faktaschemans extensibilitet och nätverk i stor skala
   behöver särskild kontrakts- och resursprovning.
5. **Produktsäkerhet och licens:** granska packad tredjepartsmotor,
   uppdateringsförsörjning, användarinitierad NED/INI, rättigheter och
   OMNeT++-licens före bred distribution.
6. **Slutgrind:** full källkodstäckning, browser-E2E och verkligt pinnad
   OMNeT++/INET-evidens på slutlig HEAD. Grön Static CI ensam är
   inte arkitektur- eller protokollbevis.

## Avgränsning

Denna granskning kartlade repositoryts källträd och koncentrerade
radgranskningen till domän-, IR-, adapter-, kompilator-, projekt- och
API-gränserna samt relevanta tester. Detta dokument påstår **inte** att
varje rad i hela repot eller hela 220 MB-motorbinären har manuellt granskats.
Ingen ny PR, ingen merge, inget byte av simuleringsmotor.


## Ytterligare hårdning – 2026-12-06

- V3-redigeraren `/v3` är direkt kopplad till det kanoniska grafdokumentet och
  återanvänder endast befintligt validerings-/projekt-/motor-API. V1/v2-migration
  sker explicit och atomiskt; v3 redigeras inte genom v1/v2.
- Versionsbunden `network.traffic.icmp@2` binder ett explicit PingApp-stimulus
  med samma pinned INET; äldre `@1` stöds fortfarande endast som dokument.
  Motoracceptans kräver särskild nionde körning och rå-evidensreplay.
- Generisk `sim/diagnostics.py` jämför en kontrollerad faktaintervention med
  negativ kontroll på samma dokument-ID, seed, fysiska graf och motorproveniens.
  Klassificeringen är **associerad intervention**, aldrig bevis på en unik
  rotorsak. Testerna avvisar saknad replay och flera samtidiga faktachanger.

## Versionsbunden nätverksnamngivning

`EngineIR.stable_fingerprint()` har en ny, explicit policy:
`canonical-v3` sorterar typade fysiska nod-/relations-/setting-fingerprints
innan hashning; `legacy-ordered-v1` reproducerar ordningskänsligt v1/v2-beteende
för migrerade v3-projekt med validerat `migrationMetadata`. Ingen ny
v1/v2-modell eller ny simuleringsmotor introducerades.

Detta skyddar framtida native v3-grafer mot slumpmässiga namnbyten när användare
flyttar objektrader i dokumentet. Källtester behöver visa
ordningsinvarians samt bibehållna äldre NED/INI-fingerprints;
reell runtime-testning på exakt samma HEAD återstår tills CI verifierat den.

## Adapter-DAG och begränsat sidoeffektskontrakt

Centrala `NetworkDocument v3` är fortsatt protokollneutralt. Det nya
`plan_graph_bindings()` schemalägger explicit registrerade, versionsbundna
motoradaptrar enligt en deterministisk beroende-DAG. Saknat beroende, cykel,
dubbel faktatyp, dubbelt adapter-ID och oregistrerat faktakontrakt är
hårda fel; nya protokoll kan registreras i `GRAPH_BINDINGS` utan att
v3-grafvalideraren, runnern eller kompilatorns dispatch ändras.

Varje adapter deklarerar INI-värden och NED-nodparametrar som den får skriva.
`_assert_adapter_effects` avvisar borttagning/ändring av tidigare
settings, felaktiga skrivningar utanför ägarskap, förändrad topology,
seed/tid/nätverksidentitet eller borttagna/reviderade befintliga nodparametrar.
Bara append av egen INI-data och specifika deklarerade nya NED-parametrar
är tillåtet; detta är en explicit begränsning av kompositionen, inte en
implementerad Python-baserad nätverksmotor.

Beroenden idag: ICMP och OSPF behöver en aktiverad IPv4-adapter.
Dessa begränsningar påstår inte att alla INET-protokoll är kompatibla.
Testerna injicerar tillförlitliga syntetiska adapterobjekt **endast i test**
för att kontrollera schemaläggning och fail-closed sidoeffekter; det är
inte bevis på verklig DNS/BGP- eller Cisco/Fortinet-emulering.

## Oberoende fysiska bindningar och fabrikatssemantik

Den kanoniska grafmodellen avgör *vilka* enheter, gränssnitt, relationer
och protokollfakta som finns, men den får **inte** sluta sig till fysisk
porttyp eller Cisco/Fortinet-beteende från en godtycklig NED-typ.

`sim/physical_bindings.py` registrerar uttryckliga kombinationer av
INET-version, NED-modulfamilj, gate, interface-översättning och medietyp.
Vid exekvering avvisas alla oregistrerade eller tvetydiga kombinationer,
samt kablar som kopplar olika/obundna medier. Detta är ingen generell
implementation av WiFi, PPP, MPLS eller radio. För dem måste en separat
fysisk adapter med egen motorverifiering registreras.

`sim/vendor_binding.py` skiljer explicit generisk INET (`inet.generic@1`)
från operativsystemsspecifik semantik. Ett valfritt
`properties.vendorProfile` får bevaras i dokumentet; om någon begär
`cisco.ios@1`, `fortinet.fortios@1` eller okänd framtida profil och ingen
source-controlled **beteendeadapter med egen evidens** finns stoppas körningen
med `VENDOR_BEHAVIOR_NOT_VERIFIED`. En INET-router eller INET-switch får
aldrig marknadsföras som bevis för Cisco IOS, NX-OS eller FortiOS.
`capabilities/vendor-execution-matrix-v1.json` skiljer verkligt registrerade
kontrakt från framtida funktionsfamiljer. Denna matris är **inventering**,
inte något intyg på Packet Tracer-ekvivalens.

## Felsäker multiprotokollsamverkan – granskning av faktiskt fel

De första OSPF+ICMP-körningarna klarade positivt och negativt motorprov.
Kombinerad VLAN+RSTP+ICMP rapporterade däremot `ENGINE_ERROR`.
Separata gröna tester bevisar alltså inte att adapterkombinationen är körbar.

En möjlig orsak identifierades genom jämförelse med referensfixturen:
den självständigt beprövade RSTP-ringen deklarerar ett globalt
`L2NetworkConfigurator`, medan äldre VLAN-fixturen saknade det.
V3-RSTP-adaptern kräver nu att denna modul uttryckligen finns med sitt
pinnade NED-namn, och mixfixturen deklarerar den själv.
Negativa source-prov kräver att saknad eller felbenämnd modul avslås.

De första CI-uppladdningarna saknade råa loggar för flera motortestsviter.
Arbetsflödet har därför ändrats till ett gemensamt suite-mönster för
JSON, logg, NED, INI, SCA, VEC och VCI; testharness kan nu vid verkligt
motorfel lyfta relevanta felrader ur `run.log` och spara en bounded
`failure-summary.json`. En grön source-CI ger fortfarande inget
motor-PASS på nya HEAD.

Ytterligare isolering: eftersom typad `EngineIR` innehåller muterbara
parameterkartor körs varje adapter mot en djupkopierad, separat v3-graf
och IR. Den tidigare planen snapshot-kopieras före körningen; även
in-place-ändringar av främmande ägarskap blir därmed upptäckbara.

## Rekonstruerad LLC-konflikt i sammansatt RSTP/VLAN-motor

Reellt test visade `ENGINE_ERROR` med `ieee8022llc` service
från `stp.relayOut`. I gamla VLAN-only-fixturen fanns
`llc.typename = ""`; den avaktiverade LLC som RSTP
behöver. Sammansatt fixtur får därför inte ärva detta
specialfall. RSTP-adaptern avvisar det vid konfigurationsgrinden
snarare än att generera en inkompatibel simulator.

Lärdom: en grön per-protokoll-testmatris är otillräcklig.
Multiprotokolltesterna måste göra både positiva och negativa
paketobservationer under samma motor och samma klocka.

## Typad UDP-klient/server som ny trafikfamilj

`network.service.udp-echo@1` och
`network.traffic.udp-echo@1` har egna validerade
server-/source-fakta. Deras adapter binder till verkliga
`UdpEchoApp` och `UdpBasicApp` på INET StandardHost.
Transporten körs inte i Python. Konkurrerande applikations-
konfiguration, fel port/IP/tidsintervall eller otillåten
NED-modul avvisas innan exekvering. Källtester och verkliga
UDP+OSPF-positiv/negativ-fixturer har separata acceptansgrindar
på exakt käll-SHA; inga nya protokollbevis kan härledas
från att källkod enbart kompilerar.

## Nästa nätverksprotokollfamilj: typad TCP-session och TCP-ekotjänst

`network.service.tcp-echo@1` och
`network.traffic.tcp-session@1` binder explicit lyssnarport,
destinationshost/IP, överföringsstorlek och simulerad tidsstart
till pinned INET `TcpEchoApp` och `TcpSessionApp`.
Detta använder samma kanoniska v3-fakta, EngineIR, inställnings-
ägarskap och ett separat reellt G3-baserat positivt/
negativt VLAN-motorbevis. Det är inte en Python-TCP-stack,
ingen generell TCP socket-API-implementation och inte bevis
för Cisco/Fortinet-fidelitet.

## Protokollövergripande applikationskomposition på samma nätverksvärd

Tidigare ägde varje protokolladapter `app[0]` och `numApps=1`,
vilket förhindrade samtidig ICMP- och UDP-trafik på samma INET-värd.
`sim/host_app_composition.py` tillför därför en strikt, opt-in,
källkodskontrollerad kompositionsgräns. En versionerad adapter
deklarerar `emits_host_apps`, och först om minst två skilda
adaptrar explicit äger app-fakta på samma `network.device`
väljer kärnan temporär app-bundle-avskiljning. Originala råa
`inetOverrides` ändras **aldrig**; ofullständiga app-bundles,
två skrivare i samma adapter och okända app-index avvisas.
Därefter genereras en enda `numApps=N` och separata `app[i]`
i deterministisk adapterordning. Inget Python-kodad
nätverksprotokollstöd tillkommer.

Single-app-fixturer tar den existerande kompileringsvägen och
ska vara binärt och beteendemässigt oförändrade. Regressionen
kör både positiva och negativa OSPF+ICMP+UDP på samma StandardHost
i riktig INET, inklusive kontroll av separata appskalärer och
oberoende replay. Motormatrisen på senaste SHA krävs innan
arkitekturgapet räknas stängt.

## Flera instanser inom en och samma trafikfamilj

En andra arkitekturfälla efter inter-protokoll `app[]`-konflikten
är att två `network.traffic.icmp@2` på samma host tidigare
avvisades som dubbel semantisk auktoritet. Ett sådant krav
hör hemma på *resursinställningar*, inte på legitima
parallella trafikflöden. ICMP-adaptern kan därför nu,
inom explicita kapacitetsgränser, avge
`numApps=N` och flera `app[i]`-parametervärden
i stabil fakta-ID-ordning. Den generiska app-kompositorn
validerar hela bundlens indexintervall och förskjuter
de ursprungliga indexen över adaptergränserna,
t.ex. två PingApp + en UDP-källa utan överlappande
INI-ägarskap. Den kräver att varje app i en bundle
har exakt en `typename`; en rå expert-override
får fortfarande inte blandas in.

Reella positive/negative ICMP+ICMP+UDP-motorfall
bevisar bara just den namngivna testtopologin
på den commit där allt faktiskt passerat.
Fortsatt öppet: flera TCP/UDP-socketinstanser,
godtyckliga flerprotokollkombinationer, dynamiska
länkfel och vendor-OS-exekvering.

## Formell evidenstäckning som release-grind

En ny risk återstår även när faktaregistret och alla befintliga
protokolltester är gröna: en utvecklare eller AI kan registrera en
ytterligare `@version`-faktatyp utan att lägga till ett verkligt
motortest för just dess beteende. Därför införs en separat
release-blockerande, versionslåst
`capabilities/engine-proof-coverage-v1.json`.
Static-CI måste verifiera att listan över exekverbart registrerade
faktatyper **exakt** motsvarar beviskontraktet.

Efter samtliga pinned OMNeT++/INET-motortester validerar
`tools/audit_engine_coverage.py` varje rapport mot exakt HEAD-SHA,
förväntat antal testfall, fullständiga rå-evidenshashar, entydiga
skalär-assertioner och oberoende replay-markörer. Sammansatta
positiva fall får endast styrka en faktatyp om dess ursprungliga
`document.json` finns kvar och dess SHA-256 är identisk med
det verifierade råresultatet. Alla faktatyper registrerade i
`GRAPH_BINDINGS` måste förekomma i minst ett sådant faktiskt
positivt motortest. Enbart källkodstester, ett grönmarkerat
teststatusfält eller ett `document-only`-faktum räcker inte.

För att testa även version `network.routing.ospfv2.instance@2`
positivt ingår ett eget tvårouter-scenario med all areaägarskap
explicerat på interfacen och faktiskt uppmätt ICMP-trafik.
Det bevisar inte alla ABR-mellanområdesfall och får inte
marknadsföras som all OSPF-teknik. Antalet testfall per svit,
också negativa kontroller, är uttalat i manifestet och granskas
som en helhet. Status **Draft** gäller tills detta är grönt
på aktuell käll-SHA; även därefter återstår de kända
Packet Tracer-/vendor-scope- och licensblockerarna.

## Fältägarskap måste även begränsas till *rätt enhet*

Enbart `GraphBindingContract.setting_claims` hindrar inte att
en adapter skriver ett **tillåtet parameternamn på fel fysisk
enhet**. För att eliminera detta kan varje adapter deklarera
exakta ägarkrav för sina INI- och NED-effekter:
`allowed_setting_scopes`, `allowed_setting_patterns` och
`module_targets_must_own_facts`.

- ICMP, UDP, TCP och VLAN får enbart emittera INI-parametrar
  på en `module` som faktiskt äger ett relevant explicit
  faktum i den kanoniska v3-grafen.
- OSPF får enbart emittera den granskade XML-parametern i
  det uttryckligt tillåtna `pattern="**"`-omfånget.
- STP får endast sätta deklarerade NED-parametrar på
  switchmoduler med egna typade STP-fakta.
- IPv4 har ett separat konfiguratorkontrakt och får inte
  tvingas till felaktigt faktum-ägaromfång av samma regel.

Kontrollen görs på djupkopierat `EngineIR` efter varje
adapter, innan följande adapter tillåts arbeta. Försök
att skriva `numApps` på en router utan applikationsfakta,
VLAN-policy på annan enhet, eller OSPF-XML i annat
INI-omfång ger `UNSAFE_BINDING_EFFECT`.

Detta är en semantisk isoleringsgräns för deklarerade
källkodskontrollerade adaptrar, inte en säker
Python-sandbox för godtyckliga externa kodpluginer.
Den senare kapabiliteten är uttryckligen ännu inte stöd.

## Tidsberoende nätverksfel – faktisk diskret händelse

Den tidigare v3-katalogen hade `network.fault.link-down@1`
som en dokumenterbar, men ej bindbar, felmarkör. Det
räcker inte för Packet Tracer-lik felsökning.

`network.fault.link-down@2` deklarerar därför en
**länk-relation som ägare** och ett strikt, begränsat
`at`-tidsfält. En existerande
`inet.common.scenario.ScenarioManager` måste explicit
finnas i grafen; kompilatorn tillverkar den inte dolt.
En fristående adapter emitterar ett sorterat,
escape-säkert XML-skript som OMNeT++/INET
självt verkställer i samma simuleringsklocka som
OSPF, Ethernet, IPv4 och ICMP. Endast en otvetydig
fysisk länk per enhetspar, ett avbrott per länk,
och händelser strikt inom simuleringsfönstret får
exekveras; raw ScenarioManager-skript får inte
ta över det typade ägarskapet.

Två verkliga scenarier krävs på exakt käll-SHA:
(1) en oförändrad baslinje med noll förlust,
(2) samma topologi där länken host–router
fysiskt bryts vid 39s med uppmätt delvis
paketförlust. Detta verifierar **en tidsstyrd
länknedkoppling**. Det verifierar inte
länkreparation, flera parallella kablar,
periodiska fel, OSPF-konvergens, vendor-CLI
eller att hela Packet Tracer är ersatt.

Referens för denna smala INET-kapabilitet:
https://inet.omnetpp.org/docs/4.7/api/types/inet.common.scenario.ScenarioManager.html


## Appomfattande arkitekturgap – kritisk rättelse i PR #3 (2026-12-06)

**Bedömningsgräns:** Den här revisionen är en riktad källkodsgranskning och
arkitekturhärdning, **inte** ett slutligt bevis att hela Sim-visionen är
uppfylld. Föregående motorresultat får inte ärvas till en ny HEAD. Följ
`MASTERPROMPT.md` §6.1 och `STYRDOKUMENT.md` §11: hela apparkitekturen före
omfattande nya funktioner, inklusive automatisk dokumentimport.

### Konkreta falsifierade antaganden och riktade kodrättelser

1. **Nästlad fysisk enhet blev tyst omtolkad till toppnivå.**
   `NetworkDocument v3` stöder källspårad `parentId` på en enhet; före denna
   rättelse plattade `EngineIR.from_graph` och NED-renderaren ut alla bundna
   enheter till top-level `submodules` och kunde därmed rita/köra **en annan
   hierarki än dokumentet**. `project_v3_network` avvisar nu denna väg med
   `NOT_SEMANTICALLY_BOUND` tills hierarkisk NED-komposition är verkligt
   implementerad. Graph/Save/Open får fortfarande bevara hierarkin
   dokumentationsmässigt. Detta är **inte stöd för att exekvera kapslade
   enheter**. OMNeT++ NED medger modulhierarkier men förbjuder vanliga
   connections som hoppar över hierarkigränser:
   https://doc.omnetpp.org/manual/ch-ned-lang#sec:ned-lang:connections .
2. **Zero-sized NED gate vectors inkonsekventa mellan v3 och EngineIR.**
   `validate_v3` accepterar en explicit gatevektor med storlek noll, men
   `validate_engine_ir` underkände tidigare samma värde. Nu tillåts
   `0` genom samma valideringsgräns medan ett försök att ansluta index
   `0` till en sådan vektor fortsatt avvisas med `GATE_OUT_OF_RANGE`.
   OMNeT++ 6 känner till gatevektorer med storlek noll:
   https://doc.omnetpp.org/omnetpp6/api/classomnetpp_1_1cModule.html .
   **Källkodsgenerering är inte ett nytt körbevis** för en verklig trådlös,
   portlös eller isolerad modell.

### Gapmatris: hela visionen, inte bara importen

| Område | Nuvarande evidensnivå | Kvarstående arkitekturfråga / grind |
|---|---|---|
| En neutral v3-graf med dokumentationsfakta och stabila identiteter | Delvis implementerad, källgranskad | Flera enhetstyper, stora grafstrukturer, kapsling och logiska medier behöver robusta gränstester |
| Fysisk komposition / `EngineIR` / NED | Typad, källgranskad för explicita punkt-till-punkt-gates | **Hierarkiska enheter ej exekverbara**; använd hierarkisk IR med faktiska NED-gränsregler innan stöd påstås |
| Varierande media och länkar | Verifierad versionsbunden Ethernet-`ethg`-registry i källan | Wi-Fi, delat medium, kanaler och riktade/andra gatefamiljer saknar allmän exekveringskomposition |
| Protokoll- och applikationskomposition | Faktaregister/adapters för ett begränsat urval; vissa source- och motorprov historiska | Upstream-bredd, samverkan och kausala real-engine-prov för väsentligt olika familjer och topologier |
| Körstyrning / interaktiv tid / fel | Batch/processkontroll och vissa typade händelser | Verifierad live pause/step/inspect och dynamiska kompositioner ännu inte generellt bevisade |
| Tillstånd, observerbarhet, orakel och oberoende evidens | Råresultat och proof-manifest finns i källan | Full revisions-/versionsbundet beviskrav per exekverbar faktakategori och bred kausal felisolering |
| Linux-UI / persistens / projektrevisioner | v1/v2-legacy-UI samt separat v3-UI och testsuite | Enhetlig, källsann UX med verklig E2E, skalning, korrekt rollback och tre webbläsare |
| Dokumentimport och auto-layout | Explicit v3-tabellmappning; framtida funktion beskriven normativt | **Ska byggas efter appomfattande arkitekturgrind**, inte användas som bevis för motorarkitektur |
| Vendorbeteenden, uppgraderingar, licens och distribution | Separat fail-closed vendor-gräns och versionspinnad INET | Cisco/Fortinet-beteende, kommersiell licens och generell kompatibilitet **ej verifierade** |

### Nästa tekniska arkitekturgrind (inte ett importuppdrag)

**Pröva om `EngineIR` och NED-kompositionens topologirepresentation håller för
väsentligt olika modul-/mediefamiljer och hierarkier** i en versionerad, testbar
modell. Falsifiera först med ett kapslat NED-exempel och minst ett alternativ
till punkt-till-punkt-Ethernet; visa vad den installerade INET-versionen faktiskt
stödjer. Vid rött resultat: omforma *representationsgränsen*, inte genom att
lägga `if protocol == ...` i central controller. Därefter fortsätt den
appomfattande matrisen med motorstyrning, evidens, multiapp, UI och skalning.
Varken denna kontroll, dokumentimport eller andra produktfunktioner får
godkännas av enbart source-only CI.



## Appomfattande kompilatorgeneralitet – fullständiga NED-typnamn (2026-12-06)

Det fanns en verklig breddbegränsning i den gemensamma NED-renderaren:
`compile_document` avvisade två olika INET-modul- eller kanaltyper om de
delade kortnamn, trots att de har skilda fullständiga NED-namn. Den
versionspinnade INET 4.7.0-deklarationslistan innehåller exempelvis
`inet.networklayer.diffserv.TokenBucketMeter` och
`inet.queueing.meter.TokenBucketMeter`; båda har samma kortnamn, men är
olika legitima typer. Även andra namnkollisioner finns i katalogen.

**Rättelse:** använd fortfarande den tidigare importerade kortformen för
entydiga namn, så att etablerad NED-text och äldre migreringsbevis inte
ändras. Använd **fullständigt kvalificerad** modul-/kanaltyp i genererad
NED och avstå från en tvetydig import endast vid kollision. NED stödjer
kvalificerade typreferenser enligt OMNeT++-manualens Type Name Resolution:
https://doc.omnetpp.org/manual/appendix-ned-ref .

**Evidensgräns:** källkodstester använder två verkliga, deklarerade INET
4.7.0-modultyper och både schema v1 och kanoniska v3. Detta bevisar endast
att kompilatorn genererar entydig NED-text utan att ändra källgrafen.
Det bevisar **inte** att dessa token-bucket-moduler kan exekveras utan
sina obligatoriska gates/parametrar, att godtyckliga paket går igenom
dem eller att hierarkiskt/trådlöst NED redan stöds. Eventuella sådana
förmågor kräver separata versionspinnade, verkliga motortester.

## Ny fungerande fler-mediearkitektur i PR #3: PPP + Ethernet/PPP (2026-12-06)

Den gemensamma, versionerade fysiska bindnings- och IPv4/EngineIR-vägen
har utökats i produktionskod med **äkta PPP-anslutningar via pppg** och
explicit typade Cable-parametrar (datarate och delay). Den nya
kompositionsprototypen består av två verkligt olika mediafamiljer i samma
kanoniska v3-topologi, inklusive explicit statisk route ut över ppp0.
Ostödda typer förblir fail-closed. Detaljer, riktiga v3-fixturer,
negativtest och integrationsgrind: [PPP_PHYSICAL_BINDING.md](PPP_PHYSICAL_BINDING.md).
**Godkänn inte motorkorrekthet förrän pinned engine workflow och replay
passerat på aktuell commit.** Protokollbredd/hierarkisk NED-komposition
förblir öppna arkitekturgrindar.

## Riktade modulportar i v3/EngineIR – ny fungerande representationsförmåga (2026-12-06)

Den tidigare motorkompilatorn kunde bara generera `<-->` mellan
indexerade, inout-typade fysiska gates. Det uteslöt riktad
INET-kö- och funktionsmodulkomposition även med korrekt källunderlag.
Nu finns **äkta, typat stöd för `network.module`, `network.gate`
och `network.directed-connection`** med egna icke-fysiska gatekontrakt;
`EngineIR` och NED-kompilatorn genererar `output --> input`
utan v1/v2-migrationsförlust eller fysisk kabelinferens.

Verklig INET-provplan med positiv och negativ tidskontroll finns
i [DIRECTED_MODULE_COMPOSITION.md](DIRECTED_MODULE_COMPOSITION.md).
Dessa två fall måste passera på exakt aktuell HEAD med råresultat,
ingen motorbehörighet kommer från bara source-only CI.
Hierarki/compound-moduler, riktade vektorgates, radio-miljö och
nätverksprotokollbredd återstår. Detta är en **arkitekturförbättring**,
inte fullständigt granskad appvision.

## Arkitekturutbyggnad – riktade NED-gatevektorer (2026-12-06)

`network.module` + `network.gate` har utvidgats till exakt
källangiven gatevektor `in[0..N-1]`, med skilda ägar-/indexinvarianter
för funktionella gates och fysiska INET-portar. `EngineIR` behåller
vektorindex och rätt gate-riktning, NED-renderaren genererar
`mux.in[0]`/ `mux.in[1]` utan portinferens. INET 4.7
`PacketMultiplexer.in[]` + `out` är första uttryckligt
registrerade vector/scalar-kombination. Utökat real-engine-bevis
finns i [DIRECTED_MODULE_COMPOSITION.md](DIRECTED_MODULE_COMPOSITION.md).
`ENGINE_TESTED` får hävdas först efter exakt-SHA-bunden
motorverifiering med positiva och negativa raw replay-fall.
Hierarkisk compound-NED, trådlösa/delade medier, vendorsemantik
och generell motorinteraktion är fortfarande öppna.

## Genererade äkta NED-compound hierarkier (2026-12-06)

Kanoniska `network.group`-ägare stöder i produktionskod faktiska,
hierarkiskt nästlade OMNeT++ `module`-typer för uttryckligt bundna,
funktionella INET-moduler. `EngineIR.groups` och `parent_group`
bevarar scope och genererad NED/INI/scalar-identifiering; inga
korshierarkiska connections skrivs och inga grupper plattas ut.
Fysisk device-nästling, automagiska boundary gates och INET compound-
internals är fortsatt avvisade. Verkligt motorbevis och kontrakt:
[COMPOUND_HIERARCHY_BINDING.md](COMPOUND_HIERARCHY_BINDING.md).
Den gamla source-/motorbevistäckningen får endast ärvas via
verklig ny SHA-bunden CI med samtliga testgrindar gröna.

## Tillägg 2026-12-07 – falsifierbar integritet i motorns händelselogg

Denna riktade granskning av `sim/kernel_cable_hops.py` fann tre
källkodsbaserade brister vid presentation av faktisk motorevidens.
Detta är **inte** ett slutgodkännande av arkitekturens bredd.

1. **Borttagen mottagargate lämnade föräldralös förbindelse.**
   Vid `GD` rensades bara anslutningar som hade gaten som *sändare*.
   En ny `GC` med samma mottagar-ID kunde därför återanvända det gamla
   `CC`-tillståndet och låta `SH` se ut att ha passerat en fysisk kabel
   som aldrig återskapats. Nu ogiltigförklaras anslutningar där **antingen**
   käll- eller mottagargaten har raderats. Ny `CC` krävs.
2. **Händelselogg utan korrekt tidsordning kunde beskriva en ”verklig” hop.**
   OMNeT++ kräver stigande `E.#` och icke-minskande `E.t`; parsern
   kontrollerade tidigare varken dubbletter, minskande eventnummer eller
   tillbakagång i simuleringstid. Parsern avvisar dessa fall före
   attributering till motorkabel. Flera händelser på exakt samma
   simuleringstid är fortfarande giltiga.
3. **Källbevislistan var inte fullständig för motorobservationers läsare.**
   `EVIDENCE_SOURCE_FILES` i `sim/scenario_provenance.py` omfattar nu
   också `sim/kernel_cable_hops.py` och `sim/observed_timeline.py`.
   Motorevidensens `sourceSha256` kan därmed inte utelämna dessa
   observationsläsare utan att den oberoende verifieraren upptäcker
   avvikelsen. Gammal evidens får inte okritiskt ärva en ny tolkningsversion.

**Falsifierande tester:** `tests/test_kernel_cable_hops.py` skapar en
`GD → GC → SH`-sekvens utan ny `CC` (måste ge noll identifierade
kabelförmedlingar), samma sekvens **med** ny `CC` (tillåten observation),
samt dubblett-/bakåtgående eventnummer och tidsregression (måste ge
`ValueError`). Samtidiga, korrekt ordnade events förblir tillåtna.
`tests/test_scenario_provenance.py` kräver de relevanta källläsarna i
proveniensregistret. Dessa source-/teständringar ger **ingen ny PingApp-,
TCP-, OSPF-, VLAN- eller INET-exekveringsförmåga**; verklig motorverifiering
på exakt HEAD är en separat grind.

**Versionsrelevant uppströmskontrakt:**
[OMNeT++ Eventlog File Format](https://doc.omnetpp.org/manual/appendix-eventlog-file-format)
föreskriver eventordning, `GD` (GateDeleted), `CC` (ConnectionCreated),
`SH` (SendHop) och deras identiteter. Se även
[OMNeT++ Eventlog](https://doc.omnetpp.org/manual/ch-eventlog) om
motorns loggning och granskningsbar historik.

**Kvarstår:** den appomfattande arkitekturgrinden i `MASTERPROMPT.md`
§6.1, större NED-/mediegeneralitet, versionsbunden råmotorevidens
för nya kombinationer, och negativa bevis för korrekt återspelning
av just den observerade INET-motorkörningen. Dessa får inte beskrivas
som gröna för att parsern har nya enhetstester.


## Tillägg 2026-12-08 – motorns gate-livscykel måste styrka identifierad kabel

`sim/kernel_cable_hops.py` används enbart för att tillskriva ett **observerat OMNeT++ SendHop** en **deklarerad fysisk kabel**, inte för att bevisa end-to-end-leverans eller protokollkorrekthet. En ny källgranskning fann tre acceptansluckor i händelseloggens livscykel: (1) `GC` kunde skriva över en redan existerande gate med samma modul-/gate-ID utan ett föregående `GD`; (2) `GC.o` behandlade godtyckliga eller saknade riktningsvärden som **input**, vilket kunde ge en felaktig kabelmatchning; (3) `CC` accepterades även när dess källa eller mottagare inte hade skapats med `GC`, och en andra `CC` med samma källa kunde ersätta ett påstått existerande samband utan `CD`.

Parsern verifierar nu att gateägaren redan finns som `MC`, att varje `GC` är unik tills `GD`, att `GC.o` har en explicit giltig boolsk notation, och att varje `CC` refererar till två redan existerande gates och inte återansluter en upptagen sändargate utan borttagen anslutning. Den befintliga `GD → GC → CC`-regressionen för legitim återanslutning kvarstår. Nya negativa tester injicerar dubbla/orphan gates, falskt riktningsvärde, saknat riktningsfält, en connection som skapats före mottagargaten och en dubbel levande connection; alla måste ge `ValueError` innan någon falsk hop kan visas.

Detta är en **source/evidence-reader-integritetsförändring**. En lyckad Python-körning bevisar endast kontraktskontrollen, inte paketleverans eller att en ny nätverksfunktion stöds. Full OMNeT++/INET-matris och originalrådatareplay på exakt HEAD krävs fortfarande. OSPF-link-up-konvergens ändras inte.


## Tillägg 2026-12-08 – verifierat OMNeT++ 6.4-kontrakt för mottagargate och tidigare testförväntning

Den officiella [OMNeT++ 6.4 cGate API](https://docs.omnetpp.org/6.4/api/classomnetpp_1_1cGate) anger att `connectTo()` binder källgatens `getNextGate()` mot mottagarens `getPreviousGate()` och vägrar anslutning till redan uppkopplade gates. `cGate` har en enda föregående gate; två olika `CC` med **samma mottagar-identifierare** är därför inte en verklig OMNeT++-modell. Den tidigare källintegritetskontrollen avvisade bara två levande `CC` med **samma källa**, inte två källor mot samma destination.

`sim/kernel_cable_hops.py` avvisar nu även dubbelt upptagen mottagargate genom `destination kernel gate already connected`. Ett nytt adversariellt prov injicerar två verkligt existerande `GC`-sändare som hävdar anslutning till en enda `GC`-mottagare och kräver en hård avvisning; positiv kontroll med först en `CD` och därefter ny `CC` tillåter ny koppling men ger **inte** ett kabelhoppsbevis för den frånkopplade ursprungskällan. Därutöver korrigeras ett historiskt källtest som väntade `matchedHops=0` för `CC` mot en *aldrig skapad gate*. Efter den föregående fail-closed-korrigeringen ska detta i stället ge `ValueError` för en logg som inte kan representera en verklig kernel-graf.

OMNeT++ har fortfarande ensam ägare av alla faktiska paket, händelser och gate-tillstånd. Korrigeringen avser **endast oberoende läsning av händelselogg**, inte protokoll-exekvering eller ett nyimplementerat kernel-simuleringssteg. Inget native PASS ärvs till ny commit innan exakt HEAD har körts.


## Tillägg 2026-12-08 – avslutad eventlogg är inte samma sak som lyckad OMNeT++-körning

Enligt [OMNeT++ – Eventlog File Format](https://doc.omnetpp.org/manual/appendix-eventlog-file-format) innehåller `SE (SimulationEnd)` fälten **`e`** (`isError`, bool) och **`c`** (`resultCode`, int). **`e=1`** betyder att simuleringen slutade med fel. Att `c` är skilt från noll är däremot **inte** automatiskt ett fel: även normal avslutning har en specifik resultatkod. Den ursprungliga parsern krävde endast att *någon* `SE` förekom, så en faktisk error-termination kunde visas som slutförd. Den första korrigeringen i `08da75fe` krävde för strängt både `e=0` och `c=0` och stoppade därför en legitim körning.

**Faktiskt observerad CI-regression på exakt `08da75fe`:** Static CI push/PR och Linuxbyggen push/PR var **PASS**, men pinned-native-run `48180227352` var **FAIL** i `run_v3_infrastructure_pcap_integration.py` när `parse_declared_kernel_hops` avvisade den verkliga, SHA-bundna eventloggens `SE e 0 c 38 m "Simulation time limit reached -- at t=16s, event #3558"`. Artefakten `v3-pinned-raw-evidence-48180227352` innehåller originalfilen på 2 575 446 bytes. I upstream [OMNeT++ 6.4.0 `include/omnetpp/errmsg.h`](https://github.com/omnetpp/omnetpp/blob/omnetpp-6.4.0/include/omnetpp/errmsg.h) är enumvärdet **`E_SIMTIME = 38`**, en normal simuleringsavslutning vid `sim-time-limit`.

Den reviderade parsern kräver nu **explicit `e=0/false` och syntaktiskt giltigt 32-bitars heltal för `c`**, men förväxlar inte normal `c=38` eller annan normal resultatkod med en error flag. `e=1`, saknad eller ogiltig status och tal utanför signerat C++-int-intervall ger `ValueError` innan några kabelobservationer returneras. Ett uppdaterat enhetstest använder **ordagrant den faktiskt observerade `SE e 0 c 38`-raden** och negativa varianter med både `e=1 c=38` och oriktiga fält. Ett positivt `SE`-resultat är fortfarande **inte** bevis för IP-leverans, ICMP-svar eller generell protokollkorrekthet. Full omkörning av verklig pinned-native-matris på ny HEAD är ett separat krav. OSPF-link-up-begränsningen är oförändrad.


## Tillägg 2026-12-09 – levande modulhierarki är en del av kernelbeviset

En ny adversariell granskning av `sim/kernel_cable_hops.py` fann att `MC.pid` kunde peka på en **ännu inte observerad** modul, att en extra root med samma genererade nätverksnamn kunde introduceras, och att ett tidigare `MD`-borttaget numeriskt modul-ID kunde återanvändas. Parsern kunde därigenom läsa samma kanoniska modulstig från en annan skapelsehistorik och felaktigt binda en `SH` till en deklarerad kabel. Okända `MD` ignorerades tidigare. Den äldre parsern ignorerade också `MR` (module reparenting, upptagen i händelseloggformatets entry grammar), vilket kan lämna tidigare `MC.pid` som falsk auktoritet.

**Ny fail-closed-gräns:** `MC` får bara etablera en enda root med exakt kompilerat nätverksnamn eller ett barn vars förälder redan har skapats och fortfarande är levande. Alla observerade modul-ID:n bevaras som identitets-tombstones efter `MD`, så återanvändning kan inte "återuppliva" kvarvarande barns gamla modulstigar. `MD` för en aldrig skapad/redan borttagen modul avvisas. Den ännu ej modellerade `MR`-semantiken avvisas explicit i stället för att ignoreras. Mottagarhändelser får inte ge `receiverModuleArrivalObserved` om deras destination/inner module har upphört att existera.

**Viktig upstream-begränsning:** [OMNeT++ 6.4 cEnvir API](https://docs.omnetpp.org/6.4/api/classomnetpp_1_1cEnvir) säger uttryckligen att när en compound-modul tas bort finns **ingen garanterad relativ ordning** för `moduleDeleted()` mellan parent och children. Därför avvisar vi **inte** `MD` för en parent innan barnens `MD`; den gamla hierarkiska identiteten blir bara icke-resolverbar och kan inte användas som positiv kabelförmedling. [Eventloggspecifikationen](https://doc.omnetpp.org/manual/appendix-eventlog-file-format) tillhandahåller `MC.pid`, `MD`, `E.m`, `GC`, `CC`, `SH` och moduländringsentry-typer.

Nya negativa källtester: orphan `MC`, dubbla root, återanvänt borttaget ID, okänt `MD`, oavkodad `MR`, samt avliden destination mellan `ES` och `E`. Positiv kontroll: parent-`MD` före barnens borttagning ger **noll** ogrundade kabelhopp utan att kräva en av upstream förbjuden fast destructionsordning.

**Rågrundning:** sex tidigare arkiverade pinned OMNeT++/INET-loggar på `1f2d969b` granskades; samtliga hade en root-`MC`, inga `MR`, inga återanvända modul-ID:n, inga `MC` med saknade parent-ID och inga `MD` som hänvisade till okända moduler. Detta är historisk kompatibilitetskontroll, **inte** native PASS för denna nya commit. Den nya HEAD behöver sin egen source/browser/Linux/native CI och oberoende replay före godkänd bevisnivå.

**Ingen ny motor eller ny protokollmodell har skapats**. Bevisläsaren är striktare; packetDeliveryVerified, ICMP-, OSPF-, RF- och vendor-fidelitetsbegränsningarna kvarstår. PR #3 ska fortsätta Draft.


## Tillägg 2026-12-09 – nåbar ModuleDeleted-rensning i kabelbeviset

En efterföljande kodgranskning av `sim/kernel_cable_hops.py` på `741cd8c5` identifierade ett **verkligt indenteringsfel i den föregående granskningens egen korrigering**: `MD` tog bort modul-ID:t från `modules`, men rensningen av `gates` och `connections` låg under `elif kind == "MR"`, **efter en ovillkorlig `raise ValueError`**. Rensningen var därför oåtkomlig. Som följd kunde en `CC` till en redan `MD`-borttagen gate fångas som en aktiv kernelanslutning i det interna tillståndet, trots att full modulhierarki senare hindrade själva kabelmatchningen. En sådan föräldralös `CC` är inte en giltig kernel-livscykel.

Korrigeringen i `a4b2c37b` flyttar **gate- och anslutningsrensningen direkt till `MD`-grenen**, före den fristående `MR`-grenen. Den tar bort både utgående och inkommande samband för modulen men kräver inte en särskild destructionsordning för dess undermoduler, enligt [OMNeT++ cEnvir::moduleDeleted()](https://docs.omnetpp.org/6.4/api/classomnetpp_1_1cEnvir). Testcommit `7a48c67e` injicerar `MD` före `CC` för både käll- och mottagarmodul (ska ge `ValueError`), `MD` efter en aktiv `CC` före `SH` (ska ge noll kabelbevis), samt borttagning av en orelaterad modul (överlevande giltig kabel ska fortfarande räknas).

**Bevisgräns:** Detta återställer bevisläsarens interna livscykelinvariant, men utökar inte INET- eller protokollstödet. Föregående HEAD `741cd8c5` var grön i source/browser/Linux/native CI, men detta fel var inte täckt av de testerna. Ny HEAD kräver separat verifiering av samtliga grindar och oberoende motorbevis på exakt commit. PR #3 ska fortsatt vara Draft, utan merge.


## Tillägg 2026-12-09 – BeginSend/EndSend måste binda samma kernel-meddelande

Efter den native-verifierade `MD`-korrigeringen på `f274947c` identifierades en annan källkontrolllucka i `sim/kernel_cable_hops.py`: en `ES` med rätt numeriskt `id` och `pe`, men **annan meddelandeklass, annat meddelandenamn eller annan tree-/encapsulation-identitet** än den föregående `BS`, kunde fortfarande bekräfta en tidigare källbunden `SH` som ett sammanhängande skickat kernel-meddelande. Det innebär inte automatisk end-to-end-leverans, men kan ge falsk beviskoppling i observerade kernelhopp.

Den specifika pinnade 6.4.0/INET 4.7.0-bevismodellen jämför nu `BS` och `ES` för `c` (messageClass), `n` (messageName), `tid`, `eid` och `etid` när ett deklarerat `SH` ska krediteras. Saknad eller motsägande metadata avvisas innan resultatrad kan publiceras. Numerisk `id` och kausal `ES.pe` för aktuell källhändelse kontrolleras fortfarande separat. **`BS.pe` och `ES.pe` jämförs avsiktligen inte direkt**: OMNeT++ kan uppdatera `pe` under en sändning.

**Rågrundning:** Jag hämtade den faktiska ZIP→tar.gz-artefakten **16285545422** från grön pinned-native-run **48303892947** (exakt äldre HEAD `741cd8c5`) och läste alla sex `sim-kernel.elog`. Totalt förekom **20 095 BS/ES-par**, med **noll skillnader** mellan parens gemensamma `c`, `n`, `tid`, `eid` och `etid` i dessa sex historiska körningar. Däremot skilde sig `pe` legitimt i **39** par, vilket motiverar undantaget. Dessa tal är **historiska observationsdata från exakt `741cd8c5`**, inte ett native-testbevis för denna nya kod. Se [officiellt eventloggformat](https://doc.omnetpp.org/manual/appendix-eventlog-file-format) för `MessageDescription`-identiteter och `BS`/`ES`-semantik.

Korrigeringen i `5c8d4693` och nya adversariella tester i `e9279b0b` med testprecisering `4d9d7fbe` kräver avvisning när bara `ES` ändrar klass, namn, `tid`, `eid` eller `etid`, eller saknar tidigare angiven identitet. Positivt motprov använder identiska extra tree-/encapsulation-fält i båda posterna. Regressionerna är **source-only falsifikation**; exakt ny HEAD måste fortfarande passera både statisk och verklig pinned-native-verifiering innan denna bevisgräns kan markeras grön. Inga fullständiga paketvägar, protokoll-utfall eller vendor-fidelitetsanspråk tillkommer. Behåll PR #3 som Draft.


## Tillägg 2026-12-09 – visningsgräns får aldrig försvaga EndSend-bevis

En ny adversariell granskning av `sim/kernel_cable_hops.py` fann en konkret bevislucka. Läsaren registrerade `observed += 1` för varje källbundet `SH`, men sparade bara de första `MAX_VISIBLE_CABLE_HOPS = 400` som `candidates`. Fram till denna korrigering var kontrollen vid `ES` villkorad av **`if current_send_candidates`**, alltså av att det fanns ett **synligt och lagrat** hopp, inte av att ett källbundet hopp hade observerats. Efter den 400:e observationen kunde därför en motstridig `ES.id`, `ES.pe`, `ES.c`, `ES.n`, `tid/eid/etid`, ett ogiltigt `ES.am/ag` eller ett simuleringsklockmässigt omöjligt `ES.at` passera, medan `matchedHops` ändå räknades upp. Gränsen var avsedd för UI-visning, inte för verifieringsomfattning.

**Rättningen:** en separat konstant-minnesflagga `current_send_has_declared_hop` sätts för **varje** matchad källbunden `SH`, inklusive dem som inte kan lagras för visning. `ES` verifierar nu sitt meddelande, kausala event, identiteter och ankomstfält även efter visningsgränsen. Bara skapandet av en `pending_receiver` kopplad till **visade** hop-objekt är fortsatt begränsat till högst 400 objekt; på så sätt införs inget obegränsat minnesbehov. Flaggan nollställs för varje ny `BS`, `E` och efter `ES`.

**Tolkning av API:** `matchedHops` betyder fortfarande **alla** källbundna `SH` i den verifierade loggen. `observations` och `receiverModuleArrivals` omfattar bara de högst 400 visade hoppen; det tidigare tvetydiga mottagarantalets scope är nu uttryckligen `receiverModuleArrivalsScope: displayedObservationsOnly`. `truncatedForDisplay` visar när dessa fält bara avser en del av den verkliga händelseloggsekvensen. Om ett 401:a hopp får en faktisk `E`-mottagarhändelse rapporteras det alltså inte falskt som mottagare bland de första 400.

**Regression:** `tests/test_kernel_cable_hops.py` syntetiserar `MAX_VISIBLE_CABLE_HOPS + 5` kompletta `BS → SH → ES` i samma OMNeT++-event. Det positiva fallet kräver `matchedHops=405`, exakt 400 synliga objekt och `truncatedForDisplay=true`. Sex negativa fall förfalskar **endast den sista, tidigare osynliga `ES`** (meddelande-ID, klass, namn, kausal eventidentitet, tid eller mottagarmodul). Samtliga ska avvisas innan ett sammanfattande resultat returneras.

**Bevisgräns:** Den här rättningen ändrar enbart återspelning av faktiskt OMNeT++-råbevis, inte INET-koden eller protokollsimulering. Originalformatet dokumenteras i [OMNeT++ Eventlog File Format](https://doc.omnetpp.org/manual/appendix-eventlog-file-format). Kod- och källtestfixarna måste passera på exakt slutlig HEAD i Static CI och i verklig pinned-native-verifiering innan de kan beskrivas som godkända. PR #3 ska fortsätta Draft; ingen merge eller ny branch.


## Tillägg 2026-12-09 – eventets processormodul måste vara levande (undantag: initialisering E #0)

En separat granskning av `E.m` i `sim/kernel_cable_hops.py` fann att parsern accepterade en senare `E` från en modul som **aldrig hade skapats** eller som tidigare tagits bort med `MD`. En sådan händelse kan inte vara en verklig OMNeT++-dispatch, men den tidigare läsaren kontrollerade endast eventnummer, tid och ett syntaktiskt positivt modul-ID; resultatet kunde fortfarande innehålla legitimt utseende kabel-`SH` från andra händelser.

**Råmotorbevis med version och positivt undantag:** sex råloggar från grön pinned-native-artifact **16285545422**, run **48303892947** på `741cd8c5`, innehåller **16 896 `E` totalt**. Alla sex börjar med den verkliga initialiseringshändelsen `E # 0 t 0 m 1 ce -1 msg -1`, **före** nätverksrotens `MC id 1`. I de återstående **16 890 `E`** finns **ingen** behandling av meddelanden i en oregistrerad eller redan borttagen modul. Vi får alltså inte införa en blind regel som kräver föregående `MC` även för det första `E #0`. Se [OMNeT++ Eventlog File Format](https://doc.omnetpp.org/manual/appendix-eventlog-file-format) för `E.m`, eventnummer och `MC/MD`, samt [OMNeT++ Sequence Chart](https://docs.omnetpp.org/6.4/userguide/sequence-chart) för initialiseringshändelse `#0`.

**Korrigeringen i `f30cbf3e`:** efter den första `E #0` måste **varje** `E.m` finnas i den aktuella levande modulmängden. Undantaget för `E #0` tillåts endast som första händelse **innan** någon modul registrerats. Dess tillfälliga processormodul-ID sparas och måste sedan överensstämma med den unika kanoniska nätverksrotens `MC.id`. Ett falskt initialt ID kan inte retroaktivt få stöd av den korrekta senare roten. Modul-ID som tagits bort via `MD` får inte behandla senare händelser.

**Regressionerna i `6f71caab`** accepterar legitim `E #0 → MC root`, avvisar `E #0` med annan root-identitet, senare `E.m=999` utan `MC` och `E` från en tidigare borttagen modul. En riktig senare dispatch till levande modul verifierar fortfarande bara **kernel-mottagarhändelse**, inte end-to-end-leverans.

Detta är en **source-/observatörsarkitekturändring**, inte ett nytt protokoll eller en utvidgad motor. Exakt ny commit behöver statiska, browser-, Linux- och faktiska pinned OMNeT++/INET-resultat. PR #3 ska fortsätta Draft; ingen merge eller ny branch.


## Tillägg 2026-12-09 – visat mottagarantal och verklig INET-stress över 400 kabelhopp

Två tidigare kvarvarande verifieringsluckor behandlas nu **inom befintlig draft-PR #3** och med enbart den pinnade OMNeT++/INET-motorn.

### 1. Källsäker, tydligt avgränsad visning

`webapp/legacy/sim-kernel-replay.js` kräver nu att ett råverifierat `/cable-hops`-svar uttryckligen anger `receiverModuleArrivalsScope: displayedObservationsOnly`, att `receiverModuleArrivals` exakt motsvarar antalet visade objekt med `receiverModuleArrivalObserved=true`, att `truncatedForDisplay` är förenlig med `matchedHops` och att antal visade objekt är `min(400, matchedHops)`. Ett svar med tvetydig, motsägande eller felaktigt summerad evidens **avvisas**. UI-texten märker samtliga hoppar som hela loggens matchningar, men mottagarhändelser uttryckligen som **"bland de 400 visade"** vid en trunkering. Ingen receptionssiffra ges sken av att täcka osynliga hopp.

Ett nytt riktigt browser-smoke-kontrakt importerar den **faktiska modulens** `attachSimKernelReplay()` och kontrollerar dess fail-closed-beteende med **lokalt syntetiserade UI-svar**, tydligt åtskilt från ett faktiskt motorkörningsbevis. Det accepterar ett internt konsekvent 405/400/20-svar och avvisar felaktigt scope, felaktig mottagarsumma, felaktigt `truncatedForDisplay` och för få synliga objekt. Browser-smoke utan motor måste fortfarande avvisa varje påhittat live-API-bevis.

### 2. Ett obligatoriskt, källbundet, verkligt native-fall

Den tidigare bevisnivån innehöll ett source-only adversariellt test med 405 källbundna kabelhopp. De sex tidigare arkiverade riktiga native-matriskörningarna hade däremot högst **122 matchade kernelhopp** i en enskild testkörning. Detta var **inte** ett native-test av visningsgränsen. Ett nytt fall, `direct-link-high-volume-405plus`, kör nu den befintliga typen av tvåvärds Ethernet-kabel med **sex självständigt deklarerade INET PingApp-instansers verkliga trafik** på samma OMNeT++-tidslinje, utan manuell konstruktion av `.elog`.

Källgränsen kräver samma `elements`, `relations`, `simulation` och `inetOverrides` som det befintliga `direct-link-intact-baseline`. Endast exakt fem nya källfakta för `network.traffic.icmp@2` tillkommer, vilket ger totalt sex applicerade PingApp-instanser. Samtliga sex kontrolleras via individuella INET-scalar-rubriker. Det oberoende motoråterspelningsfallet kräver:

- `matchedHops > 400` i **riktig** INET eventlogg, efter att dess rå-SHA kontrollerats och scenariot verifierats mot pinnad INET-/OMNeT++-binär.
- Exakt 400 synliga `observations`, `truncatedForDisplay=true` och `receiverModuleArrivalsScope=displayedObservationsOnly`.
- Minst en kausalt korrelerad kernel-mottagarhändelse bland de synliga hoppen, utan påstående om full IP- eller appleverans enbart genom kabelspåret.
- Varje synlig fysisk kabelhopp måste tillhöra `access-cable`, utan extrapolerat eller gissat portpar.

Detta integreras som **82:a obligatoriska native-fallet** i den existerande `v3-fault-evidence`-sviten, inte som en oanmäld sidecar. `capabilities/engine-proof-coverage-v1.json` kräver nu 15 faktiska native-faultfall (upp från 14), och det generella revisionskontraktet `requiredFactCounts` verifierar explicit `network.traffic.icmp@2`, `ownerId=host-a`, `count=6` mot den ursprungliga källans kontrollerade fakta. Ett borttaget, flyttat eller ändrat ICMP-faktum gör att oberoende audit **underkänner** körningen; grinden kan inte passera genom att minska mängden verklig trafik i en påhittad rapport. Den totala pinnade motorförpliktelsen är nu **82 faktiska fall i 17 sviter**, med alla fallnamn obligatoriska.

**Statusgräns:** Dessa käll-, UI- och native-ändringar är ännu **inte** påvisade som godkända på sin nya slutliga commit förrän GitHub Actions har avslutat Static CI, real browser smoke, Linux-appbygge, pinned-native-matris och efterföljande rågranskning. Tidigare native PASS på `e6523b5b` gäller exakt den tidigare revisionen. Ingen protokollsimulering utförs i Python eller JavaScript. Full Packet Tracer-paritet, OSPF-utbildningsfidelitet och full paketvägsverifiering återstår som separata produktmål.


## Tillägg 2026-12-09 – livscykelsäker och exakt borttagning av kernel-gates och anslutningar

Efter att den föregående HEAD `ea519c60` hade klarat alla fyra GitHub Actions-grindar, inklusive **82/82** råreviderade native-fall och det verkliga högvolymsfallet med **722** källbundna kabelhopp, granskades de faktiska raderna `MD` (ModuleDeleted), `CD` (ConnectionDeleted) och `GD` (GateDeleted) i parserns bevismodell.

**Ny, konkret arkitekturbrist:** `sim/kernel_cable_hops.py` gjorde tidigare `gates.pop(key, None)` respektive `connections.pop(source_key, None)`. Det betyder att ett **påhittat, duplicerat eller aldrig etablerat** `GD` eller `CD` tyst godtogs i en annars rimlig eventlogg. Att en tidigare kabel blivit raderad fick inte innebära att omöjliga senare destruktionsnotiser godkänns i bevisläsaren.

**Avgörande upstream-begränsning från riktig motor:** Hämtad originalartefakt från pinned OMNeT++6.4.0/INET4.7.0-run `48312506337` på `ea519c60` innehåller sju verkliga `sim-kernel.elog`. I dessa förekommer **456 CD**, **304 GD** och i **152 CD / 304 GD** hade en associerad `MD` redan avregistrerat den levande identiteten före dess egna destruktionsnotiser. Exempel: `MD id 32` → `CD sm 32 sg 0` → `GD m 32 g 0`. Varje sådant försenat `CD/GD` motsvarade dock exakt en **tidigare observerad aktiv anslutning/gate**: noll föräldralösa eller dubbla sådana notiser hittades. Därför är det **fel att kräva att alla CD/GD omedelbart refererar till en live-anslutning/gate**; det skulle skapa falsk FAIL för riktig OMNeT++-nedstängning. Varken en uppfunnen fast parent/child-destruktionsordning eller en lös `pop(None)` duger.

**Korrigeringen i `dc86034c`:** vid `MD` pensioneras just de **förut levande** gate-identiteterna och deras incidenta anslutningskällor i två temporära tombstone-mängder, samtidigt som de genast tas bort ur det live-tillstånd som får legitimera `SH`. Ett efterföljande `GD` eller `CD` accepteras endast om det konsumerar en verklig live-identitet eller en sådan exakt pensionerad identitet **en enda gång**. Den vanliga `GD`-vägen pensionerar även borttagna incidenta anslutningar om ett sent `CD` dyker upp. En `CD` som kan vara både försenad destruktion från den gamla anslutningen och destruktion av en ny aktiv `CC` på samma numeriska källgate avvisas **som ambiguös**, inte använd för att förfalska fysiskt kernelbevis. En `GC` kan inte återanvända en fortfarande pensionerad men aldrig `GD`-bekräftad gate.

**Adversariella regressioner i `ecc71b9c`:** giltiga `MD→CD→GD`, `MD→GD→CD`, `CD→GD→MD` och `GD→CD→GC→CC`; avvisning för påhittad `CD`, påhittad `GD`, duplicerad `CD/GD` både före och efter `MD`, samt ambiguös sen `CD` efter ny `CC`. Detta är en generisk observatörsinvariant med källbunden fysiskt-kabelidentitet, inte ny INET-/protokollkod. Tombstone-mängderna har en övre gräns genom det existerande globala maxantalet eventloggrader.

**Bevisgräns:** De sex tidigare arkiverade plus det nya native-stressfallet användes som **historisk råkompatibilitetskontroll**; den korrigerade HEAD behöver sina egna faktiska Static CI, browser, Linux-build och pinned OMNeT++/INET-matris innan resultatet får kallas verifierat. `packetDeliveryVerified=false` för kabelbeviset kvarstår. PR #3 ska fortsätta Open/Draft och `main` ska vara oförändrad.


## Tillägg 2026-12-09 – EndSend-am/ag måste hänvisa till en existerande levande kernel-gate

Efter den native-gröna `912e4ed2` på [pinned OMNeT++6.4.0/INET4.7.0-run `48314979410`](https://github.com/Northsw-spec/Sim/actions/runs/48314979410) granskades `EndSend` (`ES`) som den sista nödvändiga länken i ett källbundet, fysik-kabelobserverat `BS→SH→ES`-bevis. Tidigare kontrollerade `sim/kernel_cable_hops.py` att `ES.am` och `ES.ag` var numeriskt korrekta och att mottagarevent och klockslag var rimliga, men **inte** att paret `(am, ag)` faktiskt fanns i den dynamiska mängden aktiva `GateCreated` (`GC`) vid `ES`.

**Verifierbar falsk evidensväg:** `BS` och `SH` kan vara legitima, men `ES am 4 ag 999` (icke skapad gate), `ES am 999 ag 21` (icke skapad modul), `ES am 3 ag 21` (gate-ID hos fel ägarmodul) eller en `GD`/`MD` som tar bort mottagargaten före `ES` kunde tidigare avsluta samma sändning och legitimera `matchedHops`. Att ett gate-ID är numeriskt är inte ett bevis för kernelns observerade gateidentitet.

**Rågrundning:** Jag öppnade sju omodifierade `sim-kernel.elog` i den bevarade GitHub Actions-originalartefakten **16291017351** på exakt tidigare `ea519c60`, inklusive scenariot med **722** verkliga källbundna kabelhopp. De innehåller **29 838 ES** totalt; **17 045** av dem har explicit `am/ag` och samtliga **17 045** hänvisar till en aktiv gate som tidigare har skapats med `GC` och inte raderats med `GD`/`MD`. Övriga **12 793 ES** saknar `am/ag` och är därmed **inte automatiskt** evidens för en fysisk kabelleverans; parsern kräver sedan tidigare `am/ag` för `ES` på någon deklarerad, matchad `SH`. Rådatakontrollen är **historisk kompatibilitetsanalys**, inte native-PASS för den nya HEAD.

**Rättningen i `e4686a77`:** innan en matchad `SH` får sin `ES` godkänd krävs `(arrival_module, arrival_gate) in gates`. Gateidentiteten är paret **(modul-ID, gate-ID)**, inte gate-ID ensamt. Det är en nödvändig observerad kernel-gate, **inte** i sig ett paketleveransbevis. Den tidigare livscykelhanteringen av `MD/GD/CD` används, inklusive legitima sena `CD/GD` men utan att pensionerade gates kan bekräfta ny leverans.

**Regressionerna i `09e796d4`:** negativt för okänd `ES.ag`, okänd `ES.am`, korrekt numeriskt gate-ID i fel mottagarmodul, `GD/MD` före `ES`, samt samma validering i det 405:e (icke visade) hoppet. Positivt för en levande mottagargate i en nästlad `EthernetMac` under destinationen – en legitim `ES` behöver inte avslutas på enhetens yttre `ethg`-gate. De äldre positiva mottagartesterna har uppdaterats med motsvarande verkliga `GC` för en intern gate.

**Bevisgräns:** `matchedHops` indikerar fortfarande bara source-bunden kernel-SendHop på kanonisk deklarerad fysisk kabel. Det innebär inte `packetDeliveryVerified=true`, inte ICMP-svar, och inte app- eller IP-leverans. Nya ändringar kräver Static CI, browser, Linux-build, faktisk pinned OMNeT++/INET-matris och hash-bunden offline-raw-replay på exakt slutlig HEAD. PR #3 ska fortsätta Draft; ingen ny branch, PR eller merge.


## Tillägg 2026-12-09 – ett EndSend-gate-ID är inte en tillräcklig mottagaridentitet efter GD → GC

På föregående fullt native-verifierade HEAD `0471c34c` krävde `sim/kernel_cable_hops.py` att mottagargaten `ES(am, ag)` var registrerad och levande **vid EndSend**. Den senare kausalt matchade `E`-händelsen kunde däremot fortfarande godkännas baserat på `E.m`, meddelande-ID, kausalt event, exakt planerad simuleringstid och fortfarande levande mottagarmodul **utan att samma gate-instans var kvar**. Därför kunde syntetiskt manipulerad `ES → GD → E` eller `ES → GD → GC(samma m/g och samma namn/riktning) → E` påstå en korrelerad kernel-mottagarhändelse som den ursprungliga `ES`-gaten inte längre kan styrka.

### Korrigering i samma PR #3

- I `GC` tilldelas varje **faktiskt aktiv gate-inkarnation** en ny intern identitets-token (`object()`), separat från dess numeriska `(moduleId, gateId)`. `GD` och `MD` pensionerar token samtidigt som den aktiva gaten tas bort. Ett `GD → GC` med återanvänt gate-ID får därmed **annan inkarnation**, även om gate-namn/index/riktning är identiska. Den aktiva token-kartan är begränsad till aktuellt levande gates och behöver inte behålla all historik.
- Vid en source-bunden `BS → SH → ES` sparas mottagargatens **faktiska token vid ES** tillsammans med mottagarmodul, gate-ID, planerad tid och visad kabelobservation i den redan begränsade `pending_receivers`. Vid senare `E` krävs **objektidentitet** mellan ES-token och fortfarande levande gate-token, utöver tidigare kontroller. En kollision i numeriskt gate-ID kan då inte godkännas.
- Ett nytt regressionsprov bygger ett giltigt nästlat `EthernetMac`-mottagarfall och jämför: oförändrad gate ger **1 korrelerad kernel-mottagare**, `ES → GD → E` ger **0**, `ES → GD → GC(samma gate-ID) → E` ger **0**, medan en orelaterad gate-/kabelborttagning mellan ES och E inte får förstöra legitim historisk mottagning (**1**). En `GD` efter faktisk `E` får heller inte retroaktivt ta bort den redan verifierade kernel-dispatchen.

### Verifieringsgräns

De sju historiska original-`sim-kernel.elog` från den pinnade native-matrisen på `ea519c60` granskades tidigare: alla **17 045** `ES` med `am/ag` följdes av kausala `E`-händelser utan en mellanliggande gate-borttagning eller inkarnationsbyte. Detta är positivt kompatibilitetsunderlag, **inte** ett separat motor-PASS för denna nya SHA. Den nya ändringen måste bevisas av Static CI, webbläsartester, Linuxbygge och verklig pinned-OMNeT++/INET-matris på exakt slutlig HEAD. Den gör inte `packetDeliveryVerified=true`, påstår inte IP-/app-leverans, inför ingen ny protokollsimulering och ändrar inte den exekverande INET-kärnan.

**Samma PR #3 Open/Draft, branch `feature/protocol-neutral-domain-v3`, ingen ny PR, ingen merge, `main` oförändrad.**


## Tillägg 2026-12-09 – isolerad applikationsleverans får inte tillskrivas ett tvetydigt arkiverat källdokument

Efter den fullständigt grönmarkerade revisionen `76056940` (795/795 Python, browser, Linux-build, **82/82** pinned native-fall) flyttades adversariell granskning från kernelns kabelhopp till **protokoll-/applikationsbevisets källägare**. `sim/verified_isolated_probe.py` är gemensam gräns för verifierad `PingApp`-reply-observatör och ARP-räknare från oberoende SHA-verifierade OMNeT++-`.sca`. Dessa två observatörer gör olika påståenden och skall inte likställas med fysiska kabelhopp.

### Rotorsak och felväg

`prepare_icmp_probe()` kontrollerar att den uppmätta källvärden är en explicit INET `StandardHost` med **exakt en dokumenterad IPv4-adress på exakt valt interface** och att destinations-IP hör till **exakt en annan** dokumenterad enhet. Den genererar en isolerad `network.traffic.icmp@2` med en explicit `destination`-referens till den enheten.

Vid senare självständig tolkning av arkiverade `PingApp`-/ARP-skalärer kontrollerade däremot `validate_isolated_probe_source()` enbart att **valt port-ID** hade en IPv4 och att **strängen** i PingApp-faktats `destinationAddress` stämde mot körbindningen. Det räckte alltså med ett strukturellt giltigt men semantiskt tvetydigt v3-dokument för att tillskriva skalärer fel mål eller en viss källa fast samma värd hade ytterligare IPv4 på annan port. En `destination`-referens kunde peka på en annan, korrekt typad men felaktig enhet utan att kontrollen reagerade.

### Genomfört inom befintliga PR #3

- [`fbfb9c54`](https://github.com/Northsw-spec/Sim/commit/fbfb9c54185f203e80f5953b3e293e681370d6f5): Återvaliderar **samma isoleringskontrakt** vid oberoende evidence-boundary som när `prepare_icmp_probe()` först konstruerar källdokumentet. Källan måste vara INET `StandardHost`; alla dess dokumenterade interface-IP:n räknas och exakt en är tillåten, ägd av det deklarerade källinterfacet. Destinationsreferensen måste vara den enda `destination`-referensen och dess `targetId` måste peka på den enda **annorlunda** enhet som äger källfaktats deklarerade destinations-IP. Flera IPv4-fakta med samma destination räcker inte. Ingen syntetisk ping, ARP-session eller härledd kabelväg introduceras.
- [`b26e9a05`](https://github.com/Northsw-spec/Sim/commit/b26e9a058f4d0fc53ada103f08eeb38c6a7cddaa): Negativa källtester med strukturellt giltiga v3-grafer: ombindning av destination till källvärden, extra IPv4 på en ytterligare dokumenterad källport och duplicerat destinations-IP-faktum. Både `summarize_verified_ping_app()` och `summarize_verified_arp_counters()` måste vägra tillskriva samma `.sca` felaktig källa eller destination. Positivt korrekt tidigare `PingApp`-fall förblir tillåtet.

**Tydlig bevisnivå:** En riktig `PingApp`-`pingRxSeq:count` från den exakta källapplikationsmodulen kan styrka antalet rapporterade **applikationssvar**, men inte hela nätverksvägen, paketidentitet, per-request-pairing, RTT eller användartillämpad TTL. ARP-endpoint-räknare verifierar inte en ARP-session eller ett cachetillstånd; kernelns `BS→SH→ES→E` verifierar bara källbundet kabelhopp och korrelerad kernel-modulmottagning. Påståenden skall fortsätta vara separerade.

**Krav för ny HEAD:** Nya Static CI push + PR, riktiga browser smoke, Linux-appbygge och fullständiga pinned OMNeT++/INET-matris måste passera på **exakt** sista commit, och den nya originalartefakten måste kontrolleras innan någon ny native-PASS påstås. Tidigare `76056940`-grönt får inte ärvas till ny SHA. PR #3 förblir Open/Draft; `main` orört; ingen ny branch, PR eller merge.
