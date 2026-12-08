# Sim – en värd, flera typade protokollapplikationer

Datum: 2026-12-06 · PR #3 (Draft).

## Arkitekturfel som åtgärdas

Tidigare emitterade `network.traffic.icmp@2`, `network.traffic.udp-echo@1`
och `network.traffic.tcp-session@1` samtliga råa
`numApps=1` och `app[0]`. Trots att varje protokoll separat kunde
bevisas i pinned INET var samtidig trafikkörning på *samma*
enhet inte korrekt modellerad. Adaptrarnas ägarskap över samma
INI-resurs krockade.

## Komposition utan ny nätverksmotor

`GraphBindingContract.emits_host_apps` deklarerar en särskild
versionerad kapabilitet. Alla källskapade host-appar granskas mot originalfakta via
`sim/host_app_composition.py`, även på värdar med **en enda** app.
När minst två explicita app-fakta finns på samma värd, även från samma
adapterfamilj, aktiveras dessutom en gemensam INET-slotkomposition:

1. Varje adapter renderar en separat, versionsbunden temporär
   `numApps=N`-bundle med exakt en `app[i].typename` per
   app, och tillåts endast skriva sina deklarerade INI-parametrar.
2. En djupkopierad, oberoende `EngineIR` granskas för otillåtna
   ändringar. Validerade nytillkomna bundles avskiljs från
   inställningsvektorn utan att råa ursprungsinställningar ändras.
3. Efter alla beroenden genereras ett samlat `numApps=N` och
   en egen `app[i]`-konfiguration för varje adapter i stabil
   adapter-ID-ordning.
4. Saknade eller extra appar, råa app-overrides, dubbla parametrar,
   icke-kanoniska indexalias såsom `app[00]` respektive `app[٠]`,
   index utanför `numApps` och fler än 16 appar per värd avvisas.
   Den slutliga `EngineIR`-valideringen görs efter platstilldelning.

Ingen app-process simuleras av Python. Den faktiska
PingApp/UdpBasicApp/UdpEchoApp körs i OMNeT++/INET 4.7.0.
Värdarnas port-/routingkontrakt och gemensamma simuleringsklocka
är oförändrade.

## Acceptans

Källtester kontrollerar att dokumentordning inte flyttar
app-slots, att tidigare single-app-projekt är kompatibla,
att felaktiga bundles avvisas och att råa expertinställningar
aldrig omindexeras i smyg.

`tools/run_v3_multiapp_integration.py` kör ett positivt och
ett OSPF-area-mismatch-fall på samma StandardHost, och kräver
faktiska INET-scalars från **både** `app[0]` och `app[1]`
plus fristående råevidensreplay. PASS får endast påstås på
exakt commit vars motorarbetesflöde är grönt.

## Öppen begränsning

ICMP@2 kan nu emittera flera instanser på samma host,
med sortering på stabil faktidentitet och högst 16 samtidiga
applikationer per host. UDP@1/TCP@1 har ännu kontraktet
högst en källa eller lyssnare per adapter/värd.
Dynamiskt skapade applikationer, generella socket-API:er
och full CLI-/fabrikatsbeteende är fortfarande separata
kommande kontrakt, inte dolda genvägar.

## Tre samtidiga protokollapplikationer – fortsatt prövning

Den gemensamma kompositionsgrinden prövas även med **tre**
separata source-appar på samma StandardHost:
`PingApp`, `TcpSessionApp` och `UdpBasicApp` i
deterministisk ordning. Den andra värden kör både
`TcpEchoApp` och `UdpEchoApp`, vardera med explicit
lyssnarport och eget `app[i]`-index.

`tests/test_host_app_composition.py` kontrollerar
all INI-platstilldelning, även simultana source- och
service-kontrakt. Det tredje verkliga nätverksfallet
i `tools/run_v3_multiapp_integration.py` kräver
sju separata skalärer som bevis för faktiskt skickad
och mottagen ICMP-, UDP- och TCP-trafik.
Fallet får endast godkännas när pinned motor-CI
på **exakt granskad SHA** har verifierat råevidensen.

## Flera instanser av samma protokoll

`network.traffic.icmp@2` stöder nu flera explicita
och självständiga PingApp-fakta per StandardHost.
Adaptern sorterar varje faktas stabila ID och skapar
en preliminär `numApps=N`, där varje app har en egen
`app[i].typename`, mål-IP och tidsfönster.
Den generiska host-kompositorn avvisar saknade
app-index, dubbeldefinitioner och otillåtet `numApps`;
den tilldelar ett enda slutligt totalt antal
och stabila förskjutningar mellan protokolladaptrar.

Två verkliga engine-fall testar **två samtidiga PingApp
och en UDP-klient på samma värd** med en UDP-ekoserver
på målet, både korrekt OSPF och area-mismatch.
Båda ICMP-apparna och UDP-trafiken måste ha
separata skalärer i samma körning och rå evidensreplay.
Varje senare kodändring kräver en ny motorverifiering på exakt
SHA; äldre godkända körningar kan inte återanvändas som bevis för
den aktuella revisionen.

## Källbundet revisionsskydd för app-bundles (2026-12-08)

Varje registrerad host-app-renderer måste producera exakt en
applikation per författat typed app-faktum på *varje* berörd värd,
inte endast vid kombinerade adapterfamiljer. Före själva slotkompositionen
kontrolleras varje bundles `numApps`, deklarerade `app[i].typename`,
parametervägar och att rätt adapter har levererat rätt antal appar.

Provisoriska slotindex måste vara **kanoniska ASCII-decimaltal**
utan inledande nollor. Exempelvis kan `app[00].destAddr`
annars normaliseras till samma slutliga inställning som
`app[0].destAddr`. Unicode-decimalsiffror som `app[٠]` godtas
inte heller. Samma strikt validerare används vid insamling och
slutlig multiapp-omindexering, även när komposition anropas direkt.

Dessa kontroller avser source-only-falsifikation av kompilatorfel.
Korrekt protokollbeteende, paketleverans och maskinnära
regressioner måste fortfarande verifieras i pinned
OMNeT++/INET 4.7.0 på **exakt HEAD**.

## Per-faktum-semantik för app-typ och parametrar (2026-12-08)

En giltig `numApps` och kanoniska `app[i]`-index garanterar inte
att rätt typ och värde har emitterats. De registrerade
host-app-adaptrarna har därför ett separat, versionsbundet
`app_source_contract` som byggs direkt från ursprungliga
typed app-fakta **innan** någon renderer körs. Central kompilering
jämför sedan exakt varje adapters råa, provisoriska slot-fält med
den frysta ursprungsprojektionen.

De första granskade kontrakten täcker alla hittills körbara
host-app-fakta i INET 4.7.0: ICMP PingApp @2, UDP source/echo @1
samt TCP session/echo @1. Varje slot måste ha rätt `typename`
och exakt rätt fältnamn/värden: destination och port,
tidsparametrar, meddelandelängd respektive TCP-bytes, med de
versionsbundna format som INI-kompilatorn kräver. Extra eller
borttappade app-fält underkänns med
`INVALID_APPLICATION_SEMANTICS`, oavsett om värden har
en eller flera appar. Flera ICMP-fakta binds till deterministiska
index via faktats stabila ID.

Den centrala verifieraren innehåller inga hårdkodade
protokollnamn eller INET-apptyper. Nya host-app-adaptrar får
inte markera `emits_host_apps=True` utan en separat registrerad
source-kontraktfunktion. Ingen trafik simuleras av Python.
Källtesternas adversariella mutationer är **inte** ett native
engine-bevis; varje ny HEAD måste först passera den pinned
verkliga OMNeT++/INET-matrisen innan dess beteende kan påstås.

## Typstrikt källsemantik (2026-12-08)

En djup jämförelse via vanlig Python-likhet är inte tillräcklig
för att bevisa att INET får exakt rätt NED-parametertyp.
Exempelvis gäller `True == 1` och `1234.0 == 1234` i Python,
trots att INET:s UDP/TCP-portar deklareras som `int`.
Den källbundna semantikgrinden använder därför en
**rekursiv jämförelse av både exakt JSON-värdetyp och värde**:
först `type(actual) is type(expected)`, därefter kontroll av
nycklar, listor och underliggande värden. Numeriska alias kan
inte smita igenom ens som nästlade element.

Adversariella regressioner injicerar boolesk UDP-destinationsport
i stället för heltalet 1, flyttal i stället för heltalsportar
för både UDP-lyssnare och TCP-klient samt felaktiga nästlade
värdetyper. Dessa är källkodstester av kompilatorns fail-closed-grind,
inte påståenden om validerad native paketsimulering.

Underlag: Python 3.12 `bool` är en `int`-subklass och jämförs
numeriskt med 0/1; INET 4.7.0 deklarerar
`UdpEchoApp.localPort` och `TcpEchoApp.localPort` som `int`:
https://docs.python.org/3.12/library/stdtypes.html
https://inet.omnetpp.org/docs/4.7/api/types/inet.applications.udpapp.UdpEchoApp.html
https://inet.omnetpp.org/docs/4.7/api/types/inet.applications.tcpapp.TcpEchoApp.html
