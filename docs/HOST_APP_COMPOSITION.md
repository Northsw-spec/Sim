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
versionerad kapabilitet. Bara när minst två **skilda** explicit
registrerade adapterfamiljer förekommer på samma host aktiveras
`sim/host_app_composition.py`:

1. Varje adapter renderar en separat, versionsbunden temporär
   `numApps=N`-bundle med exakt en `app[i].typename` per
   app, och tillåts endast skriva sina deklarerade INI-parametrar.
2. En djupkopierad, oberoende `EngineIR` granskas för otillåtna
   ändringar. Validerade nytillkomna bundles avskiljs från
   inställningsvektorn utan att råa ursprungsinställningar ändras.
3. Efter alla beroenden genereras ett samlat `numApps=N` och
   en egen `app[i]`-konfiguration för varje adapter i stabil
   adapter-ID-ordning.
4. Avsaknad av bundle, rå app-override, dubbla parametrar,
   alias till `app[1]` i ett provisoriskt kontrakt och fler
   än 16 apps per host avvisas. Den slutliga `EngineIR`-valideringen
   görs först när alla settings har fått bestämda platser.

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
Fallet är **inte godkänt** förrän pinned motor-CI
på samma SHA har verifierat dem och råevidensen.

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
Dessa nya fall är öppna tills pinned CI på aktuell
SHA är grönt.
