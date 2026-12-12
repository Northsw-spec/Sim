# Typad ICMP-trafik @2 – pinnad INET 4.7.0

network.traffic.icmp@2 binder explicit destinationAddress, destination,
startTime och stopTime till riktig INET PingApp. Python och legacy-gränssnittet
implementerar inte ICMP-forwarding och får inte hitta på paketleverans.

## Versionerat app-ägarskap

- Adaptern stödjer flera ICMP-trafikfakta per StandardHost, upp till gränsen
  MAX_TYPED_APPS_PER_HOST. Stabil faktaordning ger bestämda preliminära app[i].
  Komposition med UDP/TCP sker endast via host_app_composition och dess
  explicita ägarskapskontroller.
- Destinationens IPv4 måste vara källfaktabunden till rätt målenhet och
  simuleringstiderna ligga inom dokumentets körfönster. Överlappande
  app- eller INI-auktoritet avvisas innan körning.
- network.traffic.icmp@1 är fortfarande dokument-only och körs inte som @2.

## Isolerad ICMP-probe i legacy-UI

En tillfällig NetworkDocument v3-kandidat skapas med en ICMP-trafikpost.
Befintliga network.traffic.*-fakta utesluts från kandidatens belastning,
men användarens sparade dokument ändras aldrig. Källgränssnittet måste
ha en enda dokumenterad IPv4-adress och målet vara entydigt identifierat.
Begärda TTL-värden tillämpas ännu inte av PingApp-bindningen; en
uttrycklig bekräftelse krävs.

API-svaret för /api/runs/{id}/icmp-replies tillåts endast för en avslutad,
källbunden motorprobe vars originalfiler har verifierats oberoende.
Kontrollen kräver exakt en Pings sent- och en pingRxSeq:count-post
på den **fullständiga, kompilerade** modulsökvägen
SimNetwork_<hash>.<node>.app[0] (rotnodens instansnamn i .sca,
inte det paketkvalificerade NED-typnamnet), samt exakt en PingApp
INI-bindning för källans app[0]. Saknade, dubbla, icke-kanoniska,
felaktiga, negativa eller orimliga räknare och symboliska länkar
till skalärfilen avvisas. Den exakta källmodulen och .sca-filens
SHA-256 visas i UI.

**Bevisgräns:** Dessa INET-applikationsräknare visar observerade
pingförfrågningar och ekosvar, inte komplett paketväg, individuellt
matchade request/reply, RTT, tillämpad TTL, ARP eller DHCP.
Kernel SendHop är en separat fysisk kabelobservation, inte en
protokollspårning.

## Kvarstående arkitekturacceptans

Verkliga OMNeT++/INET-motorfall och oberoende råevidensreplay krävs på
exakt aktuell HEAD. Motorbundna ARP-/DHCP-sessioner behöver egna
typade kontrakt, observatörer och positiva/negativa motortester.
ICMP-räknare får inte lyftas till ARP-/DHCP-bevis. Denna begränsade
funktion bevisar inte Cisco Packet Tracer-paritet eller vendor-fidelitet.

## Verkliga ARP-räknare som separat begränsad observation

Den verifierade isolerade ICMP-probens ursprungliga .sca används även för att
läsa fem exakta INET 4.7.0-räknare från källnodens respektive målnodens
ipv4.arp-modul: arpResolutionInitiated:count, arpResolutionCompleted:count,
arpResolutionFailed:count, arpRequestSent:count och arpReplySent:count.
Käll- och målidentitet hämtas från validerade v3-fakta, inte från topologins
visuella avstånd. Modulnamn matchas exakt och duplicerade, saknade delar,
ogiltiga eller orimligt stora skalärvärden underkänns. Om en nod saknar
samtliga ARP-skalärer rapporteras NOT_OBSERVABLE, aldrig automatiskt noll.

Det är **inte** ett ARP-sessionstest. Dessa räknare är per INET-nod och
bevisar inte vilken port eller IPv4/MAC-granne som var inblandad, att en
viss request parats med en viss reply eller en fullständig paketresa.
En faktisk motorbunden ARP-session fordrar ytterligare rå paket-/signalbevis.

## Separation av ICMP- och ARP-observationer (2026-12-07)

Tidigare exponerades ARP-räknarna som ett fält i svaret för
`/api/runs/{id}/icmp-replies`. Detta var fel gräns: partiell eller ogiltig
ARP-telemetri kunde därmed göra ett annars verifierat ICMP-svar oåtkomligt.
Nu finns två **oberoende** käll- och resultatbundna läsoperationer:
`/api/runs/{id}/icmp-replies` för PingApp-räknare och
`/api/runs/{id}/arp-counters` för native INET ipv4.arp-räknare.
Båda använder `sim/verified_isolated_probe.py` för samma exakta
v3-källa, kompilerade NED/INI-instans, `.sca`-läsning och
applikationsidentitet, men respektive protokollobserverare har sin egen
positiva/negativa giltighetskontroll. Backendens gemensamma
`SimState._observed_isolated_icmp_probe` återverifierar oberoende
run-manifest, ursprungsdokument, råfilernas SHA-256 och motorkällan
före varje användning. Resultaten får inte höja varandras bevisnivå.

Legacy-gränssnittet har separata knappar och kvitton. Varken ARP-räknarna
eller PingApp-räknarna bevisar en unik ARP-session, L2/L3-paketspårning,
parad ICMP request/reply, TTL eller RTT. Underkänd ARP-källa avvisar
ARP-vyn **utan** att underkänna redan verifierade ICMP-värden; motsatsen
gäller också. Den verkliga positivgrinden för intakt direktlänk är
fortfarande obligatorisk för ARP på exakt versionslåst INET-motor.

## Rawfilernas check→parse-integritet (2026-12-07)

Tidigare verifierade API-flödet `.sca`-filens SHA-256 med `read_bytes()`
men öppnade därefter **samma filväg igen** vid scalar-tolkning. Om filen
byts ut mellan läsningarna kunde råevidens och observation skilja sig.
Båda observerarna tar nu i API-sammanhang emot exakt samma **immutabla
byte-snapshot** vars SHA-256 kontrollerats. `sim.sca.parse_scalars_bytes`
är en begränsad, strikt UTF-8-variant av samma parser. Path-varianten
kvarstår för fristående källtester, inte för verifierat API-bevis.
Negativa tester förbjuder återöppning av redan hashad scalarfil.

## Native INET ARP-signalers tidsstämplade observationsnivå (2026-12-07)

INET 4.7.0 Arp.ned registrerar `arpRequestSent` och `arpReplySent` som
`vector(packetBytes)`. OMNeT++ .vec innehåller då riktiga eventnummer,
simuleringstid och paketstorlek för en exakt motormodul. Den generella
vector-parsern godtar nu dessa, och andra protokollsignalser med **exakt**
`:vector(packetBytes)`-suffix, som packet-sample-telemetri. Detta är
ett protokollneutralt tillägg; det lägger INTE in en Python-ARP-motor.
En signal räcker inte för att bevisa en specifik fråga/svar-session,
MAC-adress, IP-granne, vilken port som användes eller end-to-end-leverans.
De motorverifierade .vec-byten förblir enda underlaget för tidslinjen.

Källor: https://inet.omnetpp.org/inet/docs/4.7/api/files/src-inet-networklayer-arp-ipv4-Arp.ned.html
samt https://doc.omnetpp.org/manual/appendix-result-file-formats .

## Grund för rå Ethernet-PCAP (2026-12-07)

`sim/pcap.py` tillför en bounded, strict raw byte-läsare för klassisk PCAP
med Ethernet DLT 1 och ARP opcode 1/2, inklusive upp till två VLAN-taggar.
Parsern accepterar inte PCAPng, okända länklager, korta fångade ramar eller
felaktiga fångstlängder. Den rapporterar källramens MAC-/IPv4-fält,
simuleringstid från inspelningsfilen och rå paketlängd, inte härledda
protokollsessioner. Den är *källkodstestad*, men en faktisk motorproducerad
PCAP och dess bindning till en INET-port är ett separat beviskrav och får inte
deklareras av parserns enhetstester.

## Opt-in Ethernet-PCAP-konfiguration (2026-12-07)

`compile_document(..., record_pcap=True)` aktiverar nu INET 4.7.0:s
egna `NetworkInterface.pcapRecorder[0]` för högst åtta uttryckligt
bundna `ethg[i]`-portar. Filformatet är klassisk Ethernet-PCAP,
inte PCAPng; varje inspelningsport får en unik, deterministisk fil i
resultatkatalogen. När flaggan är av lämnas alla NED-/INI-svar identiska.
Detta är en **opt-in motorkonfiguration**, inte ännu ett bevis för att
verifierad rå-PCAP skapats; den faktiska motorkörningen och manifeståterläsningen
ska testas och kunna underkännas oberoende av källkodstester.

## PCAP och oberoende motoråterläsning

`tools/run_scenario.py --record-eventlog --record-pcap` opt-in aktiverar
endast den kompilerade portuppsättningens INET-PcapRecorder. Körmanifestet
innehåller `pcapCaptureRequested`, `pcapCaptures`, `pcapObservations`
och `pcapError`. Varje inspelad PCAP måste vara klassisk Ethernet-PCAP,
på exakt förväntad filväg och ha rätt hash och tolkat innehåll.
`tools/verify_evidence.py` kompilerar åter NED/INI med samma flagga,
avvisar saknade/extra PCAP-filer och återtolkar dess råbytes självständigt.
Utan opt-in är PCAP-filer förbjudna i verifierbar körning.
Utebliven fångst leder till **underkänt bevis**, inte påhittad trafik.

## Explicit användarval och verifierat PCAP-API

Den isolerade ICMP-probens valfria booleska `captureEthernetPcap` är
**avstängd från början**. Enbart källbunden ICMP-probe får begära inspelning,
och källkoden avvisar fler än åtta versionsbundna Ethernetportar innan
någon motor startas. Godkänd förfrågan (202) är ingen paketobservation.
`GET /api/runs/{id}/ethernet-pcap` kräver självständigt godkänd motorkörning,
hashad dokumentkandidat, exakt källrevision, manifest- och råfilshash
samt återtolkade, porterade PCAP-ramar. Legacy-gränssnittet erbjuder en
uttrycklig checkbox och visar endast verifierade MAC-/IP-ARP-råfält.
Ingen individuell session, grannskapsrelation, framkomlighet eller paketväg
får härledas ur råfältet.

## Identiska ARP-råbyte vid två faktiska INET-portar (2026-12-07)

Fältet `frameSha256` beräknas över **hela inspelade Ethernetramens råbyte**
utan att rekonstruera något paket. När exakt **två** olika, hashkontrollerade
Ethernetportars PCAP-filer finns jämförs synliga ARP-ramars hashvärden.
En ram måste förekomma **exakt en gång per inspelningspunkt** för att
presenteras som ett matchande bytefingeravtryck. Källmoduler och
simuleringstider följer de riktiga PCAP-källorna. Det betyder endast
**identiska inspelade råbyte på två portar**. Det bevisar **inte** ett unikt
paketobjekt, riktningen över en kabel, fullständig nätverksväg, ARP-session
eller applikationsleverans. Duplicerade bytefingeravtryck underkänns som
unik jämförelse. Om fler eller färre än två fångstpunkter finns rapporteras
`NO_TWO_PORT_BYTE_COMPARISON`, inte gissade par.

## Exakt källport och full ram vid bytejämförelse

`pcapCaptures[].sourcePortId` måste komma från den kanoniska v3-portens
uttryckliga `ethg[i]`-bindning. Opt-in tillåts inte för äldre schemas
utan samma källportkontrakt. När exakt två olika portar har samma
ARP-ramhash och ramen inte är PCAP-trunkerad visas dessutom relationens
kanoniska kabel-ID **endast om** originaldokumentet deklarerar en
direkt fysisk länk mellan dessa två port-ID:n. Det är en källrelation,
inte ett observerat kabelhopp eller en tillverkarberoende vidarebefordran.
En fångad ramprefix med `capturedBytes < originalBytes` kan inte
presenteras som ett fingeravtryck över hela originalramen.

## Generellt begränsat bytebevis per deklarerad v3-kabel

`compare_declared_cable_arp_capture_bytes(captures, document)` kopplar
ihop för varje *uttryckligen deklarerad* `network.physical-link`
de två inspelningsportarna (kanoniska v3-port-ID). Om ett fullständigt
ARP-Ethernet-ramfingeravtryck finns **exakt en gång på varje port**,
rapporteras en råbyte-match märkt med kabel-ID och de båda råa
simuleringstiderna. Jämförelsen fungerar för upp till åtta fångstportar
och hanterar varje kabel separat; en sammanhängande väg, riktning,
switchbeslut, leverans och ARP-session **härleds inte**.
Endast de först sparade högst 500 ARP-ramarna per fil jämförs,
och `truncatedForDisplay` redovisas om observationer uteslutits.

## Flera kablar i verklig INET-topologi (motortest)

Den redan kända positiva `vlan-rstp-icmp-positive`-topologin har två
StandardHost-värdar, två INET EthernetSwitch och tre explicita
Ethernetkablar. Motormatricen begär nu separat PCAP på var och en av de
sex Ethernetportarna och kräver en oberoende SHA-256-återläsning.
Minst två av de tre deklarerade kablarna måste ha observerade kompletta,
unika ARP-råbyte vid båda ändarna. Detta är **inte** ett påstående om
att en switch valde en viss route eller att paketet nådde slutprogrammet.
Om inspelaren inte fungerar på en verklig switchport måste motortestet
underkännas och bindningen rättas; provet får aldrig ersättas av en
härledd topologisk väg.

## Säkerhetsrättning för körägd INI-konfiguration

En kodgranskning hittade att `_validate_runner_owned_result_options`
normaliserar varje inställningssegment med `casefold()`, medan tidigare
spärrlistan innehöll CamelCase-nycklar för PCAP. Spärrlistan innehåller nu
endast redan normaliserade namn och inkluderar även `record-eventlog`
och dess utfil/size-parametrar. Användarens explicita råa
`inetOverrides.settings` får aldrig tilldela `recordPcap`,
`pcapRecorder`, `pcapFile` eller eventloggparametrar; de hör till
körhanteraren och källverifieringen. Negativa källtester prövar olika
skiftlägen och hela nästlade parametrar.

## Faktiska IPv4-/ICMP-Echo-headers (RFC 791 / RFC 792)

`sim/pcap_icmp.py` tolkar nu **samma SHA-256-verifierade,
immutabla klassiska Ethernet-PCAP-byte** som ARP-fångsttolkaren.
Endast kompletta, icke-fragmenterade IPv4-datagram med korrekta
IPv4- och ICMP-checksummor kan bilda en Echo Request (typ 8, kod 0)
eller Echo Reply (typ 0, kod 0). Varje observation innehåller
IP-källadress/måladress, IP-TTL **observerad vid fångstporten**,
ICMP-identifierare och sekvensnummer, payloadhash och källfilens
råa simuleringstid. Fragment och ofullständigt fångade datagram
används aldrig för Echo-tolkning.

För en enskild, uttryckligen källbunden PCAP rapporteras separata
**headerkandidater** när en request och en reply har omvända IP-adresser,
samma ID/sekvens, exakt samma payloadhash, samma ordnade VLAN-ID:n
**och samma VLAN-tagtyper (TPID: 802.1Q/802.1ad)**, korrekt tidsordning och
vardera identifieras unikt. PCP/DEI-prioriteringsbitarna ingår inte i
VLAN-identiteten och behöver inte överensstämma. En reply över en annan
VLAN-kontext kan vara legitim i ett routat nät men kräver annan kausal
bevisning; denna begränsade rubrikjämförelse får inte gissa en sådan
relation. Replays, dubbletter och olika sekvensnummer
får inte fabricera ett par. Detta bevisar INTE en unik kausal
paketresa, all packets delivered, att formulärets TTL-värde har använts
eller RTT. Positiv riktig motorgrind kräver sådana native Echo-headerbyte
från INET 4.7.0; enbart källkodstester ger inte motorbevis.

Specifikationer:
https://datatracker.ietf.org/doc/html/rfc791
https://datatracker.ietf.org/doc/html/rfc792

## Checksumverifierad ICMP Echo-byteobservation på deklarerad kabel (2026-12-07)

`sim.pcap_icmp.compare_declared_cable_icmp_echo_capture_bytes` jämför
**hela Ethernetramars SHA-256** och konservativt validerade IPv4- och
ICMP-checksummor mellan inspelningar på båda ändarna av samma deklarerade
`network.physical-link`. Jämförelsen inkluderar ICMP identifierare,
sekvens, exakt payload-hash och VLAN-fält; dubbletter gör matchen tvetydig
på den kabeln. Om de inspelade ekoposterna är ofullständiga (fler än
500 ramar i ett synligt prefix, eller `captured_len < original_len` i en
enskild PCAP-post) underkänns unik jämförelse genom
`comparisonComplete=false` och noll konstaterade unika bytematcher.

`IDENTICAL_CHECKSUM_VALID_ICMP_ECHO_BYTES_ON_DECLARED_CABLES_ONLY` betyder
**identiska bytes observerade på två deklarerade kabelportar**, inte att
samma pakets identitet, riktning, kausala leverans, routerförmedling,
request/reply-parning eller RTT har bevisats. Den verkliga INET-grinden
kontrollerar konkreta råbytesjämförelser på direktlänk och tre VLAN-
/RSTP-kablar, med hashade original-PCAP som underlag.

Protokollspecifikationer: RFC 791, RFC 792 och RFC 1071.

### Delvis fullständiga, oberoende kabelobservationer

För flera fysiska kablar gäller `comparisonComplete=false` om **minst en**
kabeländas ICMP-källa är ofullständig. `incompleteCables` anger antalet
sådana kablar, medan `rawFrameByteMatches` fortfarande får redovisa
faktiskt kompletta, unika råbytesobservationer på **andra, oberoende**
kablar. UI får inte nollställa dessa eller överdriva dem till ett helt
verifierat nätverk. Ingen paketleverans eller väg bevisas.


## PCAP-evidens och adversariella unikhetsgränser (2026-12-07)

Det opt-in-aktiverade INET 4.7.0 `PcapRecorder` producerar klassiska
Ethernet-PCAP med faktiska byte från explicita, källbundna v3-portar.
Endast filer som återspelats mot originalmanifestet och verifierat
SHA-256 får ge en observation. Råa ARP-request/reply, ICMP Echo,
IPv4/ICMP-checksummor, tidsstämplar och bytehashar är **observationer
vid inspelningsportarna**, inte bevis för leverans, identisk fysisk
paketinstans, kausal request/reply-parning, RTT eller komplett paketväg.

Säkerhetsinvarianter som kod och regressioner kräver:

- Högst 500 ARP- respektive ICMP Echo-ramar exponeras per inspelningspunkt.
  Om fler ramar finns kan en dold sen dubblett göra en skenbart unik bytehash
  eller Echo-header icke-unik. Ingen unikhetsjämförelse får ge positivt
  resultat från en avkortad vy.
- Kablar jämförs **oberoende**: en ofullständig ARP/ICMP-inspelning
  blockerar berörd kabels unikhetsbevis, men inte fullständigt observerade
  *andra* kablar. `comparisonComplete=false` och `incompleteCables`
  måste framgå även när andra kablar har positiva byteobservationer.
- Ett deklarerat portpar måste vara unikt och bestå av två **olika**
  kanoniska portar. Två relationer för samma par, omvänd riktning,
  eller en självkopplad port får inte skapa dubbla kabelbevis.
- Användarens INI-mönster och parameter **sammanslås** innan spärren
  för runner-ägd PCAP-/eventloggkonfiguration kontrolleras; annars kan
  `pattern="**.pcapRecorder", path="fileFormat"` kringgå spärren.
- IPv4 Echo kräver fullständiga råbyte och giltiga IPv4-/ICMP-checksummor.
  RFC 791:s reserverade fragmentflagga måste vara 0 även om en manipulerad
  IPv4-header har en matematiskt giltig checksumma.

**Nästa verkliga acceptansgrind, inte genomförd här:** bevisa enskilda
paketinstanser över portar och protokollager genom att binda rå Ethernet-PCAP
till identiteter och kausala meddelande-/eventrelationer från *samma*
OMNeT++-körnings eventlogg. Tidsstämpel, lika payload eller samma SHA-256
över en Ethernet-ram räcker inte ensamma för en sådan korrelation.
Läsning måste fortfarande ske från immutabla, hashkontrollerade råfiler,
inkludera explicita negativa fall med duplicerade paket, retransmissioner,
VLAN-omtaggning, kö-/kanalförlust samt käll- och målportar. Ingen
`packetPathVerified=true`, `rttVerified=true` eller ARP-session
får sättas innan verkliga motorfall och oberoende replay uppfyller
respektive kontrakt. Full Packet Tracer-paritet kan inte härledas ur PCAP.

Primärkällor: INET 4.7.0 `PcapRecorder`
https://inet.omnetpp.org/docs/4.7/api/types/inet.common.packet.recorder.PcapRecorder.html ;
IETF PCAP-format https://www.ietf.org/ietf-ftp/internet-drafts/draft-ietf-opsawg-pcap-09.html ;
RFC 791 https://www.rfc-editor.org/rfc/rfc791.html .

## ARP request/reply-rubrikkandidater från original-PCAP (2026-12-07)

`sim.pcap_arp.unique_arp_header_candidates` identifierar **endast**
oupplösta rubrikkandidater med omvända ARP sender/target-IP och korrekta
svarande MAC-fält på samma inspelningsport. Den kräver fullständiga rådata,
unik request- och reply-rubrik, samma ordnade VLAN-ID:n och VLAN-tagtyper
(802.1Q/802.1ad) samt replytid tidigast vid request. ARP-probes med `0.0.0.0` samt ARP announcements med identisk
sender/target-IP (RFC 5227) räknas inte som en sådan vanlig upplösning.
Om råfilen innehåller trunkerade paketposter eller dolda ARP-dubbletter
avvisas varje unik rubrikkandidat (`comparisonComplete=false`).

`UNIQUE_ARP_REQUEST_REPLY_HEADER_CANDIDATES_IN_ONE_PCAP_ONLY` är **inte**
ett bevis för en kausalt ihopparad ARP-session, autentiserad grannpost,
levererat nätverkspaket, färdig paketresa eller RTT. Verklig INET-grind
kräver nu minst en sådan kandidatrubrik i direktlänkens käll-PCAP.
Referenser: RFC 826 och RFC 5227.

### Trunkerade PCAP-poster

Ett enda PCAP-paket med `captured_len < original_len` innebär att delar av den
faktiskt inspelade porttrafiken saknas. Även om denna korta post inte kan avkodas
som ARP får den inte lämna en falskt *unik* ARP-ram bland de övriga posterna.
Därför underkänns tvåports-jämförelsen och endast berörda kabeljämförelser
markeras ofullständiga när `truncatedPacketRecords > 0`, även om antalet synliga
ARP-ramar är högst 500. Andra kablar med kompletta fångster förblir tillåtna.

### Exakt källportsidentitet i flerportshost (2026-12-07)

Den källbundna PCAP-API:n väljer inte längre första inspelningen på en
`sourceModuleId` eller vägrar en host bara för att flera Ethernetportar
spelas in. `sourceModuleId` och `probeSourceInterfaceId` måste tillsammans
identifiera exakt en signerad `sourcePortId`; övriga hostportar är separata
källor. Svaret innehåller `sourceIcmpPortId` och legacy-vyn kontrollerar att
den matchar det ursprungligen valda, oförändrade källgränssnittet.
Ingen packet-identitet eller gränssnittsleverans härleds från MAC-adresserna.

### Samma källfakta för PCAP och skalära protokollobservationer

`validate_isolated_probe_source` kontrollerar nu före PCAP-attribution att
`probeSourceInterfaceId` faktiskt tillhör den deklarerade källnoden, har
exakt rätt IPv4, och att kandidatdokumentet innehåller precis en isolerad
`network.traffic.icmp@2` med rätt destination. Kontrollen delas med
PingApp- och ARP-räknarläsningen, utan att förväxla bevisnivåerna.
En manipulerad källbindning med korrekt PCAP-hash men fel source-IP,
destination eller port underkänns.
