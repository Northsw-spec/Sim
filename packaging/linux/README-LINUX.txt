Sim — körbar Linux-app (x86_64, Debian 13)
========================================

Ursprung: https://github.com/Northsw-spec/Sim/pull/6
Exakt källcommit finns i build-info.json och package-manifest.json.

Paketet är en lokal webbapp med körbar ./Sim-startare och redan kompilerad
OMNeT++ 6.4.0 / INET 4.7.0, inte en AppImage/.deb eller ett nativt Qt-fönster.

SYSTEMKRAV
-----------
Debian 13 (trixie) x86_64, glibc >= 2.41, Python >= 3.12, bash.
Äldre Ubuntu/Debian, andra arkitekturer och andra distributioner är INTE
garanterade. Den inbyggda motorn är dynamiskt länkad och kräver systembibliotek.

Debian 13:
  sudo apt update
  sudo apt install -y --no-install-recommends \
    bash python3 xz-utils coreutils libavcodec61 libavformat61 libavutil59 \
    libzmq5 libxml2 libz3-4 ocl-icd-libopencl1 librsvg2-2 \
    libgdk-pixbuf-2.0-0 libvpl2 libjxl0.11

För interaktiv körning installeras även build-essential. Sim bygger den lilla
OMNeT++-schemaläggaren mot den lokala, pinnade motorn vid första användning.

INSTALLATION
------------
Packa upp Sim-Linux-x86_64-*.tar.gz i en SKRIVBAR katalog i din hemkatalog.

  cd Sim-Linux-x86_64-*/
  ./Sim --verify-package     # verifierar SHA-256 för källkod och motordelar
  ./Sim --prepare-engine     # förstainstallation av redan kompilerad motor
  ./Sim                      # startar Linux-appen

./Sim återställer motorn automatiskt första gången om --prepare-engine
inte körts. Restore kontrollerar arkivets SHA-256, bibliotek och opp_run.
Den kompilerade motorn installeras separat från appkatalogen, normalt i
~/.local/share/Sim-engine-omnetpp6.4-inet4.7-4774436c/.
Motorns installationskatalog måste sakna mellanslag och & eftersom den
medföljande opp_env-startkedjan annars inte klarar den sökvägen.
Sätt SIM_ENGINE_ROOT=/fullständig/sökväg/utan/mellanslag vid behov.
Appen försöker använda http://127.0.0.1:8765/. Om porten redan
används provar den automatiskt 8766–8774, utan att döda den tjänst som
redan lyssnar. Öppna ALLTID den faktiska URL som servern skriver i
terminalen, till exempel http://127.0.0.1:8766/.
Engångsnyckeln skrivs ut i terminalen.
En uttryckligen vald port (--port 9000) används däremot exakt; en
konflikt på den porten rapporteras som fel och föranleder ingen fallback.

TUNN LINUXDISTRIBUTION – MOTOR UTANFÖR APPPAKETET
--------------------------------------------------
Utöver den vanliga Sim-Linux-x86_64-*.tar.gz producerar CI nu
Sim-Linux-thin-x86_64-*.tar.gz. Den tunna distributionen innehåller
Sim-källkoden, återställningsverktyget, versionslåst motorinventarium,
SHA256SUMS och licensnotiser, men INTE de sex kompilerade motorarkivdelarna.

För att installera motorn vid första start krävs de EXAKT versionslåsta
engine.tar.xz.part000–part005 från en separat källa du har granskat och
har rätt att använda/distribuera. Ladda inte ned en ospecificerad "latest"
eller andra binärer och anta att de är kompatibla. Exempel:

  export SIM_ENGINE_CHUNKS_DIR=/absolut/sökväg/till/verifierade/chunks
  ./Sim --verify-package
  ./Sim --prepare-engine
  ./Sim

--verify-package kontrollerar i den tunna distributionen appkällans hash,
motorns manifest/SHA256SUMS och att inga binärdelar har smugits in.
Det betyder INTE att de separat lagrade binärernas ursprung är verifierat.
--prepare-engine verifierar varje extern del och det sammansatta arkivet
med SHA-256, granskar extraktionen och kör den verkliga motorns kontroller.
Felaktig/saknad extern del avbryter installationen utan att falla tillbaka
till Git-blobbarna eller automatiskt ladda ned något.

Om en redan installerad motor används i stället måste dess ursprung och
integritet verifieras separat. Dessa steg ger ingen kommersiell licens.
CI:s tillfälliga artifacts är inte en permanent motorleverans och det finns
ännu ingen fristående autentiserad långlivad release för motorn.

AUTENTISERAD BYGGPROVENIENS – VERIFIERA FÖRE UPPACKNING
--------------------------------------------------------
GitHub Actions skapar på feature-branchens push-körning en OIDC/Sigstore-
signerad byggattestering med SHA-256 för VARJE Linux-arkiv (fullt och tunt).
Attesteringen gäller själva nedladdade .tar.gz-filen, inte det omgivande
GitHub Actions ZIP-omslaget. Manifest och verifierare ingår i arkivets
signerade bytes. En mottagare måste kontrollera attesteringen EXTERNT,
innan kod eller ./Sim körs. Exempel med GitHub CLI (gh), efter nedladdning:

  gh attestation verify ./Sim-Linux-thin-x86_64-<commit>.tar.gz \
    --repo Northsw-spec/Sim \
    --signer-workflow Northsw-spec/Sim/.github/workflows/build-linux-app.yml

Gör motsvarande kontroll för det fulla tar.gz-arkivet om det används.
Kontrollera också att proveniensens källrevision och paketets build-info.json
motsvarar den specifika commit du avsåg att hämta, inte en godtycklig
senare branchrevision. En SHA256SUMS-fil utan signerad/förankrad källa
är inte ett alternativ till denna autentiseringskontroll.

OBS: detta är en attestering av *GitHub CI-bygget på en DRAFT-feature-
branch*, inte ett signerande av en granskad, skyddad produktrelease och
inte en OMNeT++-/INET-leverantörssignatur. Den styrker inte ursprunget
till tidigare incheckade kompilerade motorbytes eller deras licensvillkor.
./Sim verifierar inte Sigstore automatiskt. Actions-artefakter är
tillfälliga och utgör ingen långlivad separat motorleverans.

ÅTERANVÄNDNING AV REDAN INSTALLERAD MOTOR
------------------------------------------
Om motorn redan finns installerad nöjer sig ./Sim inte längre med att
activate.sh och opp_env finns. Vid varje normal start eller
./Sim --prepare-engine verifieras samtliga 35 437 deklarerade filer,
kataloger och symlänkar mot det versionslåsta ursprungsmanifestet,
inklusive de exakt definierade sökvägsomskrivningarna och det
renderade Sim-observatörsmanifestet. Kontrollen hashar cirka 964 MB
deklarerade originalfiler och kan ge en märkbar startfördröjning.

Om en installationsfil saknas, ändrats eller fått fel rättigheter
avbryts starten UTAN tyst återinstallation eller fallback till annan
motor. Flytta den skadade engine-katalogen ur vägen och kör
--prepare-engine med kända, korrekta bytes igen. Ändra inte enskilda
installationens binärer manuellt.

Verifieringen kontrollerar även exakt uppsättning installationssökvägar:
ingen extra fil, katalog eller symlänk under motorns rot tillåts. Undantaget
är det enda deterministiskt genererade tilläggsmanifestet som själv
innehållsverifieras. Därmed avvisas även injicerad .so, .py, .pth eller
annan odeklarerad kod när motorn återanvänds. Motorns installation är
avsiktligt oföränderlig: verktyg som skriver nya cache- eller resultatfiler
i motorns rot kan blockeras. Placera körresultat i en separat datakatalog
i stället för att ändra motorinstallationen.

SHA-256-kontrollen hindrar inte tilläggskod utanför motorroten, exempelvis
genom en komprometterad systemmiljö, skyddar inte mot ändringar efter
kontrollen (TOCTOU), och är INTE en signerad ursprungsattestering. Den
verifierare och det manifest som levereras i samma paket måste själva
förankras i en betrodd, autentiserad leverans. En angripare som kan byta
ut hela paketet kan annars förfalska båda.

AVSLUTA APPEN
-------------
- Ctrl+C eller att stänga startterminalen: Sim tar emot SIGINT/SIGHUP/SIGTERM
  och avslutar sin egen lokala server och Sina egna aktiva körprocessgrupper.
- När den SIST öppna Sim-fliken stängs: ./Sim avslutas automatiskt efter
  en kort frist på ungefär 12 sekunder. En uppdatering/navigering inom Sim
  kan därför fortsätta utan att servern hinner stängas. Flera öppna Sim-flikar
  hindrar avstängning. Normalt pågående motorjobb får avslutas först.
- Vid webbläsarkrasch eller om pagehide-paketet uteblir: efter ungefär
  tio minuter utan livstecken löper flikens session ut, därefter gäller fristen.
- Enbart Sim:s egna processer påverkas; andra processer på port 8765 dödas
  ALDRIG automatiskt. Ett gammalt Sim-bygge kan ligga kvar men den nya
  instansen väljer då en annan ledig localhost-port. Avsluta gamla instanser
  separat när du har identifierat deras PID. Status i terminalen är
  auktoritativ.
- Spara ditt projekt innan du stänger webbläsarfliken. Osparade
  presentationer sparas inte automatiskt.
- Denna livscykel gäller installerat ./Sim; utvecklarstarten via
  tools/run_local.py stannar kvar tills den avbryts.

Stoppa även manuellt med Ctrl+C.

Alternativ port: ./Sim --port 9000
Projekten och körresultaten ligger som standard i ~/.local/share/Sim/.
Miljövariabeln SIM_DATA_DIR ändrar datakatalogen.
För att starta endast editorn utan den kompilerade motorn:
  ./Sim --editor-only

OBSERVERA
---------
Sim är inte en fullständig Cisco Packet Tracer-ersättare. OSPF-route-recovery
efter fysisk kabelåteranslutning är spärrad tills korrekt motorbevis finns.
Källpaketet innehåller inte .git och lokala körningar kan därför inte
göra anspråk på en ren Git-commit-verifierad beviskörning; verklig
pakettrafik simuleras fortfarande av den medföljande INET-motorn.

OMNeT++ omfattas av Academic Public License 1.1 och villkor för icke-
kommersiell användning. INET och opp_env omfattas av LGPLv3. Licenser,
upphovsrättsnotiser och motsvarande källträd medföljer motorarkivet;
se third_party/sim_engine_linux_x86_64/licenses/.

SÖKVÄGAR MED MELLANSLAG
----------------------
Appen kan ligga i exempelvis "Documents & Files/IT/Dan proj".
Motorn installeras i en separat säker sökväg (se ovan). Upstream
opp_env stöder inte tillförlitligt mellanslag i motorns egen sökväg.
Bygget regressionstestar att appen kan köras från den namngivna mappen
med separat motorplacering och körbar YadiLab-v3-topologiarbetsyta.
