# Sim – v3-native topologisk skalverifiering

Datum: 2026-12-06. Draft PR #3.

`tools/run_v3_scale_integration.py` bygger all nätverksdata som kanonisk
`NetworkDocument v3`, med explicita `network.ipv4.address@1`-fakta och
`network.traffic.icmp@2`. Den återanvänder endast de fysiska switch-
och host-topologierna från äldre skalfixturer. Den äldre v1-fixturens
råa XML-konfigurator och råa PingApp-inställningar **tas bort före kompilering**.

## Begränsad, reproducerbar matris

- En switch med 10 och 25 hosts + ett PingApp-stimulus.
- Två switchar med sammanlagt 50 hosts + samma begränsade trafiktyp.
- En switch med 25 hosts utan PingApp som kontroll för trafikobservationer.
- Två switchar med 100 hosts och en aktiv ICMP-källa.
- Två switchar med 50 respektive 100 hosts och **10 samtidiga, separat
  versionsbundna PingApp-källor**, med tre råskalarassertioner per källa.

För varje verklig motorkörning krävs icke-fabricerad OMNeT++/INET-data,
förväntad status, skalärt ICMP-resultat där det efterfrågas, exakt
commitproveniens, hashad råevidens och oberoende `verify_evidence.py`.
Rapporten redovisar faktiska vektorregistreringar, motorbegränsningar och
samplad processminnesinformation. Minnesprov är **inte exakta toppvärden**.

Kör lokalt med utpekad, versionslåst motor:
`python3 tools/run_v3_scale_integration.py --engine-root /path/to/sim-engine --output /path/to/evidence`

Varje trafikavsändare kräver observerad leverans och noll paketförlust.
Detta är en **begränsad topologi-/trafikgrind**, inte ett godkännande av
hundratals samtidiga användare, tusentals noder, flerprotokollstorskalighet,
stress mot CPU-minne/disk eller realistisk företagsnätspresentation.
Den gröna CI-statusen får bara tillskrivas scenarier som verkligen exekverats
med rå återspelad evidens på samma commit.
