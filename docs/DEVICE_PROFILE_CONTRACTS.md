# Sim – fysisk motorbindning och versionsbundna leverantörsbeteenden

Datum: 2026-12-06 · PR #3 (Draft).

## Varför enheten inte är dess leverantörs-OS

En kanonisk enhet i v3 är `network.device`. Dess identitet och faktarelationer
är fristående från en NED-modul, en användarvänlig etikett och en
leverantörs CLI. Körning kräver separata registrerade adapterkontrakt:

1. **Fysisk adapter** (fil `sim/physical_bindings.py`): exakt NED-modul,
   version, fysisk gate och medium; inget generiskt "vilken port som helst".
2. **Protokolladapter** (fil `sim/binding_registry.py`): egen versionerad
   faktatyp, explicita beroenden, deklarerade rättigheter till
   motorkonfiguration och faktisk simulator-evidens.
3. **Leverantörsadapter** (fil `sim/vendor_binding.py`): exakt beteendeprofil
   för ett fabrikat/OS och särskilt beteendekontrakt. Att samma NED-modul
   kan anslutas till en Cisco-/Fortinet-liknande symbol ger **inte** deras
   konfigurationssyntax eller dataplan.

## Nuvarande körbara profil

`inet.generic@1` betecknar generiskt INET, inte ett reellt produktfabrikat.
Utan explicit `vendorProfile` görs heller inga antaganden om verkligt
fabrikat. Endast versionlåsta generiska NED-modeller används i de verifierade
motortesterna.

`cisco.ios@1`, `cisco.nxos@1`, `fortinet.fortios@1` och
`juniper.junos@1` är **dokument-only** enligt den deklarativa matrisen.
De får lagras i en v3-graf men ska alltid blockeras för exekvering tills
särskilda implementationer och conformance-prov har godkänts.
Användare ska aldrig kunna kringgå detta genom råa `inetOverrides`.

## För att lägga till en verklig leverantörsadapter

Det krävs en versionsbunden syntax/grammatik, en källtroget testad och
reversibel konfigurationsrepresentation, verifierad kontrollplans- och
dataplanssemantik, korrekt funktion med andra protokoll, explicit NED-mappning
samt positive/negative/differential prov mot auktoritativa beteendeobservationer.
Ett etikettbyte eller en CSS-ikon är inte en sådan implementation.

## Kända förbehåll

Den fysiska Ethernet-adaptern täcker endast explicita `ethg`-portar på ett
litet antal INET 4.7.0-modeller. WiFi, PPP/seriell, optik, LAG, tunnlar,
port-channel och multiaccess-medium kräver egna adapterkontrakt och nya
verkliga motortester. Denna säkerhetsgrind förbättrar arkitekturen men
**utgör inte ett löfte om komplett Packet Tracer-funktionsbredd**.
