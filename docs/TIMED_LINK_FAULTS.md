# Tidsstyrt kabelavbrott och återanslutning

Datum: 2026-12-06. Draft PR #3. En INET-motor, en gemensam diskret händelsetidslinje.

## Versionsstyrd domänsemantik

network.fault.link-down@2 och network.fault.link-up@1 är fakta ägda av en explicit fysisk länkrelation, med data.at som simuleringstid. En och samma INET 4.7.0-adapter emitterar ScenarioManager-kommandon. Återanslutning använder kabelns ursprungliga EngineIR-källport, målport och NED-kanaltyp, inte ett gissat modulpar.

Tillståndssekvensen är strikt up -> down -> up. Samtidiga övergångar på en kabel, dubbla avbrott och återanslutning utan avbrott avvisas innan motorkörning. Modulpar-disconnect kräver en entydig länk utan parallella kablar. Återanslutning med egen kanalparameter avvisas, eftersom återställning av sådana attribut saknar verifierad adapter. Scriptägarskap och explicit ScenarioManager förblir obligatoriska. Äldre link-down@1 är fortsatt dokument-only.

## Bevisgrind

Tre motorkontroller ska köras med identiska noder, portar, OSPF/ICMP och seed: obruten kabel, kabel bruten vid 39s samt kabel återansluten vid 41s. Den tredje ska ha mindre än 60 procent förlust, jämfört med det tidigare verifierade avbrottsfallet. Detta är ett testkrav, **inte ett PASS-påstående om en ny commit** förrän pinned real-OMNeT++/INET-jobbet och dess oberoende SHA-verifierade råevidensreplay passerar.

Nodkrasch/återstart, kanaldegradering, konvergenstid och parallella kablar är fortfarande ej implementerade. Referens: https://inet.omnetpp.org/docs/4.7/api/types/inet.common.scenario.ScenarioManager.html
