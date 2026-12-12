# Pinned OSPFv2 adapter: strict v3 contract

Typed protocol configuration is split into **three independent fact kinds**:

- `network.routing.ospfv2.area@1`: a globally named OSPF area with
  explicit, strictly validated IPv4 address ranges.
- `network.routing.ospfv2.instance@1`: a router-owned OSPF instance,
  explicit area assignment and RFC1583 compatibility choice.
- `network.routing.ospfv2.interface@1`: an interface-owned network mode,
  area, output cost and broadcast priority where required.

No automatic OSPF router ID is asserted by the adapter. The pinned INET engine
supplies its normal router-ID selection behavior; a user-specified router ID
would need a separately verifiable and supported upstream binding.
The adapter emits OSPFASConfig XML for INET 4.7.0 and requires every bound
OspfRouter physical Ethernet gate to have an explicit interface fact.

Unbound legacy `network.routing.ospfv2@1` facts remain document-only.
Conflicting raw OSPF XML is rejected. Source-only tests cannot prove routing;
the separate real-engine integration must observe UDP request/response scalars
through the OSPF topology and replay the raw evidence using the pinned motor.

## Flera OSPF-areor utan tyst schemabrott

`network.routing.ospfv2.instance@1` behåller ett enda routeromfattande
`areaId` och avvisar interface som hör till annan area. Den nya fristående
versionen `network.routing.ospfv2.instance@2` har medvetet **inget**
routeromfattande `areaId`; varje `network.routing.ospfv2.interface@1`
binder explicit sitt `areaId` till en deklarerad `area@1`. En router i flera
areor måste ha ett explicit interface i backbone area 0.0.0.0, tills en
separat verifierad virtual-link-semantik finns. Det gör ABR-topologier möjliga
utan att förändra kontraktet för äldre `@1`-dokument.

Integrationsgrinden kör först observerbar OSPF-paketleverans och därefter
en separat OSPF-area-mismatch på oförändrad fysisk topologi/seed.
Mismatch-rubriken kräver faktiska tappade paket och `packetDropNoRouteFound`,
inte bara ett väntat undantag i kompilatorn. Båda råresultaten måste
verifieras oberoende på samma commit. **Source-kodens stöd är inte
protokollbevis förrän verklig pinned CI är grön på denna HEAD.**
