# Typad PPP- och Ethernet/PPP-komposition – Sim v3

Datum: 2026-12-06. Utvecklingslinje: samma draft-PR #3, inte `main`.

## Levererad produktionskod (ej egen simulator)

- `sim/physical_bindings.py`: ny, versionspinnad fysisk PPP-portadapter för
  `StandardHost`, `Router`, `OspfRouter`. Endast explicit `network.ppp` på
  NED-gate `pppg[index]` får bindas till `ppp{index}`. Övriga modeller och
  gate-/mediekombinationer avvisas.
- `sim/inet_ipv4_binding.py`: den befintliga, gemensamma typade IPv4-adaptern
  löser nu både explicit Ethernet `ethg→eth` och PPP `pppg→ppp` via samma
  `PhysicalPortContract`-registry. Adress- och statiska-route-fakta överlever
  v3→EngineIR→Ipv4NetworkConfigurator med korrekt nätverksinterfacenamn.
  Detta är **inte** ett separat PPP-/IPv4-protokollimplementationsspår.
- `sim/engine_ir.py`: typad NED-modul-/kanalparameter med explicit enhet
  (`quantity` respektive `duration`) valideras och sänks till NED-literal,
  t.ex. `datarate = 100Mbps; delay = 1ms;`. Inga dolda antaganden om
  kabelns längd, bandbredd eller fördröjning behöver genereras.
- PPP-adaptern tillåter inledningsvis endast källangiven
  `inet.common.Cable` med **uttryckliga** `datarate` och `delay`;
  andra channel-modeller, andra PPP-gates eller saknade fält är
  `NOT_SEMANTICALLY_BOUND`. Ethernet-adapterns tidigare kanalgräns
  och migrationernas resultat lämnas oförändrade.

## Motorkontrakt och observerbart beteende

`tools/run_v3_ppp_integration.py` kör det riktiga OMNeT++ 6.4.0/INET 4.7.0
mot tre **oberoende källfullständiga** fall via `tools/run_scenario.py`:

1. Två `StandardHost` med PPP-kabel, explicita IPv4-adresser och ICMP.
2. Ethernet-värd → IPv4-router med Ethernet + PPP → PPP-värd; båda
   statiska return-/utgående routes uttryckligen angivna.
3. Samma hybridtopologi men **en borttagen källroute**; negativt test ska
   observera verkliga förlorade pings, inte att Sim återställer routen.

Varje fall kräver riktiga OMNeT++-scalarer, fullständigt råbevis,
oberoende verifiering och samma rena Git SHA. Suite-id:
`v3-ppp-evidence` i versionsbundet
`capabilities/engine-proof-coverage-v1.json` och pinned engine workflow.
Statisk CI bevisar källkontrakt, inte nätverksteknisk motorfunktion.
**Endast en faktiskt passerad motorgrind på exakt aktuell HEAD får
rapporteras ENGINE_TESTED.**

## Gränser som återstår

Trådlösa/delade medier, riktade gates, verkliga hierarkiska NED-moduler,
andra PPP-kanaler, generaliserad OSPF över PPP, live pause/step/inspect,
vendor-CLI och Cisco Packet Tracer-paritet kräver **egna** explicita
adapter- och motorbevis. Dessa rapporteras inte som levererade genom PPP.

Källor: [INET 4.7 StandardHost](https://inet.omnetpp.org/docs/4.7/api/types/inet.node.inet.StandardHost.html),
[INET 4.7 Router](https://inet.omnetpp.org/docs/4.7/api/types/inet.node.inet.Router.html),
[INET 4.7 PppInterface](https://inet.omnetpp.org/docs/4.7/users-guide/ch-ppp.html),
[INET Cable](https://inet.omnetpp.org/docs/4.7/api/types/inet.common.Cable.html).
