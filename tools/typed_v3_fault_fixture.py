"""An OSPF/ICMP network with a genuine, deterministic timed cable break.

The positive control and fault case use the same physical topology,
OSPF routing, application workload and random seed. The ONLY semantic
difference is the explicitly owned network.fault.link-down@2 fact.
"""
from __future__ import annotations

from tools.typed_v3_mixed_fixture import ospf_icmp_document

SCENARIO_TYPE = "inet.common.scenario.ScenarioManager"


def timed_link_failure_document(*, broken: bool = True, recovered: bool = False):
    if recovered and not broken:
        raise ValueError('recovery requires a preceding break')
    doc = ospf_icmp_document(area_mismatch=False)
    # OSPF control-plane withdrawal and re-advertisement need time beyond
    # the physical reconnection. Observe restored *delivery*, not connect XML.
    doc["simulation"]["simTimeLimit"] = "110s"
    probes = [fact for fact in doc["facts"]
              if fact["kind"] == "network.traffic.icmp"
              and fact["kindVersion"] == 2 and fact["ownerId"] == "host-a"]
    if len(probes) != 1 or probes[0]["data"]["startTime"] != "35s":
        raise ValueError("unexpected timed fault source ping workload")
    probes[0]["data"]["stopTime"] = "95s"
    # A controlled intervention must preserve the NetworkDocument identity.
    # Per-case labels belong to the test report, NOT the source network ID.
    doc["id"] = "typed-v3-timed-link-down"
    doc["elements"].append({
        "id": "scenario-manager", "kind": "network.device",
        "properties": {"binding": {
            "engine": "inet", "nedType": SCENARIO_TYPE,
            "nedName": "scenarioManager",
            "gateSizes": {}, "parameters": {},
        }},
    })
    elements = {item["id"]: item for item in doc["elements"]}
    matching = [
        relation for relation in doc["relations"]
        if relation["kind"] == "network.physical-link"
        and {elements[relation["sourceId"]]["parentId"],
             elements[relation["targetId"]]["parentId"]} == {"host-a", "router-a"}
    ]
    if len(matching) != 1:
        raise ValueError("the timed-fault fixture requires exactly one host-a/router-a link")
    if broken:
        doc["facts"].append({
            "id": "break-host-a-router-a-at-39s",
            "kind": "network.fault.link-down", "kindVersion": 2,
            "ownerId": matching[0]["id"],
            "data": {"at": "39s"}, "references": [],
        })
    if recovered:
        doc["facts"].append({
            "id": "restore-host-a-router-a-at-41s",
            "kind": "network.fault.link-up", "kindVersion": 1,
            "ownerId": matching[0]["id"],
            "data": {"at": "41s"}, "references": [],
        })
    return doc


def timed_link_failure_expectations(*, broken: bool = True, recovered: bool = False):
    if recovered and not broken:
        raise ValueError("recovery requires a preceding break")
    assertions = [
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "Pings sent", "operator": ">=", "value": 50},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "pingRxSeq:count", "operator": ">", "value": 4 if recovered else 0},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "ping loss rate (%)", "operator": ">" if broken else "=",
         "value": 0},
    ]
    if broken:
        assertions.append({
            "moduleId": "host-a", "moduleSuffix": "app[0]",
            "scalar": "ping loss rate (%)", "operator": "<", "value": 100,
        })
    return {"schemaVersion": 1, "assertions": assertions}


def direct_link_document(*, broken: bool = True, recovered: bool = False):
    """Author the native Ethernet fault case DIRECTLY in NetworkDocument v3.

    No legacy v2 builder or migration; explicit source identities, same gate
    ownership, seed, event times and native NED names as the prior proven case.
    Legacy namingPolicy is retained only to keep independently checked native
    module naming stable; it is not an accepted source format.
    """
    if recovered and not broken:
        raise ValueError("recovery requires a preceding break")

    def device(identity, ned, ned_name, gates):
        return {"id": identity, "kind": "network.device", "properties": {
            "binding": {"engine": "inet", "nedType": ned, "nedName": ned_name,
                        "gateSizes": gates, "parameters": {}}}}

    def port(identity):
        return {"id": "if-" + identity + "-eth0", "kind": "network.interface",
                "parentId": identity, "properties": {
                    "mediaKind": "network.ethernet", "adminState": "up",
                    "binding": {"gate": "ethg", "index": 0}}}

    document = {
        "schemaVersion": 3, "id": "typed-v3-direct-link", "revision": 1,
        "elements": [
            device("host-a", "inet.node.inet.StandardHost", "HHosta", {"ethg": 1}),
            device("host-b", "inet.node.inet.StandardHost", "HHostb", {"ethg": 1}),
            device("configurator",
                   "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator",
                   "cfgConfigurator", {}),
            port("host-a"), port("host-b"),
            device("scenario-manager", SCENARIO_TYPE, "scenarioManager", {}),
        ],
        "relations": [{
            "id": "access-cable", "kind": "network.physical-link",
            "sourceId": "if-host-a-eth0", "targetId": "if-host-b-eth0",
            "properties": {
                "channelType": "inet.node.ethernet.Eth100M",
                "channelParameters": {},
            },
        }],
        "facts": [
            {"id": "ip-host-a-eth0", "kind": "network.ipv4.address",
             "ownerId": "if-host-a-eth0", "kindVersion": 1,
             "data": {"address": "192.168.42.1", "prefixLength": 24},
             "references": []},
            {"id": "ip-host-b-eth0", "kind": "network.ipv4.address",
             "ownerId": "if-host-b-eth0", "kindVersion": 1,
             "data": {"address": "192.168.42.2", "prefixLength": 24},
             "references": []},
            {"id": "direct-link-ping", "kind": "network.traffic.icmp",
             "kindVersion": 2, "ownerId": "host-a",
             "data": {"destinationAddress": "192.168.42.2",
                      "startTime": "35s", "stopTime": "95s"},
             "references": [{"role": "destination", "targetId": "host-b"}]},
        ],
        "simulation": {"simTimeLimit": "110s", "seed": 17},
        "inetOverrides": {"status": "NOT_SEMANTICALLY_BOUND", "settings": [
            {"scope": "pattern", "pattern": "**",
             "path": "fcsMode", "value": "computed"},
            {"scope": "pattern", "pattern": "**",
             "path": "checksumMode", "value": "computed"},
        ]},
        "migrationMetadata": {
            "sourceSchemaVersion": 2, "namingPolicy": "legacy-ordered-v1",
        },
    }
    if broken:
        document["facts"].append({
            "id": "direct-cable-break-at-39s",
            "kind": "network.fault.link-down", "kindVersion": 2,
            "ownerId": "access-cable", "data": {"at": "39s"},
            "references": [],
        })
    if recovered:
        document["facts"].append({
            "id": "direct-cable-restore-at-41s",
            "kind": "network.fault.link-up", "kindVersion": 1,
            "ownerId": "access-cable", "data": {"at": "41s"},
            "references": [],
        })
    return document


def high_volume_direct_link_document():
    """Six explicit native PingApps to cross the 400-visible-SendHop UI cap.

    All packets come from pinned INET, not a synthetic eventlog. This is
    an independent stress case, not an alteration to the direct-link fault
    baseline or to the canonical graph schema.
    """
    from copy import deepcopy

    doc = direct_link_document(broken=False)
    doc["id"] = "typed-v3-high-volume-cable-evidence"
    pings = [fact for fact in doc["facts"]
             if fact["kind"] == "network.traffic.icmp"
             and fact["kindVersion"] == 2 and fact["ownerId"] == "host-a"]
    if len(pings) != 1 or pings[0]["id"] != "direct-link-ping":
        raise ValueError("kernel stress fixture has no unique canonical PingApp")
    for slot in range(1, 6):
        fact = deepcopy(pings[0])
        fact["id"] = f"direct-link-ping-{slot:02d}"
        doc["facts"].append(fact)
    return doc


def high_volume_direct_link_expectations():
    """Independently verify ALL six real INET applications emitted traffic."""
    assertions = []
    for slot in range(6):
        assertions.extend((
            {"moduleId": "host-a", "moduleSuffix": f"app[{slot}]",
             "scalar": "Pings sent", "operator": ">=", "value": 50},
            {"moduleId": "host-a", "moduleSuffix": f"app[{slot}]",
             "scalar": "pingRxSeq:count", "operator": ">=", "value": 20},
        ))
    return {"schemaVersion": 1, "assertions": assertions}


def direct_link_expectations(*, broken: bool = True, recovered: bool = False):
    """Require application-layer delivery AFTER a real physical reconnection."""
    if recovered and not broken:
        raise ValueError("recovery requires a preceding break")
    assertions = [
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "Pings sent", "operator": ">=", "value": 50},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "ping loss rate (%)", "operator": ">" if broken else "=",
         "value": 0},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "pingRxSeq:count",
         "operator": ">=" if recovered else (">" if not broken else "<"),
         "value": 20 if recovered else (0 if not broken else 20)},
    ]
    if broken:
        assertions.append({
            "moduleId": "host-a", "moduleSuffix": "app[0]",
            "scalar": "ping loss rate (%)", "operator": "<", "value": 100,
        })
    return {"schemaVersion": 1, "assertions": assertions}


def parallel_link_document(*, broken: bool = True, recovered: bool = False):
    """Two *actual* independent Ethernet cables between the same two hosts.

    IPv4 /24 per cable, with one PingApp per destination subnet, gives
    independent observable packet paths. Only ethg[1] is faulted; ethg[0]
    must retain delivery throughout.
    """
    if recovered and not broken:
        raise ValueError("parallel recovery requires a preceding cable break")
    doc = direct_link_document(broken=False)
    doc["id"] = "typed-v3-parallel"
    # Disable INET's default shortest-path / subnet / default-route
    # synthesis. Otherwise the configurator routes the secondary destination
    # over eth0, making a disabled eth1 link produce a false-positive ping.
    doc["inetOverrides"]["settings"].extend([
        {"scope": "module", "moduleId": "configurator",
         "path": name, "value": False}
        for name in ("addStaticRoutes", "addSubnetRoutes", "addDefaultRoutes")
    ])
    for element in doc["elements"]:
        if element["id"] in {"host-a", "host-b"}:
            binding = element["properties"]["binding"]
            if binding["gateSizes"].get("ethg") != 1:
                raise ValueError("unexpected base host gate size")
            binding["gateSizes"]["ethg"] = 2
    for host, ip in (("host-a", "192.168.43.1"), ("host-b", "192.168.43.2")):
        port_id = "if-" + host + "-eth1"
        doc["elements"].append({
            "id": port_id, "kind": "network.interface", "parentId": host,
            "properties": {"adminState": "up", "mediaKind": "network.ethernet",
                           "binding": {"gate": "ethg", "index": 1}},
        })
        doc["facts"].append({
            "id": "ip-" + host + "-eth1",
            "kind": "network.ipv4.address", "kindVersion": 1,
            "ownerId": port_id, "data": {"address": ip, "prefixLength": 24},
            "references": [],
        })
    doc["relations"].append({
        "id": "secondary-cable", "kind": "network.physical-link",
        "sourceId": "if-host-a-eth1", "targetId": "if-host-b-eth1",
        "properties": {"channelType": "inet.node.ethernet.Eth100M",
                       "channelParameters": {}},
    })
    doc["facts"].append({
        "id": "parallel-secondary-ping", "kind": "network.traffic.icmp",
        "kindVersion": 2, "ownerId": "host-a",
        "data": {"destinationAddress": "192.168.43.2",
                 "startTime": "35s", "stopTime": "95s"},
        "references": [{"role": "destination", "targetId": "host-b"}],
    })
    if broken:
        doc["facts"].append({
            "id": "parallel-secondary-break-at-39s",
            "kind": "network.fault.link-down", "kindVersion": 2,
            "ownerId": "secondary-cable",
            "data": {"at": "39s"}, "references": [],
        })
    if recovered:
        doc["facts"].append({
            "id": "parallel-secondary-reconnect-at-41s",
            "kind": "network.fault.link-up", "kindVersion": 1,
            "ownerId": "secondary-cable",
            "data": {"at": "41s"}, "references": [],
        })
    return doc


def parallel_link_expectations(*, broken: bool = True, recovered: bool = False):
    if recovered and not broken:
        raise ValueError("parallel recovery requires a preceding cable break")
    assertions = []
    for index in (0, 1):
        suffix = "app[" + str(index) + "]"
        assertions.extend((
            {"moduleId": "host-a", "moduleSuffix": suffix,
             "scalar": "Pings sent", "operator": ">=", "value": 50},
            {"moduleId": "host-a", "moduleSuffix": suffix,
             "scalar": "ping loss rate (%)", "operator": "=" if index == 0 or not broken else ">",
             "value": 0},
        ))
    assertions.append({
        "moduleId": "host-a", "moduleSuffix": "app[0]",
        "scalar": "pingRxSeq:count", "operator": ">=", "value": 50,
    })
    assertions.append({
        "moduleId": "host-a", "moduleSuffix": "app[1]",
        "scalar": "pingRxSeq:count",
        "operator": ">=" if recovered else (">=" if not broken else "<"),
        "value": 20 if recovered else (50 if not broken else 20),
    })
    # Independently observe each *physical* Ethernet port, not merely
    # end-to-end traffic. A fallback route via eth0 must fail this rubric.
    assertions.extend([
        {"moduleId": "host-a", "moduleSuffix": "eth[0].mac",
         "scalar": "txPk:count", "operator": ">=", "value": 50},
        {"moduleId": "host-a", "moduleSuffix": "eth[1].mac",
         "scalar": "txPk:count", "operator": ">" if broken and not recovered else ">=",
         "value": 0 if broken and not recovered else (20 if recovered else 50)},
        {"moduleId": "host-b", "moduleSuffix": "eth[1].mac",
         "scalar": "rxPkOk:count",
         "operator": "<" if broken and not recovered else ">=",
         "value": 20 if broken and not recovered else (20 if recovered else 50)},
    ])
    if broken:
        assertions.append({
            "moduleId": "host-a", "moduleSuffix": "app[1]",
            "scalar": "ping loss rate (%)", "operator": "<", "value": 100,
        })
    return {"schemaVersion": 1, "assertions": assertions}


def cross_pod_local_ethernet_fault_document(
    *, broken: bool = True, recovered: bool = False,
) -> dict:
    """One real local Ethernet failure alongside unrelated cross-pod PPP.

    Three controlled native product cases preserve one typed v3 source
    topology/seed and differ only in authored link-transition facts.
    Both events target the local host-a/router Ethernet cable; they must
    not target any scalar boundary gate on the independent PPP cable.
    """
    if recovered and not broken:
        raise ValueError("cross-pod recovery requires a preceding break")
    from tools.typed_v3_compound_fixture import cross_pod_physical_document

    doc = cross_pod_physical_document(mixed=True)
    doc["id"] = "typed-v3-cross-pod-local-ethernet-fault"
    doc["simulation"]["simTimeLimit"] = "110s"
    probes = [fact for fact in doc["facts"]
              if fact["kind"] == "network.traffic.icmp"
              and fact["kindVersion"] == 2
              and fact["ownerId"] == "host-a"]
    if len(probes) != 1:
        raise ValueError("cross-pod control requires exactly one ICMP probe")
    probes[0]["data"]["startTime"] = "35s"
    probes[0]["data"]["stopTime"] = "95s"
    relations = {row["id"]: row for row in doc["relations"]
                 if row["kind"] == "network.physical-link"}
    if ("ethernet-cable" not in relations
            or "cross-pod-ppp-cable" not in relations):
        raise ValueError("cross-pod fault control lacks expected physical cables")
    doc["elements"].append({
        "id": "scenario-manager", "kind": "network.device",
        "properties": {"binding": {
            "engine": "inet", "nedType": SCENARIO_TYPE,
            "nedName": "scenarioManager",
            "gateSizes": {}, "parameters": {},
        }},
    })
    if broken:
        doc["facts"].append({
            "id": "cross-pod-local-eth-break-at-39s",
            "kind": "network.fault.link-down", "kindVersion": 2,
            "ownerId": "ethernet-cable",
            "data": {"at": "39s"}, "references": [],
        })
    if recovered:
        doc["facts"].append({
            "id": "cross-pod-local-eth-restore-at-41s",
            "kind": "network.fault.link-up", "kindVersion": 1,
            "ownerId": "ethernet-cable",
            "data": {"at": "41s"}, "references": [],
        })
    return doc


def cross_pod_local_ethernet_fault_expectations(
    *, broken: bool = True, recovered: bool = False,
) -> dict:
    """Native PingApp controls prove delivery *after* physical restoration.

    Before the 39s break, a 35s-start PingApp can receive at most ~4
    one-second probes. Requiring >=20 receptions in the recovery case,
    coupled with a positive loss rate, proves real post-41s delivery.
    """
    return direct_link_expectations(broken=broken, recovered=recovered)


def directed_arc_and_physical_fault_document(
    *, broken: bool = True, recovered: bool = False,
) -> dict:
    """One real source->sink NED arc alongside an independently faulted cable.

    Controls preserve their physical and functional topology, seed and workload.
    Only the original source-authored Ethernet cable receives transitions.
    """
    from tools.typed_v3_directed_fixture import directed_packet_document

    doc = direct_link_document(broken=broken, recovered=recovered)
    functional = directed_packet_document(slow=True)
    doc["id"] = "typed-v3-fault-with-directed-arc"
    doc["elements"].extend(functional["elements"])
    doc["relations"].extend(functional["relations"])
    return doc


def directed_arc_and_physical_fault_expectations(
    *, broken: bool = True, recovered: bool = False,
) -> dict:
    """Require independent directed delivery and true Ethernet PingApp behavior."""
    checks = direct_link_expectations(broken=broken, recovered=recovered)
    checks["assertions"].extend([
        {"moduleId": module, "scalar": "packets:count",
         "operator": ">=", "value": 10}
        for module in ("packet-producer", "packet-consumer")
    ])
    return checks
