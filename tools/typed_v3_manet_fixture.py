"""Bounded native GPSR and partial DSDV scenarios using the product WLAN path."""
from __future__ import annotations

from sim.inet_manet_binding import DSDV_KIND, DSDV_ROUTER, GPSR_KIND, GPSR_ROUTER
from tools.typed_v3_wireless_fixture import typed_adhoc_ping_document

CASE_IDS = (
    "typed-v3-gpsr-gg", "typed-v3-gpsr-rng", "typed-v3-gpsr-distant",
    "typed-v3-dsdv-discovery", "typed-v3-dsdv-no-destination",
)


def manet_document(case: str) -> dict:
    if case not in CASE_IDS:
        raise ValueError("unknown MANET acceptance case")
    gpsr = "-gpsr-" in case
    distant = case == "typed-v3-gpsr-distant"
    dest_enabled = case != "typed-v3-dsdv-no-destination"
    doc = typed_adhoc_ping_document(distant=distant)
    doc["id"] = case
    kind, node_type = (GPSR_KIND, GPSR_ROUTER) if gpsr else (DSDV_KIND, DSDV_ROUTER)
    for owner in (("host-a", "host-b") if dest_enabled else ("host-a",)):
        node = next(e for e in doc["elements"] if e["id"] == owner)
        node["properties"]["binding"]["nedType"] = node_type
        data = ({"planarization": "RNG" if case.endswith("rng") else "GG",
                 "beaconSeconds": 1, "validitySeconds": 5} if gpsr else
                {"helloSeconds": 2, "lifetimeSeconds": 8})
        doc["facts"].append({"id": "manet-" + owner, "kind": kind, "kindVersion": 1,
                             "ownerId": owner, "references": [], "data": data})
    doc["inetOverrides"]["settings"].extend([
        {"scope": "global", "path": "cmdenv-express-mode", "value": False},
        {"scope": "global", "path": "cmdenv-event-banners", "value": False},
        {"scope": "pattern", "pattern": "**", "path": "cmdenv-log-level", "value": "info"},
    ])
    return doc


def manet_expectations(case: str) -> dict:
    if case not in CASE_IDS:
        raise ValueError("unknown MANET acceptance case")
    assertions = [{"moduleId": "host-a", "moduleSuffix": "app[0]",
                   "scalar": "Pings sent", "operator": "=", "value": 9}]
    if case != "typed-v3-dsdv-no-destination":
        assertions.append({"moduleId": "host-a", "moduleSuffix": "app[0]",
                           "scalar": "pingRxSeq:count",
                           "operator": "=" if case == "typed-v3-gpsr-distant" else ">",
                           "value": 0})
    return {"schemaVersion": 1, "assertions": assertions}
