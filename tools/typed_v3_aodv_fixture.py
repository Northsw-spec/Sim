"""AODV route-discovery acceptance on a directly connected ad hoc WLAN."""
from __future__ import annotations

from tools.typed_v3_wireless_fixture import typed_adhoc_ping_document


def aodv_document(*, destination_enabled: bool = True) -> dict:
    document = typed_adhoc_ping_document()
    document["id"] = "typed-v3-aodv-discovery" if destination_enabled else "typed-v3-aodv-no-destination"
    # Preserve the typed addresses and PingApp from the wireless product path.
    for owner in (("host-a", "host-b") if destination_enabled else ("host-a",)):
        document["facts"].append({
            "id": "aodv-" + owner, "kind": "network.routing.aodv", "kindVersion": 1,
            "ownerId": owner, "references": [],
            "data": {"hello": False, "destinationOnly": True, "retries": 2, "lifetimeSeconds": 3},
        })
    document["inetOverrides"]["settings"].extend([
        {"scope": "global", "path": "cmdenv-express-mode", "value": False},
        {"scope": "global", "path": "cmdenv-event-banners", "value": False},
        {"scope": "pattern", "pattern": "**", "path": "cmdenv-log-level", "value": "info"},
    ])
    return document


def aodv_expectations(*, destination_enabled: bool) -> dict:
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "host-a", "moduleSuffix": "app[1]", "scalar": "Pings sent",
         "operator": "=", "value": 9},
        {"moduleId": "host-a", "moduleSuffix": "app[1]", "scalar": "pingRxSeq:count",
         "operator": ">" if destination_enabled else "=", "value": 0},
    ]}
