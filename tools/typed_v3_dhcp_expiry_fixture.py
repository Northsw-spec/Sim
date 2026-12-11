"""Source-owned legacy-v1 expired-lease research fixture only.

Two independently instantiated native StandardHosts and one native
EthernetSwitch, inherited from the proven 3-link DHCP topology.
One-address server pool (.100), 30s lifetime, owner unbinds at 30s
without sending renewal or RELEASE; second normal client starts at 31s.
"""
from __future__ import annotations

from tools.typed_v3_dhcp_two_host_fixture import native_two_host_dhcp_document

START = "31s"
MAX_TIME = "33s"
ONE_POOL_ADDRESS = "192.0.2.100"


def native_dhcp_expiry_document() -> dict:
    document = native_two_host_dhcp_document()
    document["id"] = "legacy-inet-dhcp-two-host-expiry-reclamation"
    document["simTimeLimit"] = MAX_TIME
    settings = document["settings"]
    for module, path, value in (
        ("server", "app[0].maxNumClients", 1),
        ("challenger", "app[0].startTime", {"type": "duration", "value": START}),
    ):
        matching = [item for item in settings if item.get("moduleId") == module
                    and item.get("path") == path]
        if len(matching) != 1:
            raise RuntimeError("lease expiry fixture lost exact source setting")
        matching[0]["value"] = value
    return document
