"""Source-owned native DHCP T1/T2 demonstration (NOT product DHCP).

Uses actual StandardHost and native EthernetSwitch 3-link topology from
the successful two-host suite. The owner is the UNMODIFIED INET DhcpClient.
A second StandardHost is present but starts after sim-time limit, to prove
that the T1 and T2 messages arise from the same real bound owner.
"""
from __future__ import annotations

from tools.typed_v3_dhcp_expiry_fixture import native_dhcp_expiry_document

MAX_TIME = "28s"
CHALLENGER_START = "31s"
LEASE_TIME = "30s"
T1_SECONDS = 15
T2_SECONDS = 26


def native_dhcp_timers_document() -> dict:
    doc = native_dhcp_expiry_document()
    doc["id"] = "legacy-inet-dhcp-t1-renew-and-unanswered-t2-rebind"
    doc["simTimeLimit"] = MAX_TIME
    return doc
