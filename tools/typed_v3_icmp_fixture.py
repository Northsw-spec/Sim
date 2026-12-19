"""Stable v3 ICMP fixture entry point; no legacy-source builder or migration."""
from __future__ import annotations

from tools.typed_v3_ipv4_fixture import traffic_document


def typed_traffic_document():
    """Return one directly authored v3 document with executable ICMP@2."""
    return traffic_document()
