"""IEEE 802.1Q CFM continuity checks on both ports of each INET MRP member."""
from dataclasses import replace

from .domain import DocumentError
from .engine_ir import EngineSetting
from .inet_mrp_binding import KIND as MRP

BINDING_ID = "inet-4.7.0-cfm-ccm-ring-v1"
KIND = "network.layer2.cfm-ccm"
ENABLE = "mrp.enableLinkCheckOnRing"
PERIOD = "mrp.ccmInterval"
INTERVALS = {"3.3ms": "3300us", "10ms": "10000us"}


def _endpoints(document):
    ring = {f["ownerId"] for f in document["facts"]
            if f["kind"] == MRP and f["kindVersion"] == 1}
    endpoints = {}
    for fact in document["facts"]:
        if fact["kind"] != KIND or fact["kindVersion"] != 1:
            continue
        owner = fact["ownerId"]
        if owner in endpoints:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "duplicate CFM endpoint")
        period = fact["data"]["interval"]
        if period not in INTERVALS:
            raise DocumentError("INVALID_DURATION", "INET CFM supports 3.3ms or 10ms")
        endpoints[owner] = period
    if endpoints and (ring != endpoints.keys() or len(set(endpoints.values())) != 1):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "all MRP members must use the same CCM interval")
    return sorted(endpoints.items())


def source_settings(document, plan, inventory):
    expected = []
    for owner, period in _endpoints(document):
        expected.append(EngineSetting("module", ENABLE, True, module_id=owner))
        expected.append(EngineSetting("module", PERIOD, {
            "type": "duration", "value": "3300us" if period == "3.3ms" else "10000us",
        }, module_id=owner))
    return tuple(expected)


def project(document, plan, inventory):
    settings = list(plan.settings)
    for owner, period in _endpoints(document):
        settings.extend((
            EngineSetting("module", ENABLE, True, module_id=owner),
            EngineSetting("module", PERIOD, {"type": "duration", "value": INTERVALS[period]},
                          module_id=owner),
        ))
    return replace(plan, settings=tuple(settings))
