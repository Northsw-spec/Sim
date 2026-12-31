"""Fail-closed input contract for a narrowly scoped INET 4.7 stationary WLAN.

This is source validation, NOT proof of association, radio delivery, or an
executable Wi-Fi protocol binding. No packet simulation takes place here.
"""
from __future__ import annotations

from .domain import DocumentError
from .engine_ir import EngineIR
from .inet_wlan_interface_binding import MANET_ROUTERS

WIRELESS_NODES = frozenset({
    "inet.node.inet.WirelessHost",
    "inet.node.inet.AdhocHost",
    "inet.node.wireless.AccessPoint",
}) | MANET_ROUTERS
SCALAR_MEDIUM = (
    "inet.physicallayer.wireless.ieee80211.packetlevel."
    "Ieee80211ScalarRadioMedium"
)
STATIONARY_SETTINGS = {
    "mobility.typename": "StationaryMobility",
    "mobility.initFromDisplayString": True,
    "mobility.updateFromDisplayString": False,
}


def validate_wireless_source(plan: EngineIR) -> None:
    """Require explicit medium/interface/position/mobility; never infer cables.

    Initially only one root radio medium and stationary one-radio nodes are
    admitted. Scoped/multi-radio/radio-motion variants need their own binding.
    """
    wireless = {n.identity: n for n in plan.nodes if n.ned_type in WIRELESS_NODES}
    media = [n for n in plan.nodes if n.ned_type == SCALAR_MEDIUM]
    if not wireless and not media:
        return
    if len(media) != 1 or not wireless:
        raise DocumentError("UNBOUND_RADIO_MEDIUM",
                            "a wireless model needs one explicit scalar radio medium")
    if media[0].ned_name != "radioMedium" or media[0].parent_group is not None:
        raise DocumentError("UNBOUND_RADIO_MEDIUM",
                            "radio medium must be a root module named radioMedium")
    declared = {}
    for setting in plan.settings:
        path = setting.path.casefold()
        pattern = (setting.pattern or "").casefold()
        if path.endswith("radiomediummodule"):
            raise DocumentError("UNBOUND_RADIO_MEDIUM",
                                "radio medium must not be redirected by INI override")
        if path == "numwlaninterfaces" and (
                setting.scope != "module" or setting.module_id in wireless):
            raise DocumentError("UNBOUND_RADIO_INTERFACE",
                                "WLAN count must be source-declared on the NED module")
        if setting.scope != "module":
            if ("mobility" in path or "mobility" in pattern
                    or path in {"typename", "initfromdisplaystring",
                                "updatefromdisplaystring", "initialx", "initialy", "initialz"}):
                raise DocumentError("UNBOUND_RADIO_MOBILITY",
                                    "global/wildcard INI options can rewrite physical radio inputs")
        if setting.scope == "module" and setting.module_id in wireless:
            if path.startswith("mobility.") and setting.path not in STATIONARY_SETTINGS:
                raise DocumentError("UNBOUND_RADIO_MOBILITY",
                                    "stationary source coordinates disallow extra mobility overrides")
            if setting.path in STATIONARY_SETTINGS:
                declared[(setting.module_id, setting.path)] = setting.value
    for identity, node in wireless.items():
        if node.parent_group is not None or node.ned_position is None:
            raise DocumentError("UNBOUND_RADIO_POSITION",
                                "wireless node must be at root with authored NED position")
        count = node.parameters.get("numWlanInterfaces")
        if type(count) is not int or count != 1:
            raise DocumentError("UNBOUND_RADIO_INTERFACE",
                                "single WLAN interface must be explicit, not inferred")
        for path, expected in STATIONARY_SETTINGS.items():
            value = declared.get((identity, path))
            if type(value) is not type(expected) or value != expected:
                raise DocumentError("UNBOUND_RADIO_MOBILITY",
                                    "stationary radio must initialize from its source NED position")
