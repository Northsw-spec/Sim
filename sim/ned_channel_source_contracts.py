"""Pinned *direct* NED channel source declarations in INET 4.7.0.

These source facts were checked against OMNeT++ 6.4 native NEDXML, and
must still pass tools/audit_ned_channels.py against freshly parsed native
AST. Inherited ned.DatarateChannel builtin parameter definitions are NOT
in this INET NED index; a channel source contract cannot on its own
certify runtime channel parameter evaluation, units or packet behavior.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class NedChannelPropertyKey:
    name: str
    literals: tuple[str, ...]


@dataclass(frozen=True)
class NedChannelProperty:
    name: str
    keys: tuple[NedChannelPropertyKey, ...]


@dataclass(frozen=True)
class NedChannelParameter:
    name: str
    type_name: str | None
    source_expression: str
    default: bool
    is_pattern: bool = False
    is_volatile: bool = False
    properties: tuple[NedChannelProperty, ...] = ()


@dataclass(frozen=True)
class NedChannelSourceContract:
    channel_type: str
    source_sha256: str
    source_path: str
    direct_parent_name: str
    source_imports: tuple[str, ...]
    direct_parameters: tuple[NedChannelParameter, ...]


_CABLE_SOURCE_SHA = "c7b6d9d69d51596c7d94251fd6c3ea94092fc3e65d5c292f992b35fd34139b26"
_ETH_SOURCE_SHA = "4dbfeef3bf4d791ab4c61546ae8ed829829fe6ecb6a68ec1891e0118725fd165"

NED_CHANNEL_SOURCE_CONTRACTS: tuple[NedChannelSourceContract, ...] = (
    NedChannelSourceContract(
        "inet.common.Cable", _CABLE_SOURCE_SHA,
        "src/inet/common/Cable.ned", "DatarateChannel",
        ("ned.DatarateChannel",),
        (
            NedChannelParameter("enabledLineStyle", "string", '"solid"', True),
            NedChannelParameter("disabledLineStyle", "string", '"dashed"', True),
            NedChannelParameter("disabledIcon", "string", '"status/cross"', True),
        ),
    ),
    NedChannelSourceContract(
        "inet.node.ethernet.EthernetLink", _ETH_SOURCE_SHA,
        "src/inet/node/ethernet/EthernetLink.ned", "Cable",
        ("inet.common.Cable",),
        (
            NedChannelParameter(
                "length", "double", "10m", True,
                properties=(NedChannelProperty(
                    "unit", (NedChannelPropertyKey("", ("m",)),),
                ),),
            ),
            NedChannelParameter("delay", None,
                                'replaceUnit(length / 2e8, "s")', True),
        ),
    ),
    NedChannelSourceContract(
        "inet.node.ethernet.Eth100M", _ETH_SOURCE_SHA,
        "src/inet/node/ethernet/EthernetLink.ned", "EthernetLink",
        ("inet.common.Cable",),
        (NedChannelParameter("datarate", None, "100Mbps", False),),
    ),
    NedChannelSourceContract(
        "inet.node.ethernet.Eth1G", _ETH_SOURCE_SHA,
        "src/inet/node/ethernet/EthernetLink.ned", "EthernetLink",
        ("inet.common.Cable",),
        (NedChannelParameter("datarate", None, "1Gbps", False),),
    ),
)
