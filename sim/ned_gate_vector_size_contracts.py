"""Pinned NED source provenance for vector gates, never runtime vector counts.

These reviewed contracts specify the exact native NED parameter declaration
and subsequent default-expression assignments along a completely reviewed
owner ancestry. The strings "0" and "1" are SOURCE EXPRESSION TEXT; they
MUST NOT be interpreted as instantiated gate counts by this component.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class NedGateVectorSizeSource:
    owner_type: str
    gate: str
    # None means the NED gate vector is declared without a size expression.
    parameter: str | None
    # (declaring/assigning NED type, source expression text, isDefault flag).
    # Ordered from the original typed declaration through later assignments.
    reviewed_source_expressions: tuple[tuple[str, str, bool], ...] = ()


_LINK = "inet.node.base.LinkLayerNodeBase"
_STANDARD = "inet.node.inet.StandardHost"
_ADHOC = "inet.node.inet.AdhocHost"
_WIRELESS = "inet.node.inet.WirelessHost"

NED_GATE_VECTOR_SIZE_CONTRACTS: tuple[NedGateVectorSizeSource, ...] = (
    *(NedGateVectorSizeSource(
        owner, gate, parameter, ((_LINK, "0", True),) + extra,
    ) for owner in ("inet.node.gpsr.GpsrRouter", "inet.node.dsdv.DsdvRouter")
      for gate, parameter, extra in (
          ("radioIn", "numWlanInterfaces", ((_WIRELESS, "1", True),)),
          ("pppg", "numPppInterfaces", ()), ("ethg", "numEthInterfaces", ()),
      )),
    NedGateVectorSizeSource(
        _STANDARD, "radioIn", "numWlanInterfaces", ((_LINK, "0", True),),
    ),
    NedGateVectorSizeSource(
        _STANDARD, "pppg", "numPppInterfaces", ((_LINK, "0", True),),
    ),
    NedGateVectorSizeSource(
        _STANDARD, "ethg", "numEthInterfaces", ((_LINK, "0", True),),
    ),
    NedGateVectorSizeSource(
        _ADHOC, "radioIn", "numWlanInterfaces",
        ((_LINK, "0", True), (_WIRELESS, "1", True)),
    ),
    NedGateVectorSizeSource(
        _ADHOC, "pppg", "numPppInterfaces", ((_LINK, "0", True),),
    ),
    NedGateVectorSizeSource(
        _ADHOC, "ethg", "numEthInterfaces", ((_LINK, "0", True),),
    ),
    NedGateVectorSizeSource(
        "inet.node.ethernet.EthernetSwitch", "ethg", "numEthInterfaces",
        (("inet.node.ethernet.EthernetSwitch", "0", True),),
    ),
    NedGateVectorSizeSource(
        "inet.node.wireless.AccessPoint", "radioIn", "numWlanInterfaces",
        (("inet.node.wireless.AccessPoint", "1", True),),
    ),
    NedGateVectorSizeSource(
        "inet.node.wireless.AccessPoint", "ethg", None,
    ),
)
