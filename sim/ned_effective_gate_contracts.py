"""Source-reviewed full NED gate ancestry, never runtime gate instance proof.

The listed chains are deliberately complete to a root with no NED parent.
Every member must have a separately hash-bound *complete direct* gate
contract. An omitted or unreviewed ancestor makes the claim invalid.
"""
from __future__ import annotations

from dataclasses import dataclass

from .ned_gate_contracts import NedGateShape

_ADHOC_ANCESTRY = (
    "inet.common.ModuleMixin", "inet.common.Module", "inet.node.base.NodeBase",
    "inet.node.base.LinkLayerNodeBase", "inet.node.base.NetworkLayerNodeBase",
    "inet.node.base.TransportLayerNodeBase", "inet.node.base.ApplicationLayerNodeBase",
    "inet.node.inet.StandardHost", "inet.node.inet.WirelessHost", "inet.node.inet.AdhocHost",
)
_ADHOC_GATES = (
    NedGateShape("radioIn", "input", True, "numWlanInterfaces"),
    NedGateShape("pppg", "inout", True, "numPppInterfaces"),
    NedGateShape("ethg", "inout", True, "numEthInterfaces"),
)

@dataclass(frozen=True)
class NedEffectiveGateContract:
    owner_type: str
    reviewed_ancestry_root_first: tuple[str, ...]
    expected_effective_gates: tuple[NedGateShape, ...]


NED_EFFECTIVE_GATE_CONTRACTS: tuple[NedEffectiveGateContract, ...] = (
    *(NedEffectiveGateContract(owner, _ADHOC_ANCESTRY + (owner,), _ADHOC_GATES)
      for owner in ("inet.node.gpsr.GpsrRouter", "inet.node.dsdv.DsdvRouter")),
    NedEffectiveGateContract(
        owner_type="inet.applications.tcpapp.TcpEchoApp",
        reviewed_ancestry_root_first=(
            "inet.common.ModuleMixin",
            "inet.common.SimpleModule",
            "inet.applications.tcpapp.TcpServerHostApp",
            "inet.applications.tcpapp.TcpEchoApp",
        ),
        expected_effective_gates=(
            NedGateShape("socketIn", "input"),
            NedGateShape("socketOut", "output"),
        ),
    ),
    NedEffectiveGateContract(
        owner_type="inet.node.ethernet.EthernetHub",
        reviewed_ancestry_root_first=(
            "inet.common.ModuleMixin",
            "inet.common.SimpleModule",
            "inet.node.ethernet.EthernetHub",
        ),
        expected_effective_gates=(
            NedGateShape("ethg", "inout", True),
        ),
    ),
    NedEffectiveGateContract(
        owner_type="inet.node.inet.StandardHost",
        reviewed_ancestry_root_first=(
            "inet.common.ModuleMixin",
            "inet.common.Module",
            "inet.node.base.NodeBase",
            "inet.node.base.LinkLayerNodeBase",
            "inet.node.base.NetworkLayerNodeBase",
            "inet.node.base.TransportLayerNodeBase",
            "inet.node.base.ApplicationLayerNodeBase",
            "inet.node.inet.StandardHost",
        ),
        expected_effective_gates=(
            NedGateShape("radioIn", "input", True, "numWlanInterfaces"),
            NedGateShape("pppg", "inout", True, "numPppInterfaces"),
            NedGateShape("ethg", "inout", True, "numEthInterfaces"),
        ),
    ),
    NedEffectiveGateContract(
        owner_type="inet.node.inet.AdhocHost",
        reviewed_ancestry_root_first=(
            "inet.common.ModuleMixin",
            "inet.common.Module",
            "inet.node.base.NodeBase",
            "inet.node.base.LinkLayerNodeBase",
            "inet.node.base.NetworkLayerNodeBase",
            "inet.node.base.TransportLayerNodeBase",
            "inet.node.base.ApplicationLayerNodeBase",
            "inet.node.inet.StandardHost",
            "inet.node.inet.WirelessHost",
            "inet.node.inet.AdhocHost",
        ),
        expected_effective_gates=(
            NedGateShape("radioIn", "input", True, "numWlanInterfaces"),
            NedGateShape("pppg", "inout", True, "numPppInterfaces"),
            NedGateShape("ethg", "inout", True, "numEthInterfaces"),
        ),
    ),
    NedEffectiveGateContract(
        owner_type="inet.queueing.common.OmittedPacketFlow",
        reviewed_ancestry_root_first=(
            "inet.common.ModuleMixin",
            "inet.common.Module",
            "inet.queueing.common.OmittedPacketFlow",
        ),
        expected_effective_gates=(
            NedGateShape("in", "input"),
            NedGateShape("out", "output"),
        ),
    ),
)
