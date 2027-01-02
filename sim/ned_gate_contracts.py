"""Pinned, source-reviewed *direct* NED gate signatures for INET 4.7.0.

These contracts are independent evidence for NED gate declarations, not
executable adapters, evaluated vector sizes, inferred inherited gates, or
proof of physical link connectivity/packet delivery.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class NedGateShape:
    name: str
    direction: str
    is_vector: bool = False
    size_expression: str | None = None


@dataclass(frozen=True)
class NedGateContract:
    ned_type: str
    source_sha256: str
    kind: str
    direct_gates: tuple[NedGateShape, ...]


# Product NED sources are separate from the pinned upstream NEDXML index.
PRODUCT_NED_GATE_CONTRACTS: tuple[NedGateContract, ...] = (
    NedGateContract(
        "sim.observers.SimControlPort",
        "4f16bebba7f53ca3bf7f2e53541cb74c36d5566d04ba33643a402df54766fa78",
        "simple", (NedGateShape("ethg", "inout", True),),
    ),
)

# Every tuple below was checked against the pinned native NEDXML AST.
# Empty [] means a gate vector with late-bound size, NOT a scalar.
NED_GATE_CONTRACTS: tuple[NedGateContract, ...] = (
    NedGateContract(
        "inet.applications.common.SinkApp",
        "6c355e7aa6cc1624dea14eba30210ec41c24309914494669f8a4002e20868073", "module",
        (
            NedGateShape("socketIn", "input"),
            NedGateShape("socketOut", "output"),
        ),
    ),
    NedGateContract(
        "inet.applications.ipapp.IpApp",
        "235180b8dc5ebed6f9001d77c1136702aadda62d1baa8e67f9c1445f4661d5cf", "module",
        (
            NedGateShape("socketIn", "input"),
            NedGateShape("socketOut", "output"),
        ),
    ),
    NedGateContract(
        "inet.applications.ipapp.IpSocketIo",
        "4d951f7aff7feba8b59c6002a6ef1ca776f553461e5c5be7d7ab023eea8e2344", "simple",
        (
            NedGateShape("trafficIn", "input"),
            NedGateShape("trafficOut", "output"),
            NedGateShape("socketIn", "input"),
            NedGateShape("socketOut", "output"),
        ),
    ),
    NedGateContract(
        "inet.routing.aodv.Aodv",
        "893a082ca2670c7764e62db01927f025931474f107437dd548db893171da2682", "simple",
        (NedGateShape("socketIn", "input"), NedGateShape("socketOut", "output")),
    ),
    NedGateContract(
        "inet.applications.pingapp.PingApp",
        "40fca9c813225d405967d613d5e3d19d337b0044df2959951306ea8925f2e64a", "simple",
        (
            NedGateShape("socketIn", "input"),
            NedGateShape("socketOut", "output"),
        ),
    ),
    NedGateContract(
        "inet.applications.sctpapp.SctpClient",
        "0851ecb8eea9d0e11b03d036450772699728368f9e8acf8de92a1650c2655b83", "simple",
        (NedGateShape("socketIn", "input"), NedGateShape("socketOut", "output")),
    ),
    NedGateContract(
        "inet.applications.sctpapp.SctpServer",
        "58f31759796bee633424978cdf2761adda04c76cabdf3754474c6b56c71b4b4a", "simple",
        (NedGateShape("socketIn", "input"), NedGateShape("socketOut", "output")),
    ),
    NedGateContract(
        "inet.applications.tcpapp.TcpSessionApp",
        "c7180236aac229bcb9dcb9e1474d5e65f68197986e012578dc2459cd7c7c291b", "simple",
        (
            NedGateShape("socketIn", "input"),
            NedGateShape("socketOut", "output"),
        ),
    ),
    NedGateContract(
        "inet.applications.udpapp.UdpBasicApp",
        "7d3048fad04fa2b287e7fbe1d31b314cd2617aa89a4c4d86c0b18e1e4b06b8ab", "simple",
        (
            NedGateShape("socketIn", "input"),
            NedGateShape("socketOut", "output"),
        ),
    ),
    NedGateContract(
        "inet.applications.udpapp.UdpSink",
        "489c7072baa1997074ea549dfc732c41ac6b9e59f7b39eb7bde070cfd15e9fc7", "simple",
        (NedGateShape("socketIn", "input"), NedGateShape("socketOut", "output")),
    ),
    NedGateContract(
        "inet.applications.udpapp.UdpEchoApp",
        "ec8df650fc173fe8ac1495a2602747aa44a8a3a1217ddb1a6a20c5988daff09b", "simple",
        (
            NedGateShape("socketIn", "input"),
            NedGateShape("socketOut", "output"),
        ),
    ),
    NedGateContract(
        "inet.queueing.common.OmittedPacketFlow",
        "f89c1312523fc2d9d60bad499878ddd76bd01b6d1f4be65194ccf61292299503", "module",
        (
            NedGateShape("in", "input"),
            NedGateShape("out", "output"),
        ),
    ),
    NedGateContract(
        "inet.queueing.contract.IActivePacketSource",
        "3a6de10ca55da4a8358616370945f8f1a093dfb4255386a441b1f18d815bdc3a", "moduleinterface",
        (
            NedGateShape("out", "output"),
        ),
    ),
    NedGateContract(
        "inet.queueing.contract.IPassivePacketSink",
        "eb7cde096e6cebb2b12e2786d0860757c1b3b0b8dc4dc88d760b845c75688fb0", "moduleinterface",
        (
            NedGateShape("in", "input"),
        ),
    ),
    NedGateContract(
        "inet.queueing.sink.PassivePacketSink",
        "7dde7cf6f16984e761159cba072b761d759c4d68bc9c18c546332c5755099dd9", "simple",
        (
            NedGateShape("in", "input"),
        ),
    ),
    NedGateContract(
        "inet.queueing.source.ActivePacketSource",
        "3c83533b3da831dff0af46ef6fc430866990d4410ec4334872c66f2aca28b048", "simple",
        (
            NedGateShape("out", "output"),
        ),
    ),
    NedGateContract(
        "inet.common.MessageDispatcher",
        "5b5528a4a857b0dfd1f954f691cf9c8b64a702475c34116c460725faf968b1a8", "simple",
        (
            NedGateShape("in", "input", True),
            NedGateShape("out", "output", True),
        ),
    ),
    NedGateContract(
        "inet.node.base.LinkLayerNodeBase",
        "840e85974fe76baaac3283c1218ef0abd3617a030c9329fcaa0332ed9da1dc12", "module",
        (
            NedGateShape("radioIn", "input", True, "numWlanInterfaces"),
            NedGateShape("pppg", "inout", True, "numPppInterfaces"),
            NedGateShape("ethg", "inout", True, "numEthInterfaces"),
        ),
    ),
    NedGateContract(
        "inet.node.contract.IEthernetNetworkNode",
        "a45d4804bdf763e11d360a8223fe439ad01c5d9db3b10d74a657dd4a3c62128c", "moduleinterface",
        (
            NedGateShape("ethg", "inout", True, "numEthInterfaces"),
        ),
    ),
    NedGateContract(
        "inet.node.ethernet.EthernetSwitch",
        "66b3183d7998d691e48761ae0245cc9ac32688710158fccca843eb5e035d3482", "module",
        (
            NedGateShape("ethg", "inout", True, "numEthInterfaces"),
        ),
    ),
    NedGateContract(
        "inet.node.ethernet.EthernetHub",
        "153e31a1aa47cc2e39c20c8fb46b88d3481c8ba6095db010e27100d5ec67388f", "simple",
        (NedGateShape("ethg", "inout", True),),
    ),
    NedGateContract(
        "inet.node.wireless.AccessPoint",
        "44a3aae938a0e1e5fa866c10ac25af7949f1ffc300be4eaf9233283230681155", "module",
        (
            NedGateShape("radioIn", "input", True, "numWlanInterfaces"),
            NedGateShape("ethg", "inout", True),
        ),
    ),

    NedGateContract(
        "inet.common.ModuleMixin",
        "db95cd448dbe407beeb3ff364e0da96d35e2b745dca1574eea9edb74d54396d8", "simple",
        (),
    ),
    NedGateContract(
        "inet.common.Module",
        "4a2a7ac0b530514b349de469fe61e1e11c8113c86a09a58f176d67d477369e04", "module",
        (),
    ),
    NedGateContract(
        "inet.common.SimpleModule",
        "99479f659bf8ef494a29dce603348c779e53ba0b6f89a444adb2c76f2878b4f6", "simple",
        (),
    ),
    NedGateContract(
        "inet.node.base.NodeBase",
        "644a302bb25a6e0822d72e12e499abec356f0896bbc7d99213d978ca79f2c79b", "module",
        (),
    ),
    NedGateContract(
        "inet.node.base.NetworkLayerNodeBase",
        "05486a5596b6fb558e10877ca4e126c65d80d3d5b9f58927b67a4019c5105fd3", "module",
        (),
    ),
    NedGateContract(
        "inet.node.base.TransportLayerNodeBase",
        "45856da1465f6e5b6a1757bf83a285d0402dffb16f4a0fe2e87e0b8f33856244", "module",
        (),
    ),
    NedGateContract(
        "inet.node.base.ApplicationLayerNodeBase",
        "7ba10fd2ff3659396a141489e8cbb13596cbbc351a6779e66f7e76c441dcbda4", "module",
        (),
    ),
    NedGateContract(
        "inet.node.inet.StandardHost",
        "25b0ac998ee06b1e3c11bc3fcb611b94e04df7250b888df473837f42bfcf9112", "module",
        (),
    ),
    NedGateContract(
        "inet.node.inet.WirelessHost",
        "b9c61aca56085377a0f1715c58c843da8e90a71b122d31a1548977fea8cf3fe0", "module",
        (),
    ),
    NedGateContract(
        "inet.node.inet.AdhocHost",
        "90e0572e043825dd9f576529ef7cec325af9f10879fc32a34181af8d9eec4814", "module",
        (),
    ),
    NedGateContract(
        "inet.node.gpsr.GpsrRouter",
        "7735e90cae2eb9550ec7bd2e23af09f3fb3f0af413dd7df8b0c2f9623a89a2b5", "module", (),
    ),
    NedGateContract(
        "inet.node.dsdv.DsdvRouter",
        "4fe1a284bc61f5f392818ed3f933170e8c575a59a6bafeae48ca8d0af30f4b6c", "module", (),
    ),
    NedGateContract(
        "inet.routing.gpsr.Gpsr",
        "a4887947a21d92d7f846077fa72cd329750d9969fd5bf29f98a551d44465c4eb", "simple",
        (NedGateShape("ipIn", "input"), NedGateShape("ipOut", "output")),
    ),
    NedGateContract(
        "inet.routing.dsdv.Dsdv",
        "8a294ef9e0efad84881c78e60e0a37f9110ef95c08301c8d88ee3fe934f98bf2", "simple",
        (NedGateShape("ipIn", "input"), NedGateShape("ipOut", "output")),
    ),
    NedGateContract(
        "inet.applications.tcpapp.TcpServerHostApp",
        "7f3a3e01f3c837fcda223ba253fe3703eb0fe178e7f4af2fc4c94cdc1a0e31d4", "simple",
        (
            NedGateShape("socketIn", "input"),
            NedGateShape("socketOut", "output"),
        ),
    ),
    NedGateContract(
        "inet.applications.tcpapp.TcpEchoApp",
        "83a7ee1d9dd49c45f422eebb64b1517c8e3e775c9d0ab73d2b1d2a48170ac3ed", "simple",
        (),
    ),
)
