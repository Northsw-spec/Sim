"""Curated INET 4.7 NED inheritance and parametric-submodule contracts.

The broad discovery inventory proves only that a NED declaration exists. It
does not include effective inherited parameters, interfaces or parametric
submodule assignments. These *partial*, source-reviewed contracts close that
gap for selected types without misrepresenting other discovered INET models
as executable bindings. No packet behavior is implemented here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

INET_VERSION = "4.7.0"


@dataclass(frozen=True)
class NedSubmoduleSlot:
    """Reviewed *parametric* NED submodule contract.

    Empty typename only means absence when the upstream declaration has an
    explicit `if typename != ""` guard. This differs from an unconditional
    slot or one with an @omittedTypename fallback, neither of which should
    silently be treated as an absent submodule.
    """
    required_interface: str
    default_type: str
    presence: str = "always"


@dataclass(frozen=True)
class NedInterfaceContract:
    """Reviewed NED interface-level @omittedTypename contract.

    A fallback module is instantiated at network-building time and can later
    remove itself. It is not equivalent to a conditional module that is never
    constructed, and it is not guessed from the submodule declaration.
    """
    ned_type: str
    source_sha256: str
    omitted_type: str | None = None
    omitted_type_sha256: str | None = None


NED_INTERFACE_CONTRACTS: tuple[NedInterfaceContract, ...] = (
    NedInterfaceContract(
        "inet.queueing.contract.IPacketFlow",
        "048694cfd8e1c24072965df18621d244921f6e9517e40728fb5c4eaf65df89b5",
        "inet.queueing.common.OmittedPacketFlow",
        "f89c1312523fc2d9d60bad499878ddd76bd01b6d1f4be65194ccf61292299503",
    ),
)


@dataclass(frozen=True)
class ResolvedNedSubmodule:
    slot: str
    selected_type: str | None
    present: bool
    source: str


@dataclass(frozen=True)
class NedVectorSlotContract:
    """A pinned source-reviewed NED submodule vector inherited by an owner.

    Declaring class and owner class must both be pinned. Inherited submodule
    vectors cannot be assumed from a type-name suffix or application labels.
    """
    owner_type: str
    owner_source_sha256: str
    declaring_type: str
    declaring_source_sha256: str
    slot: str
    size_parameter: str
    required_interface: str
    required_interface_sha256: str
    # Intermediate types in the verified INET NED extends chain, ordered
    # from the concrete owner towards the declaring ancestor.
    inherited_through: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ResolvedNedVectorChild:
    slot: str
    index: int
    selected_type: str


NED_VECTOR_CONTRACTS: tuple[NedVectorSlotContract, ...] = (
    *(NedVectorSlotContract(
        owner, digest, "inet.node.base.ApplicationLayerNodeBase",
        "7ba10fd2ff3659396a141489e8cbb13596cbbc351a6779e66f7e76c441dcbda4",
        "app", "numApps", "inet.applications.contract.IApp",
        "a52777aaecb248d3afd3d753fc255ec8199b030fc0cad0dc79f04c87870b4d4a",
        inherited_through=(
            ("inet.node.inet.AdhocHost", "90e0572e043825dd9f576529ef7cec325af9f10879fc32a34181af8d9eec4814"),
            ("inet.node.inet.WirelessHost", "b9c61aca56085377a0f1715c58c843da8e90a71b122d31a1548977fea8cf3fe0"),
            ("inet.node.inet.StandardHost", "25b0ac998ee06b1e3c11bc3fcb611b94e04df7250b888df473837f42bfcf9112"),
        ),
    ) for owner, digest in (
        ("inet.node.gpsr.GpsrRouter", "7735e90cae2eb9550ec7bd2e23af09f3fb3f0af413dd7df8b0c2f9623a89a2b5"),
        ("inet.node.dsdv.DsdvRouter", "4fe1a284bc61f5f392818ed3f933170e8c575a59a6bafeae48ca8d0af30f4b6c"),
    )),
    NedVectorSlotContract(
        "inet.node.inet.Router",
        "49bc65b5e68ab9abed8804b3beffada4661404b902078dd88d999e0a1bd629c6",
        "inet.node.base.ApplicationLayerNodeBase",
        "7ba10fd2ff3659396a141489e8cbb13596cbbc351a6779e66f7e76c441dcbda4",
        "app", "numApps", "inet.applications.contract.IApp",
        "a52777aaecb248d3afd3d753fc255ec8199b030fc0cad0dc79f04c87870b4d4a",
    ),
    NedVectorSlotContract(
        "inet.node.inet.StandardHost",
        "25b0ac998ee06b1e3c11bc3fcb611b94e04df7250b888df473837f42bfcf9112",
        "inet.node.base.ApplicationLayerNodeBase",
        "7ba10fd2ff3659396a141489e8cbb13596cbbc351a6779e66f7e76c441dcbda4",
        "app", "numApps", "inet.applications.contract.IApp",
        "a52777aaecb248d3afd3d753fc255ec8199b030fc0cad0dc79f04c87870b4d4a",
    ),
    NedVectorSlotContract(
        "inet.node.inet.AdhocHost",
        "90e0572e043825dd9f576529ef7cec325af9f10879fc32a34181af8d9eec4814",
        "inet.node.base.ApplicationLayerNodeBase",
        "7ba10fd2ff3659396a141489e8cbb13596cbbc351a6779e66f7e76c441dcbda4",
        "app", "numApps", "inet.applications.contract.IApp",
        "a52777aaecb248d3afd3d753fc255ec8199b030fc0cad0dc79f04c87870b4d4a",
        inherited_through=(
            ("inet.node.inet.WirelessHost",
             "b9c61aca56085377a0f1715c58c843da8e90a71b122d31a1548977fea8cf3fe0"),
            ("inet.node.inet.StandardHost",
             "25b0ac998ee06b1e3c11bc3fcb611b94e04df7250b888df473837f42bfcf9112"),
        ),
    ),
)
MAX_REVIEWED_VECTOR_SIZE = 256


@dataclass(frozen=True)
class NedTypeContract:
    ned_type: str
    source_sha256: str
    parent: str | None = None
    own_parameters: Mapping[str, str] = field(default_factory=dict)
    implements: frozenset[str] = frozenset()
    # Parametric child name -> required NED moduleinterface. These are
    # *submodule typename assignments*, not ordinary node NED parameters.
    parametric_slots: Mapping[str, NedSubmoduleSlot] = field(default_factory=dict)
    # Fixed children are inherited from the real compound module's NED body.
    # Unlike a parametric child, they have no configurable .typename.
    static_submodules: Mapping[str, str] = field(default_factory=dict)
    complete_parameter_inheritance: bool = True
    # True proves the direct child list is complete, not nested descendants
    # or inherited, dynamically created children.
    complete_direct_submodules: bool = False


NED_CONTRACTS: tuple[NedTypeContract, ...] = (
    NedTypeContract(
        "inet.common.ModuleMixin",
        "db95cd448dbe407beeb3ff364e0da96d35e2b745dca1574eea9edb74d54396d8",
        own_parameters={"displayStringTextFormat": "string"},
    ),
    NedTypeContract(
        "inet.common.SimpleModule",
        "99479f659bf8ef494a29dce603348c779e53ba0b6f89a444adb2c76f2878b4f6",
        parent="inet.common.ModuleMixin",
    ),
    NedTypeContract(
        "inet.networklayer.configurator.base.L3NetworkConfiguratorBase",
        "d9f60ff7321a771d39e62757dcc50d56cc768244d7fc8b4fef84dc4dcf1a0ac1",
        parent="inet.common.SimpleModule",
        own_parameters={
            "minLinkWeight": "double",
            "configureIsolatedNetworksSeparatly": "bool",
        },
        implements=frozenset({
            "inet.networklayer.configurator.contract.IL3NetworkConfigurator",
        }),
    ),
    NedTypeContract(
        "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator",
        "15997fceb85d381a45a1b4717318a67c1900fca321f22ad99f6e1ffd398ff498",
        parent="inet.networklayer.configurator.base.L3NetworkConfiguratorBase",
        own_parameters={
            "config": "xml",
            "assignAddresses": "bool",
            "assignAddressesToHosts": "bool",
            "addStaticRoutes": "bool",
            "addDefaultRoutes": "bool",
            "addDirectRoutes": "bool",
            "addRemoteRoutes": "bool",
            "addManualRoutes": "bool",
            "dumpTopology": "bool",
            "dumpLinks": "bool",
            "dumpAddresses": "bool",
            "dumpRoutes": "bool",
        },
    ),

    NedTypeContract(
        "inet.applications.sctpapp.SctpClient",
        "0851ecb8eea9d0e11b03d036450772699728368f9e8acf8de92a1650c2655b83",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.sctpapp.SctpServer",
        "58f31759796bee633424978cdf2761adda04c76cabdf3754474c6b56c71b4b4a",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    # The following application types are used by the existing native
    # pinned-engine ICMP, UDP, TCP and mixed traffic integration suites.
    # Their NED extends/like declarations have been independently reviewed.
    # Parameter completeness is intentionally NOT asserted by these records.
    NedTypeContract(
        "inet.routing.aodv.Aodv",
        "893a082ca2670c7764e62db01927f025931474f107437dd548db893171da2682",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.pingapp.PingApp",
        "40fca9c813225d405967d613d5e3d19d337b0044df2959951306ea8925f2e64a",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.udpapp.UdpBasicApp",
        "7d3048fad04fa2b287e7fbe1d31b314cd2617aa89a4c4d86c0b18e1e4b06b8ab",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.udpapp.UdpSink",
        "489c7072baa1997074ea549dfc732c41ac6b9e59f7b39eb7bde070cfd15e9fc7",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.udpapp.UdpEchoApp",
        "ec8df650fc173fe8ac1495a2602747aa44a8a3a1217ddb1a6a20c5988daff09b",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.tcpapp.TcpSessionApp",
        "c7180236aac229bcb9dcb9e1474d5e65f68197986e012578dc2459cd7c7c291b",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.tcpapp.TcpServerHostApp",
        "7f3a3e01f3c837fcda223ba253fe3703eb0fe178e7f4af2fc4c94cdc1a0e31d4",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.tcpapp.TcpEchoApp",
        "83a7ee1d9dd49c45f422eebb64b1517c8e3e775c9d0ab73d2b1d2a48170ac3ed",
        parent="inet.applications.tcpapp.TcpServerHostApp",
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.common.SinkApp",
        "6c355e7aa6cc1624dea14eba30210ec41c24309914494669f8a4002e20868073",
        implements=frozenset({"inet.applications.contract.IApp"}),
        parametric_slots={
            "sink": NedSubmoduleSlot(
                required_interface="inet.queueing.contract.IPassivePacketSink",
                default_type="inet.queueing.sink.PassivePacketSink",
                presence="always",
            ),
        },
        complete_direct_submodules=True,
    ),
    # IpApp declares six direct children. Nested descendants are intentionally
    # NOT assumed to be a complete transitive compound-module hierarchy.
    NedTypeContract(
        "inet.applications.ipapp.IpApp",
        "235180b8dc5ebed6f9001d77c1136702aadda62d1baa8e67f9c1445f4661d5cf",
        own_parameters={"interfaceTableModule": "string"},
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
        parametric_slots={
            "source": NedSubmoduleSlot(
                "inet.queueing.contract.IActivePacketSource",
                "inet.queueing.source.ActivePacketSource",
                "typename-nonempty",
            ),
            "sink": NedSubmoduleSlot(
                "inet.queueing.contract.IPassivePacketSink",
                "inet.queueing.sink.PassivePacketSink",
                "typename-nonempty",
            ),
            "tagger": NedSubmoduleSlot(
                "inet.queueing.contract.IPacketFlow", "", "always",
            ),
            "measurementStarter": NedSubmoduleSlot(
                "inet.queueing.contract.IPacketFlow", "", "always",
            ),
            "measurementRecorder": NedSubmoduleSlot(
                "inet.queueing.contract.IPacketFlow", "", "always",
            ),
        },
        static_submodules={
            "io": "inet.applications.ipapp.IpSocketIo",
        },
        complete_direct_submodules=True,
    ),
    NedTypeContract(
        "inet.applications.ipapp.IpSocketIo",
        "4d951f7aff7feba8b59c6002a6ef1ca776f553461e5c5be7d7ab023eea8e2344",
        parent="inet.common.SimpleModule",
        own_parameters={
            "interfaceTableModule": "string",
            "localAddress": "string",
            "destAddress": "string",
            "protocol": "string",
            "stopOperationExtraTime": "duration",
            "stopOperationTimeout": "duration",
        },
    ),
    NedTypeContract(
        "inet.queueing.common.OmittedPacketFlow",
        "f89c1312523fc2d9d60bad499878ddd76bd01b6d1f4be65194ccf61292299503",
        parent="inet.common.Module",
        implements=frozenset({"inet.queueing.contract.IPacketFlow"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.queueing.source.ActivePacketSource",
        "3c83533b3da831dff0af46ef6fc430866990d4410ec4334872c66f2aca28b048",
        parent="inet.queueing.base.ActivePacketSourceBase",
        own_parameters={"clockModule": "string",
                        "scheduleForAbsoluteTime": "bool"},
        implements=frozenset({"inet.queueing.contract.IActivePacketSource"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.queueing.sink.PassivePacketSink",
        "7dde7cf6f16984e761159cba072b761d759c4d68bc9c18c546332c5755099dd9",
        parent="inet.queueing.base.PassivePacketSinkBase",
        own_parameters={"clockModule": "string",
                        "scheduleForAbsoluteTime": "bool"},
        implements=frozenset({
            "inet.queueing.contract.IPassivePacketSink",
        }),
        complete_parameter_inheritance=False,
    ),
)


# Product-owned NED is intentionally NOT present in the pinned UPSTREAM NEDXML
# AST. The upstream AST auditor must see only upstream NED_CONTRACTS, while
# source-registered product extensions are checked against exact repository
# NED/CPP hashes by the product loader and the native runtime replay.
PRODUCT_NED_CONTRACTS: tuple[NedTypeContract, ...] = (
    NedTypeContract(
        "sim.observers.SimControlPort",
        "4f16bebba7f53ca3bf7f2e53541cb74c36d5566d04ba33643a402df54766fa78",
        own_parameters={
            "protocol": "int", "systemId": "int", "portId": "int",
            "chassisId": "string", "portName": "string", "activeMode": "bool",
            "actorKey": "int", "routerIp": "int", "virtualIp": "int",
            "routerPriority": "int", "preempt": "bool", "failure": "int",
        },
    ),
    NedTypeContract(
        "sim.observers.SimDhcpv6IaNa",
        "abf1ccaac77a3ab26159315ffec446f44d5ff0f154dd0a137832a28a62cd59b5",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimIpv6NetworkLayer",
        "ef748c4172f6a7a3fd428982126798436a1063b44146eccf16337eeebf955ab9",
        implements=frozenset({"inet.networklayer.contract.INetworkLayer"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimIpv6NeighbourDiscovery",
        "88812a0160685727f5fbe15a3c8c5c9dd221f0e1de2465d85fb0612e466708cb",
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimDhcpv6Information",
        "8efa93d97f7d966948b909be3bdf5b19e4e0775672602044b2902dc6a72eb923",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.CheckedDhcpServer",
        "6509e05f8ea541c48521c9f8e24e42852e8db804a97bb8fba910c9a4461ee68c",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.Rfc2131DhcpClient",
        "8a4594af5f90e3bb814a2489a22d3fcbb74e5bbef83038d821c06a2a9dd67512",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimSnmp",
        "486598bb32266ee18f0b181d4a9c6294999be459156242da31b63158534fc134",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimSyslog",
        "cd3ea5353a9ee707771fa47199e2bfc3cc9a27994063a817890616e79e39e459",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimVxlan",
        "c82556046ee3093d59e1cc9f5302d9961e2e8c06d5f56cb8c4fbda2aaade0cb2",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimIpfix",
        "54b86d780822d1b29612544285e05f202d9384046f4d6c1516b076d4fe2c9bbf",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimBfd",
        "072239c8ee85bc929e046c18617cd4355eff88bd6f42cde6629e46e59a9d9ead",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimMrpRelay",
        "877af74eab1e9ec39bfc08452641a7d7eecda46306b8e8b15ffbd9d4cf0c46cf",
        parent="inet.linklayer.mrp.MrpRelay",
        implements=frozenset({"inet.linklayer.contract.IMacRelayUnit"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimRipng",
        "9c0b424e46a9a2ec130c07cf031353d531c90ecda6db0cd4de8516a6b818250e",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimNtp",
        "7136a662062168110d1cba153c1de9734d970201f6cfd790d6bf88d51561681f",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimTftp",
        "9f17f113201b4c338afc40a1cc2aadfd7560ea5f9fa352e5a7d95e60c1d14d5b",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.SimDns",
        "d4f06a5003958b75bdb745f888f621e92c2f7725d943e7c05b84dbe712e07af0",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
)
EFFECTIVE_NED_CONTRACTS = NED_CONTRACTS + PRODUCT_NED_CONTRACTS
