"""Reject executable NED gate adapter contradictions to reviewed source shapes.

Synthetic extra contracts are negative fixtures, not proof of new runtime
models. A partial/direct source review never proves absence of inherited gates.
"""
from __future__ import annotations

import unittest

from sim.domain import DocumentError
from sim.ned_effective_gate_contracts import (
    NED_EFFECTIVE_GATE_CONTRACTS, NedEffectiveGateContract,
)
from sim.ned_gate_contracts import (
    NED_GATE_CONTRACTS, NedGateContract, NedGateShape,
)
from sim.physical_bindings import (
    PhysicalPortContract, DirectedGateContract,
    resolve_port, resolve_directed_gate,
)
from sim.reviewed_ned_gate_shapes import (
    NOT_REVIEWED, REVIEWED, require_reviewed_ned_gate_shape,
)

INVENTORY = {"inet": {"version": "4.7.0"}}
HOST = "inet.node.inet.StandardHost"
AP = "inet.node.wireless.AccessPoint"
SWITCH = "inet.node.ethernet.EthernetSwitch"
SOURCE = "inet.queueing.source.ActivePacketSource"
SINK = "inet.queueing.sink.PassivePacketSink"


class ReviewedNedGateShapeTests(unittest.TestCase):
    def test_complete_source_review_proves_three_host_vector_shapes(self):
        for gate, direction in (
            ("radioIn", "input"), ("ethg", "inout"), ("pppg", "inout"),
        ):
            with self.subTest(gate=gate):
                self.assertEqual(
                    require_reviewed_ned_gate_shape(
                        HOST, gate, direction, indexed=True,
                    ),
                    REVIEWED,
                )
        for gate in ("ethg", "pppg"):
            self.assertEqual(
                require_reviewed_ned_gate_shape(
                    "inet.node.inet.AdhocHost", gate, "inout", indexed=True,
                ), REVIEWED,
            )

    def test_direct_review_proves_explicit_ap_and_switch_ports_only(self):
        for owner in (AP, SWITCH):
            self.assertEqual(
                require_reviewed_ned_gate_shape(
                    owner, "ethg", "inout", indexed=True,
                ), REVIEWED,
            )
        # AP has only *direct* review in this catalog; an unlisted gate
        # could be inherited and must NOT be declared absent by this helper.
        self.assertEqual(
            require_reviewed_ned_gate_shape(
                AP, "notDirectlyDeclared", "output", indexed=False,
            ), NOT_REVIEWED,
        )

    def test_complete_review_rejects_nonexistent_inherited_gate(self):
        with self.assertRaisesRegex(DocumentError, "absent from complete"):
            require_reviewed_ned_gate_shape(HOST, "inventedEthg", "inout",
                                            indexed=True)
        with self.assertRaisesRegex(DocumentError, "absent from complete"):
            require_reviewed_ned_gate_shape(
                "inet.applications.tcpapp.TcpEchoApp",
                "ethg", "inout", indexed=True,
            )

    def test_source_shapes_reject_wrong_direction_and_scalar_vector(self):
        cases = (
            (HOST, "ethg", "input", True),
            (HOST, "ethg", "inout", False),
            (HOST, "radioIn", "inout", True),
            (AP, "ethg", "output", True),
            (AP, "ethg", "inout", False),
            (SOURCE, "out", "input", False),
            (SOURCE, "out", "output", True),
            (SINK, "in", "output", False),
            (SINK, "in", "input", True),
        )
        for owner, gate, direction, indexed in cases:
            with self.subTest(owner=owner, gate=gate, direction=direction,
                              indexed=indexed):
                with self.assertRaisesRegex(DocumentError, "contradicts"):
                    require_reviewed_ned_gate_shape(
                        owner, gate, direction, indexed=indexed,
                    )

    def test_no_review_does_not_invent_ned_existence_or_claim_success(self):
        self.assertEqual(
            require_reviewed_ned_gate_shape(
                "inet.node.inet.Router", "ethg", "inout", indexed=True,
            ), NOT_REVIEWED,
        )
        self.assertEqual(
            require_reviewed_ned_gate_shape(
                "inet.queueing.common.PacketMultiplexer",
                "in", "input", indexed=True,
            ), NOT_REVIEWED,
        )

    def test_executable_physical_adapters_actually_enforce_reviewed_shapes(self):
        for owner in (HOST, AP, SWITCH):
            self.assertEqual(
                resolve_port(owner, "ethg", "network.ethernet", INVENTORY).gate,
                "ethg",
            )
        self.assertEqual(resolve_port(
            HOST, "pppg", "network.ppp", INVENTORY,
        ).gate, "pppg")
        # A counterfeit versioned media adapter cannot change the gate's
        # NED direction or scalar/vector form for a fully reviewed model.
        rogue = PhysicalPortContract(
            id="malicious-ethg-radio", inet_version="4.7.0",
            module_types=frozenset({HOST}), gate="radioIn",
            media_kind="network.ethernet", inet_interface_prefix="eth",
        )
        with self.assertRaisesRegex(DocumentError, "contradicts"):
            resolve_port(HOST, "radioIn", "network.ethernet", INVENTORY,
                         contracts=(rogue,))
        missing = PhysicalPortContract(
            id="malicious-made-up", inet_version="4.7.0",
            module_types=frozenset({HOST}), gate="madeUp",
            media_kind="network.ethernet", inet_interface_prefix="eth",
        )
        with self.assertRaisesRegex(DocumentError, "absent from complete"):
            resolve_port(HOST, "madeUp", "network.ethernet", INVENTORY,
                         contracts=(missing,))

    def test_executable_directed_adapters_actually_enforce_reviewed_shapes(self):
        self.assertEqual(
            resolve_directed_gate(SOURCE, "out", "output", INVENTORY).gate,
            "out",
        )
        self.assertEqual(
            resolve_directed_gate(SINK, "in", "input", INVENTORY).gate,
            "in",
        )
        fake = DirectedGateContract(
            "malicious-directed-host", "4.7.0", HOST,
            "radioIn", "output", True,
        )
        with self.assertRaisesRegex(DocumentError, "contradicts"):
            resolve_directed_gate(
                HOST, "radioIn", "output", INVENTORY,
                indexed=True, contracts=(fake,),
            )

    def test_wrong_version_still_fails_without_source_review_bypass(self):
        with self.assertRaises(DocumentError) as err:
            resolve_port(HOST, "ethg", "network.ethernet",
                         {"inet": {"version": "5.0.0"}})
        self.assertEqual(err.exception.code, "UNSUPPORTED_BINDING")
        with self.assertRaises(DocumentError) as err:
            resolve_directed_gate(SOURCE, "out", "output",
                                  {"inet": {"version": "5.0.0"}})
        self.assertEqual(err.exception.code, "UNSUPPORTED_BINDING")

    def test_review_catalogue_duplicates_fail_closed(self):
        with self.assertRaisesRegex(DocumentError, "duplicate complete"):
            require_reviewed_ned_gate_shape(
                HOST, "ethg", "inout", indexed=True,
                effective=NED_EFFECTIVE_GATE_CONTRACTS
                + NED_EFFECTIVE_GATE_CONTRACTS[:1],
            )
        with self.assertRaisesRegex(DocumentError, "duplicate direct"):
            require_reviewed_ned_gate_shape(
                HOST, "ethg", "inout", indexed=True,
                direct=NED_GATE_CONTRACTS + NED_GATE_CONTRACTS[:1],
            )
        bad = NedEffectiveGateContract(
            HOST, ("example.Base", HOST),
            (NedGateShape("ethg", "inout", True),
             NedGateShape("ethg", "inout", True)),
        )
        with self.assertRaisesRegex(DocumentError, "duplicate source-reviewed effective"):
            require_reviewed_ned_gate_shape(
                HOST, "ethg", "inout", indexed=True,
                effective=(bad,),
            )
        bad_direct = NedGateContract(
            "example.One", "a" * 64, "module",
            (NedGateShape("x", "input"),
             NedGateShape("x", "output")),
        )
        with self.assertRaisesRegex(DocumentError, "duplicate source-reviewed direct"):
            require_reviewed_ned_gate_shape(
                HOST, "ethg", "inout", indexed=True,
                direct=(bad_direct,),
            )


if __name__ == "__main__":
    unittest.main()
