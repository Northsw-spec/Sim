"""Kernel-only send-to-port evidence refuses guessed path and dynamic stale gates."""
from __future__ import annotations
import tempfile
import unittest
import json
from pathlib import Path
from sim.compiler import compile_document
from sim.kernel_cable_hops import parse_declared_kernel_hops
from tools.typed_v3_fault_fixture import direct_link_document

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text())


class KernelCableHopTests(unittest.TestCase):
    def make_log(self, text):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path=Path(temporary.name)/"sim-kernel.elog"
        path.write_text(text,encoding="utf-8")
        return path

    def fixture_log(self, extra="", src_gate=11, dest_gate=21,
                    source_module="host-a", target_module="host-b"):
        document=direct_link_document(broken=False)
        model=compile_document(document,INV,record_eventlog=True)
        network=model.network_type.rsplit(".",1)[-1]
        a=model.module_names[source_module]
        b=model.module_names[target_module]
        contents=(
            "SB ov 1540 ev 2 rid real-omnet-kernel-shape\n"
            f"MC id 1 c omnetpp::cModule n {network} cm 1\n"
            f"MC id 3 c inet::NodeBase pid 1 n {a} cm 1\n"
            f"MC id 4 c inet::NodeBase pid 1 n {b} cm 1\n"
            f"GC m 3 g {src_gate} n ethg$o i 0 o 1\n"
            f"GC m 4 g {dest_gate} n ethg$i i 0 o 0\n"
            f"CC sm 3 sg {src_gate} dm 4 dg {dest_gate}\n"
            "E # 7 t 0.25 m 3 ce -1 msg 90\n"
            "BS id 99 c inet::Packet n echo-request pe 7\n"
            f"SH sm 3 sg {src_gate} pd 0.001 td 0.01 d 0\n"
            +extra+
            "SE e 0 c 0 m completed\n"
        )
        return document,contents

    def test_exact_kernel_gate_and_declared_source_link_required(self):
        doc,content=self.fixture_log()
        result=parse_declared_kernel_hops(self.make_log(content),doc,INV)
        self.assertEqual(result["claim"],
                         "ENGINE_KERNEL_SENDHOP_ON_DECLARED_CABLE_ONLY")
        self.assertFalse(result["packetDeliveryVerified"])
        self.assertFalse(result["icmpSuccessVerified"])
        self.assertTrue(result["simulationEndedInLog"])
        self.assertEqual(result["matchedHops"],1)
        hop=result["observations"][0]
        self.assertEqual(hop["relationId"],"access-cable")
        self.assertEqual(hop["sourcePortId"],"if-host-a-eth0")
        self.assertEqual(hop["targetPortId"],"if-host-b-eth0")
        self.assertEqual(hop["simTimeSeconds"],"0.25")
        self.assertEqual(hop["messageClass"],"inet::Packet")
        self.assertFalse(hop["channelDiscarded"])
        self.assertEqual((hop["sourceGateId"],hop["targetGateId"]),(11,21))

    def test_wrong_gate_or_module_name_has_zero_claims(self):
        doc,text=self.fixture_log()
        for changed in (
            text.replace("SH sm 3 sg 11","SH sm 3 sg 999"),
            text.replace("MC id 4 c inet::NodeBase pid 1 n ","MC id 4 c inet::NodeBase pid 1 n UNTRUSTED."),
            text.replace("GC m 4 g 21 n ethg$i","GC m 4 g 21 n nonsense"),
            text.replace("CC sm 3 sg 11 dm 4 dg 21","CC sm 3 sg 11 dm 4 dg 999"),
            text.replace("MC id 4 c inet::NodeBase pid 1","MC id 4 c inet::NodeBase pid 999"),
        ):
            with self.subTest(changed=changed[-160:]):
                result=parse_declared_kernel_hops(self.make_log(changed),doc,INV)
                self.assertEqual(result["observations"],[])
                self.assertEqual(result["matchedHops"],0)

    def test_dynamic_cable_disconnect_does_not_infer_old_send(self):
        doc,text=self.fixture_log()
        disconnected=text.replace("E # 7", "CD sm 3 sg 11\nE # 7")
        result=parse_declared_kernel_hops(self.make_log(disconnected),doc,INV)
        self.assertEqual(result["matchedHops"],0)

    def test_kernel_channel_discard_is_not_end_to_end_packet_loss_claim(self):
        doc,text=self.fixture_log()
        discarded=text.replace("td 0.01 d 0","td 0.01 d 1")
        result=parse_declared_kernel_hops(self.make_log(discarded),doc,INV)
        self.assertTrue(result["observations"][0]["channelDiscarded"])
        self.assertFalse(result["packetDeliveryVerified"])

    def test_fails_closed_for_partial_or_malformed_eventlog(self):
        doc,content=self.fixture_log()
        for invalid in (
            content.replace("SB ov", "MB ov",1),
            content.replace("E # 7 t 0.25","E # 7 t NaN"),
            content.replace("GC m 3 g 11","GC m -1 g 11"),
            content.replace("BS id 99","BS id no"),
            content.replace("SH sm 3 sg 11","SH sm 3 sg 11 d maybe"),
        ):
            with self.subTest(invalid=invalid[-200:]),self.assertRaises(ValueError):
                parse_declared_kernel_hops(self.make_log(invalid),doc,INV)


if __name__=="__main__":
    unittest.main()
