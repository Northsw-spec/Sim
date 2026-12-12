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
            f"ES id 99 c inet::Packet n echo-request am 4 ag {dest_gate} at 0.26 pe 7\n"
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
        self.assertFalse(hop["receiverModuleArrivalObserved"])
        self.assertEqual(result["receiverModuleArrivals"],0)
        self.assertEqual((hop["sourceGateId"],hop["targetGateId"]),(11,21))


    def test_verified_eventlog_byte_snapshot_is_not_changed_by_path_replacement(self):
        doc,content=self.fixture_log()
        path=self.make_log(content)
        snapshot=path.read_bytes()
        path.write_text(content.replace("SH sm 3 sg 11","SH sm 3 sg 999"),encoding="utf-8")
        self.assertEqual(parse_declared_kernel_hops(snapshot,doc,INV)["matchedHops"],1)
        self.assertEqual(parse_declared_kernel_hops(path,doc,INV)["matchedHops"],0)
        with self.assertRaises(UnicodeError):
            parse_declared_kernel_hops(bytes([255]),doc,INV)
        from sim.kernel_cable_hops import MAX_KERNEL_ELOG_BYTES
        with self.assertRaisesRegex(ValueError,"exceeds"):
            parse_declared_kernel_hops(b"x"*(MAX_KERNEL_ELOG_BYTES+1),doc,INV)

    def test_end_send_plus_actual_receiver_event_confirms_only_kernel_module_arrival(self):
        doc,content=self.fixture_log()
        # Real INET pattern: top-level SH through ethg, ES scheduling into
        # destination NIC MAC, then a later E dispatch with EXACT msg/ce/t/m.
        content=content.replace("E # 7",
            "MC id 6 c inet::EthernetMac pid 4 n mac\nGC m 6 g 4 n lowerLayerIn i -1 o 0\nE # 7")
        receipt=(
            "ES id 99 c inet::Packet n echo-request am 6 ag 4 at 0.25002 pe 7\n"
            "E # 8 t 0.25002 m 6 ce 7 msg 99\n"
        )
        content=content.replace(
            "ES id 99 c inet::Packet n echo-request am 4 ag 21 at 0.26 pe 7\n",
            receipt)
        result=parse_declared_kernel_hops(self.make_log(content),doc,INV)
        self.assertEqual(result["matchedHops"],1)
        self.assertEqual(result["receiverModuleArrivals"],1)
        hop=result["observations"][0]
        self.assertTrue(hop["receiverModuleArrivalObserved"])
        self.assertEqual(hop["receiverEventNumber"],8)
        self.assertEqual(hop["receiverTimeSeconds"],"0.25002")
        self.assertEqual(hop["receiverModuleId"],6)
        self.assertEqual(hop["receiverGateId"],4)
        self.assertFalse(result["packetDeliveryVerified"])
        self.assertFalse(result["icmpSuccessVerified"])

        # A purported receipt with the same message but the wrong parent
        # device, timestamp, causal event or message ID cannot establish
        # an arrival through the selected physical cable.
        for changed in (
            content.replace("E # 8 t 0.25002","E # 8 t 0.25003"),
            content.replace("E # 8 t 0.25002 m 6","E # 8 t 0.25002 m 3"),
            content.replace("ce 7 msg 99","ce 1 msg 99"),
            content.replace("ce 7 msg 99","ce 7 msg 100"),
            content.replace("MC id 6 c inet::EthernetMac pid 4",
                            "MC id 6 c inet::EthernetMac pid 3"),
            content.replace("E # 8 t 0.25002 m 6 ce 7 msg 99\n",""),
        ):
            with self.subTest(changed=changed[-160:]):
                result=parse_declared_kernel_hops(self.make_log(changed),doc,INV)
                self.assertEqual(result["matchedHops"],1)
                self.assertEqual(result["receiverModuleArrivals"],0)
                self.assertFalse(result["observations"][0]["receiverModuleArrivalObserved"])

        # Even a matched ES/E on a discarded physical channel does not
        # prove that the receiving interface got a real frame.
        discarded=content.replace("td 0.01 d 0","td 0.01 d 1")
        result=parse_declared_kernel_hops(self.make_log(discarded),doc,INV)
        self.assertEqual(result["receiverModuleArrivals"],0)


    def test_end_send_receiver_requires_original_gate_incarnation_at_event(self):
        doc,content=self.fixture_log()
        # Real INET receive paths may end at a nested MAC input gate. A
        # synthetically consistent but forged E is not proof of receipt
        # after that SAME gate was deleted or recreated under the old ID.
        content=content.replace(
            "E # 7",
            "MC id 6 c inet::EthernetMac pid 4 n mac\n"
            "GC m 6 g 4 n lowerLayerIn i -1 o 0\n"
            "GC m 6 g 5 n unrelatedIn i -1 o 0\n"
            "E # 7",1)
        original_es="ES id 99 c inet::Packet n echo-request am 4 ag 21 at 0.26 pe 7\n"
        nested_es="ES id 99 c inet::Packet n echo-request am 6 ag 4 at 0.25002 pe 7\n"
        receipt="E # 8 t 0.25002 m 6 ce 7 msg 99\n"
        content=content.replace(original_es,nested_es+receipt,1)
        self.assertIn(nested_es+receipt,content)
        self.assertEqual(
            parse_declared_kernel_hops(
                self.make_log(content),doc,INV)["receiverModuleArrivals"],1)

        # The numerical (m,g) pair remains the same after GD->GC, and
        # the gate's name/direction are identical. Its *incarnation* is not.
        for intermediate in (
            "GD m 6 g 4\n",
            "GD m 6 g 4\nGC m 6 g 4 n lowerLayerIn i -1 o 0\n",
        ):
            with self.subTest(intermediate=intermediate):
                altered=content.replace(
                    nested_es+receipt,nested_es+intermediate+receipt,1)
                result=parse_declared_kernel_hops(
                    self.make_log(altered),doc,INV)
                self.assertEqual(result["matchedHops"],1)
                self.assertEqual(result["receiverModuleArrivals"],0)
                self.assertFalse(
                    result["observations"][0]["receiverModuleArrivalObserved"])
                self.assertFalse(result["packetDeliveryVerified"])

        # Unrelated gate/cable changes cannot invalidate an arrival
        # already scheduled to an unchanged, still-live nested MAC gate.
        for intermediate in (
            "GD m 6 g 5\n",
            "GD m 4 g 21\n",
            "CD sm 3 sg 11\n",
        ):
            with self.subTest(unrelated=intermediate):
                altered=content.replace(
                    nested_es+receipt,nested_es+intermediate+receipt,1)
                result=parse_declared_kernel_hops(
                    self.make_log(altered),doc,INV)
                self.assertEqual(result["matchedHops"],1)
                self.assertEqual(result["receiverModuleArrivals"],1)
                self.assertTrue(
                    result["observations"][0]["receiverModuleArrivalObserved"])

        # Once the receiver E actually occurred, a later gate teardown
        # must not retroactively revoke that historically proven dispatch.
        post_event=content.replace(
            receipt,receipt+"GD m 6 g 4\n",1)
        result=parse_declared_kernel_hops(
            self.make_log(post_event),doc,INV)
        self.assertEqual(result["receiverModuleArrivals"],1)

    def test_simulation_end_must_report_success_not_only_exist(self):
        doc,content=self.fixture_log()
        # The actual 2026-12-08 pinned 6.4.0 native artifact ended with
        # SE e 0 c 38 m "Simulation time limit reached -- at t=16s,
        # event #3558". E_SIMTIME is 38 in the pinned errmsg.h enum.
        # e=isError is authoritative; c is an integer termination reason,
        # NOT a second error boolean. Both normal forms must remain valid.
        for ending in (
            "SE e 0 c 0 m completed",
            'SE e 0 c 38 m "Simulation time limit reached -- at t=16s, event #3558"',
            "SE e false c 38 m normal-time-limit",
            "SE e 0 c 13 m normal-termination",
        ):
            with self.subTest(ending=ending):
                result=parse_declared_kernel_hops(
                    self.make_log(content.replace(
                        "SE e 0 c 0 m completed",ending)),doc,INV)
                self.assertTrue(result["simulationEndedInLog"])
                self.assertEqual(result["matchedHops"],1)
                self.assertFalse(result["packetDeliveryVerified"])

        # A simulated abort is signaled by e=1 regardless of c, and any
        # missing/unparseable/out-of-range signed int result code is invalid.
        for ending in (
            "SE e 1 c 0 m failed",
            "SE e 1 c 38 m failed-despite-time-limit-code",
            "SE e 1 c 7 m aborted",
            "SE e true c 0 m error",
            "SE e maybe c 0 m malformed",
            "SE e 0 c unknown m malformed",
            "SE e 0 c 1.5 m malformed",
            "SE e 0 c 2147483648 m overflow",
            "SE e 0 c -2147483649 m underflow",
            "SE e 0 m missing-result",
            "SE c 0 m missing-error-flag",
        ):
            with self.subTest(ending=ending), self.assertRaisesRegex(
                    ValueError,"SimulationEnd status"):
                parse_declared_kernel_hops(
                    self.make_log(content.replace(
                        "SE e 0 c 0 m completed",ending)),doc,INV)

    def test_truncated_eventlog_without_simulation_end_is_rejected(self):
        doc,content=self.fixture_log()
        with self.assertRaisesRegex(ValueError,"SimulationEnd"):
            parse_declared_kernel_hops(
                self.make_log(content.replace("SE e 0 c 0 m completed\n","")),
                doc,INV)

    def test_kernel_end_send_cannot_relabel_begin_send_message_identity(self):
        doc,content=self.fixture_log()
        es = (
            "ES id 99 c inet::Packet n echo-request "
            "am 4 ag 21 at 0.26 pe 7\n"
        )
        self.assertIn(es, content)
        # Before this regression, any of these syntactically valid,
        # contradictory ES records still counted the original BS packet
        # on the physical cable (provided the numerical id and pe matched).
        for forged in (
            es.replace("c inet::Packet", "c inet::FakedPacket"),
            es.replace("n echo-request", "n unrelated-message"),
            es.replace("n echo-request ", ""),
            es.replace("am 4", "tid 999 am 4"),
        ):
            with self.subTest(forged=forged), self.assertRaisesRegex(
                    ValueError, "EndSend message identity"):
                parse_declared_kernel_hops(
                    self.make_log(content.replace(es, forged)),doc,INV)

        # Real OMNeT++ adds message-tree/encapsulation identities to both
        # records. Matching the extra source fields is valid; changing or
        # dropping one on ES is an impossible identity switch.
        enriched = content.replace(
            "BS id 99 c inet::Packet",
            "BS id 99 tid 17 eid 18 etid 19 c inet::Packet",
        ).replace(
            "ES id 99 c inet::Packet",
            "ES id 99 tid 17 eid 18 etid 19 c inet::Packet",
        )
        self.assertEqual(
            parse_declared_kernel_hops(
                self.make_log(enriched),doc,INV)["matchedHops"],1)
        for before, after in (
            ("ES id 99 tid 17", "ES id 99 tid 999"),
            ("ES id 99 tid 17 eid 18 etid 19",
             "ES id 99 tid 17 eid 999 etid 19"),
            ("ES id 99 tid 17 eid 18 etid 19",
             "ES id 99 tid 17 eid 18 etid 999"),
            ("ES id 99 tid 17", "ES id 99"),
        ):
            with self.subTest(change=(before,after)), self.assertRaisesRegex(
                    ValueError, "EndSend message identity"):
                parse_declared_kernel_hops(
                    self.make_log(enriched.replace(before,after)),doc,INV)

    def test_end_send_receiver_gate_must_exist_at_actual_send_completion(self):
        doc,content=self.fixture_log()
        es = (
            "ES id 99 c inet::Packet n echo-request "
            "am 4 ag 21 at 0.26 pe 7\n"
        )
        self.assertIn(es, content)
        # A made-up arrival gate was previously accepted, even when BS,
        # SH, and ES IDs matched a genuine physical cable.
        for forged,reason in (
            (es.replace("ag 21", "ag 999"), "unknown or deleted receiver gate"),
            (es.replace("am 4", "am 999"), "unknown or deleted receiver gate"),
            (es.replace("am 4", "am 3"), "unknown or deleted receiver gate"),
            ("GD m 4 g 21\n"+es, "unknown or deleted receiver gate"),
            ("MD id 4\n"+es, "unknown or deleted receiver gate"),
        ):
            with self.subTest(forged=forged),self.assertRaisesRegex(ValueError,reason):
                parse_declared_kernel_hops(
                    self.make_log(content.replace(es,forged,1)),doc,INV)

        # A gate created in a nested destination module is a legitimate
        # INET arrival. It is not necessarily the exterior physical ethg
        # gate that was traversed by an SH.
        nested=content.replace(
            "E # 7",
            "MC id 6 c inet::EthernetMac pid 4 n mac\n"
            "GC m 6 g 4 n lowerLayerIn i -1 o 0\n"
            "E # 7",1
        ).replace(es,es.replace("am 4 ag 21", "am 6 ag 4"),1)
        result=parse_declared_kernel_hops(self.make_log(nested),doc,INV)
        self.assertEqual(result["matchedHops"],1)
        self.assertEqual(result["receiverModuleArrivals"],0)
        self.assertFalse(result["packetDeliveryVerified"])

    def test_es_provenance_mismatch_cannot_claim_receiver_event(self):
        doc,content=self.fixture_log()
        malformed=content.replace(
            "ES id 99 c inet::Packet n echo-request am 4 ag 21 at 0.26 pe 7\n",
            "ES id 102 c inet::Packet am 4 ag 21 at 0.25002 pe 7\n")
        with self.assertRaisesRegex(ValueError,"EndSend"):
            parse_declared_kernel_hops(self.make_log(malformed),doc,INV)

    def test_kernel_send_bracket_requires_end_send_not_just_successful_se(self):
        doc,content=self.fixture_log()
        es = "ES id 99 c inet::Packet n echo-request am 4 ag 21 at 0.26 pe 7\n"
        bs = "BS id 99 c inet::Packet n echo-request pe 7\n"
        sh = "SH sm 3 sg 11 pd 0.001 td 0.01 d 0\n"
        # A log with a valid SimulationEnd is still incomplete when a
        # physical SendHop has no matching ES, or the send was overwritten
        # by a second BS or a new event.
        cases = (
            content.replace(es, ""),
            content.replace(es, "E # 8 t 0.26 m 4 ce 7 msg 99\n" + es),
            content.replace(bs, bs + bs),
            content.replace(es, es + sh),
            content.replace(es, es + es),
        )
        for malformed in cases:
            with self.subTest(tail=malformed[-280:]), self.assertRaisesRegex(
                    ValueError, "BeginSend|EndSend|SendHop"):
                parse_declared_kernel_hops(self.make_log(malformed),doc,INV)

        # Multiple *complete* sends within one event remain independently
        # attributed, without inventing any receiving-IP or protocol proof.
        second = (
            "BS id 100 c inet::Packet n second-request pe 7\n"
            + sh +
            "ES id 100 c inet::Packet n second-request am 4 ag 21 at 0.27 pe 7\n"
        )
        result = parse_declared_kernel_hops(
            self.make_log(content.replace(es, es + second)),doc,INV)
        self.assertEqual(result["matchedHops"], 2)
        self.assertEqual(len(result["observations"]), 2)
        self.assertFalse(result["packetDeliveryVerified"])

    def test_all_end_sends_are_validated_after_display_cap(self):
        from sim.kernel_cable_hops import MAX_VISIBLE_CABLE_HOPS

        doc,content=self.fixture_log()
        prefix=content.split("BS id 99 ",1)[0]
        suffix="SE e 0 c 0 m completed\n"
        count=MAX_VISIBLE_CABLE_HOPS+5
        send_records=[]
        for message_id in range(99,99+count):
            send_records.append(
                f"BS id {message_id} c inet::Packet n echo-request pe 7\n"
                "SH sm 3 sg 11 pd 0.001 td 0.01 d 0\n"
                f"ES id {message_id} c inet::Packet n echo-request "
                "am 4 ag 21 at 0.26 pe 7\n"
            )
        raw=prefix+"".join(send_records)+suffix
        result=parse_declared_kernel_hops(self.make_log(raw),doc,INV)
        self.assertEqual(result["matchedHops"],count)
        self.assertEqual(len(result["observations"]),MAX_VISIBLE_CABLE_HOPS)
        self.assertTrue(result["truncatedForDisplay"])
        self.assertEqual(result["receiverModuleArrivalsScope"],
                         "displayedObservationsOnly")
        self.assertFalse(result["packetDeliveryVerified"])

        # A later dispatch of a send beyond the display cap must not be
        # misreported as an arrival among the displayed observations.
        last_id=98+count
        outside_display=raw.replace(
            suffix,f"E # 8 t 0.26 m 4 ce 7 msg {last_id}\n"+suffix)
        result=parse_declared_kernel_hops(
            self.make_log(outside_display),doc,INV)
        self.assertEqual(result["matchedHops"],count)
        self.assertEqual(result["receiverModuleArrivals"],0)
        self.assertTrue(result["truncatedForDisplay"])

        # Prior to this fix, ES verification ran only when an SH had
        # created a visible candidate; every case below passed silently
        # after the 400th cable hop despite contradicting the BS.
        final_es=(f"ES id {last_id} c inet::Packet n echo-request "
                  "am 4 ag 21 at 0.26 pe 7\n")
        cases=(
            final_es.replace(f"id {last_id}",f"id {last_id+1}",1),
            final_es.replace("c inet::Packet","c inet::OtherPacket"),
            final_es.replace("n echo-request","n fabricated"),
            final_es.replace("pe 7","pe 8"),
            final_es.replace("at 0.26","at 0.20"),
            final_es.replace("am 4","am nonsense"),
            final_es.replace("ag 21","ag 999"),
        )
        self.assertEqual(raw.count(final_es),1)
        for forged in cases:
            with self.subTest(forged=forged),self.assertRaises(ValueError):
                parse_declared_kernel_hops(
                    self.make_log(raw.replace(final_es,forged)),doc,INV)

    def test_wrong_gate_or_module_name_has_zero_claims(self):
        doc,text=self.fixture_log()
        for changed in (
            text.replace("SH sm 3 sg 11","SH sm 3 sg 999"),
            text.replace("MC id 4 c inet::NodeBase pid 1 n ","MC id 4 c inet::NodeBase pid 1 n UNTRUSTED."),
            text.replace("GC m 4 g 21 n ethg$i","GC m 4 g 21 n nonsense"),
        ):
            with self.subTest(changed=changed[-160:]):
                result=parse_declared_kernel_hops(self.make_log(changed),doc,INV)
                self.assertEqual(result["observations"],[])
                self.assertEqual(result["matchedHops"],0)

        # A module whose parent was never created is an impossible
        # kernel genealogy, not a well-formed trace with zero cable hops.
        forged_parent=text.replace(
            "MC id 4 c inet::NodeBase pid 1",
            "MC id 4 c inet::NodeBase pid 999")
        with self.assertRaisesRegex(ValueError, "created before its parent"):
            parse_declared_kernel_hops(self.make_log(forged_parent),doc,INV)

        # A CC to an uncreated destination gate is not merely an unmatched
        # but otherwise well-formed cable: it contradicts OMNeT++ gate
        # lifecycle. A strict reader must reject the entire forged log.
        missing_destination_gate=text.replace(
            "CC sm 3 sg 11 dm 4 dg 21",
            "CC sm 3 sg 11 dm 4 dg 999")
        with self.assertRaisesRegex(ValueError, "connection created before its gates"):
            parse_declared_kernel_hops(
                self.make_log(missing_destination_gate),doc,INV)

    def test_dynamic_cable_disconnect_does_not_infer_old_send(self):
        doc,text=self.fixture_log()
        disconnected=text.replace("E # 7", "CD sm 3 sg 11\nE # 7")
        result=parse_declared_kernel_hops(self.make_log(disconnected),doc,INV)
        self.assertEqual(result["matchedHops"],0)

    def test_deleted_destination_gate_invalidates_the_connection_until_new_cc(self):
        doc,content=self.fixture_log()
        # A re-created destination gate with the SAME numeric identity is
        # not enough: OMNeT++ must explicitly record a NEW ConnectionCreated.
        # Old behavior retained connections[(source-module,gate)] after GD
        # of the remote endpoint and falsely counted the next SendHop.
        reintroduced_gate = (
            "GD m 4 g 21\n"
            "GC m 4 g 21 n ethg$i i 0 o 0\n"
        )
        stale=content.replace("E # 7",reintroduced_gate+"E # 7")
        evidence=parse_declared_kernel_hops(self.make_log(stale),doc,INV)
        self.assertEqual(evidence["matchedHops"],0)
        self.assertEqual(evidence["observations"],[])
        reconnected=content.replace("E # 7",
            reintroduced_gate+"CC sm 3 sg 11 dm 4 dg 21\nE # 7")
        evidence=parse_declared_kernel_hops(self.make_log(reconnected),doc,INV)
        self.assertEqual(evidence["matchedHops"],1)
        self.assertEqual(evidence["observations"][0]["relationId"],"access-cable")


    def test_kernel_connection_cannot_precede_gate_creation_or_be_redeclared_live(self):
        doc,content=self.fixture_log()
        # The old parser stored CC without checking the declared GC lifecycle.
        # A later GC could make an impossible connection look real at SH.
        early_connection=content.replace(
            "GC m 4 g 21 n ethg$i i 0 o 0\n"
            "CC sm 3 sg 11 dm 4 dg 21\n",
            "CC sm 3 sg 11 dm 4 dg 21\n"
            "GC m 4 g 21 n ethg$i i 0 o 0\n")
        duplicate_connection=content.replace(
            "CC sm 3 sg 11 dm 4 dg 21\n",
            "CC sm 3 sg 11 dm 4 dg 21\n"
            "CC sm 3 sg 11 dm 4 dg 21\n")
        for changed in (early_connection, duplicate_connection):
            with self.subTest(case=changed[-220:]), self.assertRaisesRegex(
                    ValueError, "connection created before|duplicate live"):
                parse_declared_kernel_hops(self.make_log(changed),doc,INV)


    def test_kernel_connection_destination_cannot_have_two_live_sources(self):
        doc,content=self.fixture_log()
        # Real OMNeT++ cGate::connectTo() uses one getPreviousGate()
        # pointer per destination. Two different source gates cannot both
        # lead to one live destination gate even if both CC records exist.
        secondary = (
            "MC id 5 c inet::NodeBase pid 1 n alternate cm 1\n"
            "GC m 5 g 31 n ethg$o i 0 o 1\n"
        )
        impossible = content.replace(
            "GC m 3 g 11 n ethg$o i 0 o 1\n",
            secondary+"GC m 3 g 11 n ethg$o i 0 o 1\n")
        impossible = impossible.replace(
            "CC sm 3 sg 11 dm 4 dg 21\n",
            "CC sm 3 sg 11 dm 4 dg 21\n"
            "CC sm 5 sg 31 dm 4 dg 21\n")
        with self.assertRaisesRegex(ValueError, "destination kernel gate already connected"):
            parse_declared_kernel_hops(self.make_log(impossible), doc, INV)

        # Actual CD frees the gate, so connecting a different live source
        # is valid; the original first source can no longer claim its SH.
        disconnected = impossible.replace(
            "CC sm 5 sg 31 dm 4 dg 21\n",
            "CD sm 3 sg 11\n"
            "CC sm 5 sg 31 dm 4 dg 21\n")
        result = parse_declared_kernel_hops(self.make_log(disconnected), doc, INV)
        self.assertEqual(result["matchedHops"], 0)
        self.assertEqual(result["observations"], [])

    def test_native_md_cd_gd_teardown_is_exact_and_fail_closed(self):
        doc,content=self.fixture_log()
        # Real OMNeT++ 6.4 native traces can emit MD BEFORE their CD/GD.
        # The deleted module immediately ceases to authorize a physical
        # SendHop, but its previously existing connections and gates can
        # receive exactly one delayed removal notification each.
        for teardown in (
            "MD id 4\nCD sm 3 sg 11\nGD m 4 g 21\n",
            "MD id 4\nGD m 4 g 21\nCD sm 3 sg 11\n",
            "CD sm 3 sg 11\nGD m 4 g 21\nMD id 4\n",
        ):
            with self.subTest(teardown=teardown):
                evidence=parse_declared_kernel_hops(
                    self.make_log(content.replace("E # 7",teardown+"E # 7",1)),
                    doc,INV)
                self.assertEqual(evidence["matchedHops"],0)
                self.assertEqual(evidence["observations"],[])

        # Before the change the parser used pop(key, None), which accepted
        # fabricated and duplicate CD/GD as though they had been emitted
        # by a real kernel connection/gate destruction callback.
        for forged,reason in (
            ("GD m 4 g 999\n", "GateDeleted"),
            ("CD sm 3 sg 999\n", "ConnectionDeleted"),
            ("CD sm 3 sg 11\nCD sm 3 sg 11\n", "ConnectionDeleted"),
            ("GD m 4 g 21\nGD m 4 g 21\n", "GateDeleted"),
            ("MD id 4\nGD m 4 g 999\n", "GateDeleted"),
            ("MD id 4\nCD sm 3 sg 999\n", "ConnectionDeleted"),
            ("MD id 4\nCD sm 3 sg 11\nCD sm 3 sg 11\n", "ConnectionDeleted"),
            ("MD id 4\nGD m 4 g 21\nGD m 4 g 21\n", "GateDeleted"),
        ):
            with self.subTest(forged=forged),self.assertRaisesRegex(
                    ValueError,reason):
                parse_declared_kernel_hops(
                    self.make_log(content.replace("E # 7",forged+"E # 7",1)),
                    doc,INV)

        # A re-created gate and new CC may be legitimate. But a delayed CD
        # from a previously deleted connection must NOT silently remove
        # that new connection: it is causally ambiguous and must be rejected.
        ambiguous=(
            "GD m 4 g 21\n"
            "GC m 4 g 21 n ethg$i i 0 o 0\n"
            "CC sm 3 sg 11 dm 4 dg 21\n"
            "CD sm 3 sg 11\n"
        )
        with self.assertRaisesRegex(ValueError,"ambiguous late kernel ConnectionDeleted"):
            parse_declared_kernel_hops(
                self.make_log(content.replace("E # 7",ambiguous+"E # 7",1)),
                doc,INV)

        # Both legitimate explicit CD -> GC -> CC and a late CD directly
        # following GD are valid when there is no competing new CC.
        reconnected=(
            "GD m 4 g 21\n"
            "CD sm 3 sg 11\n"
            "GC m 4 g 21 n ethg$i i 0 o 0\n"
            "CC sm 3 sg 11 dm 4 dg 21\n"
        )
        result=parse_declared_kernel_hops(
            self.make_log(content.replace("E # 7",reconnected+"E # 7",1)),
            doc,INV)
        self.assertEqual(result["matchedHops"],1)
        self.assertFalse(result["packetDeliveryVerified"])

    def test_kernel_module_identity_and_ancestry_cannot_be_rebound(self):
        doc,content=self.fixture_log()
        root = next(line for line in content.splitlines(keepends=True)
                    if line.startswith("MC id 1 "))
        # A purported host can only be created under an already observed
        # parent. A second root with the same canonical network name is
        # not a second incarnation of the source network.
        missing_parent = content.replace(
            "MC id 3 c inet::NodeBase pid 1",
            "MC id 3 c inet::NodeBase pid 999")
        duplicate_root = content.replace(
            "MC id 3 ", root.replace("MC id 1 ", "MC id 91 ") + "MC id 3 ", 1)
        # Reusing a deleted numeric parent could make surviving children
        # appear connected to a different incarnation of their ancestry.
        reused_parent = content.replace(
            "E # 7", "MD id 1\n" + root + "E # 7", 1)
        undeclared_deletion = content.replace("E # 7", "MD id 999\nE # 7", 1)
        # Reparenting is a real topology mutation: leaving the old MC.pid
        # unchanged would make kernel evidence appear on a stale cable.
        unhandled_reparent = content.replace(
            "E # 7", "MR id 4 p 3\nE # 7", 1)
        for forged,reason in (
            (missing_parent, "created before its parent"),
            (duplicate_root, "duplicate or noncanonical kernel network root"),
            (reused_parent, "reused eventlog module identity"),
            (undeclared_deletion, "deleted without live creation"),
            (unhandled_reparent, "reparenting cannot certify"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError,reason):
                parse_declared_kernel_hops(self.make_log(forged),doc,INV)

        # The upstream environment does NOT guarantee child-before-parent
        # module deletion notifications. A deleted root invalidates all
        # formerly matching canonical ancestry without inventing sends.
        parent_deleted_first = content.replace(
            "E # 7", "MD id 1\nE # 7", 1)
        result = parse_declared_kernel_hops(
            self.make_log(parent_deleted_first),doc,INV)
        self.assertEqual(result["matchedHops"],0)
        self.assertEqual(result["observations"],[])

    def test_real_e0_initialization_and_live_processing_module_required(self):
        doc,content=self.fixture_log()
        # Real pinned OMNeT++ 6.4 eventlogs begin with E #0 for network
        # initialization before the MC of the root module. A strict event
        # reader must accept that once, then bind it to the real root ID.
        init_event="E # 0 t 0 m 1 ce -1 msg -1\n"
        with_init=content.replace("MC id 1 ",init_event+"MC id 1 ",1)
        result=parse_declared_kernel_hops(self.make_log(with_init),doc,INV)
        self.assertEqual(result["matchedHops"],1)
        self.assertTrue(result["simulationEndedInLog"])

        # A forged initial E from a different module must not be retroactively
        # certified by the later root MC.
        fake_init=content.replace(
            "MC id 1 ","E # 0 t 0 m 999 ce -1 msg -1\nMC id 1 ",1)
        with self.assertRaisesRegex(ValueError, "initialization event root identity"):
            parse_declared_kernel_hops(self.make_log(fake_init),doc,INV)

        # After initialization, every E.m must be the ID of an existing,
        # currently live module even if the invalid event has no SH itself.
        bad_event=(
            "E # 8 t 0.30 m 999 ce 7 msg 99\n"
            "SE e 0 c 0 m completed\n"
        )
        fake_dispatch=content.replace("SE e 0 c 0 m completed\n",bad_event,1)
        with self.assertRaisesRegex(ValueError,"unknown or deleted module"):
            parse_declared_kernel_hops(self.make_log(fake_dispatch),doc,INV)

        # An actually created module becomes invalid after MD even if its
        # previous gate and connection identities once existed.
        dead_dispatch=content.replace(
            "SE e 0 c 0 m completed\n",
            "MD id 4\n"
            "E # 8 t 0.30 m 4 ce 7 msg 99\n"
            "SE e 0 c 0 m completed\n",1)
        with self.assertRaisesRegex(ValueError,"unknown or deleted module"):
            parse_declared_kernel_hops(self.make_log(dead_dispatch),doc,INV)

        # A real later receiver is still valid, and its E/ES correlation
        # proves only a kernel module arrival, not an IP packet delivery.
        valid_dispatch=content.replace(
            "SE e 0 c 0 m completed\n",
            "E # 8 t 0.26 m 4 ce 7 msg 99\n"
            "SE e 0 c 0 m completed\n",1)
        result=parse_declared_kernel_hops(self.make_log(valid_dispatch),doc,INV)
        self.assertEqual(result["receiverModuleArrivals"],1)
        self.assertFalse(result["packetDeliveryVerified"])

    def test_module_deletion_invalidates_gates_before_any_new_connection(self):
        doc,content=self.fixture_log()
        connection = "CC sm 3 sg 11 dm 4 dg 21\n"
        # This was previously accepted: MD removed the module but the
        # gate/connection cleanup lived AFTER an unconditional raise in the
        # unrelated MR branch, so the tombstoned destination gate survived.
        for removed, expected in ((4, "destination"), (3, "source")):
            with self.subTest(removed=removed, endpoint=expected):
                tampered = content.replace(
                    connection, f"MD id {removed}\n" + connection, 1)
                with self.assertRaisesRegex(
                        ValueError, "connection created before its gates"):
                    parse_declared_kernel_hops(self.make_log(tampered),doc,INV)

        # Once a previously connected endpoint is deleted, it cannot
        # contribute further cable hops, even if a stale CD appears.
        removed_after_connection = content.replace(
            "E # 7", "MD id 4\nE # 7", 1)
        result = parse_declared_kernel_hops(
            self.make_log(removed_after_connection),doc,INV)
        self.assertEqual(result["matchedHops"],0)
        self.assertEqual(result["observations"],[])

        # Deleting an unrelated module must not disturb a surviving cable.
        unrelated = content.replace(
            "E # 7",
            "MC id 5 c inet::NodeBase pid 1 n unrelated\n"
            "MD id 5\nE # 7", 1)
        result = parse_declared_kernel_hops(self.make_log(unrelated),doc,INV)
        self.assertEqual(result["matchedHops"],1)

    def test_deleted_destination_module_cannot_claim_receiver_arrival(self):
        doc,content=self.fixture_log()
        content = content.replace(
            "E # 7", "MC id 6 c inet::EthernetMac pid 4 n mac\nGC m 6 g 4 n lowerLayerIn i -1 o 0\nE # 7", 1)
        receipt = (
            "ES id 99 c inet::Packet n echo-request am 6 ag 4 at 0.25002 pe 7\n"
            "MD id 4\n"
            "E # 8 t 0.25002 m 6 ce 7 msg 99\n"
        )
        content = content.replace(
            "ES id 99 c inet::Packet n echo-request am 4 ag 21 at 0.26 pe 7\n",
            receipt, 1)
        result = parse_declared_kernel_hops(self.make_log(content),doc,INV)
        self.assertEqual(result["matchedHops"],1)
        self.assertEqual(result["receiverModuleArrivals"],0)
        self.assertFalse(result["observations"][0]["receiverModuleArrivalObserved"])

    def test_kernel_gate_lifecycle_and_direction_cannot_be_forged(self):
        doc,content=self.fixture_log()
        duplicated_gate=content.replace(
            "GC m 4 g 21 n ethg$i i 0 o 0\n",
            "GC m 4 g 21 n ethg$i i 0 o 0\n"
            "GC m 4 g 21 n ethg$i i 0 o 0\n")
        orphan_gate=content.replace(
            "MC id 4 c inet::NodeBase pid 1 ",
            "MC id 404 c inet::NodeBase pid 1 ")
        # Previously o=17 or a missing output flag silently became
        # input=False, letting a corrupted receiver gate match the cable.
        invalid_output=content.replace(
            "GC m 4 g 21 n ethg$i i 0 o 0",
            "GC m 4 g 21 n ethg$i i 0 o 17")
        missing_output=content.replace(
            "GC m 4 g 21 n ethg$i i 0 o 0",
            "GC m 4 g 21 n ethg$i i 0")
        for changed in (duplicated_gate, orphan_gate, invalid_output, missing_output):
            with self.subTest(case=changed[-220:]), self.assertRaisesRegex(
                    ValueError, "duplicate kernel gate|before its parent|output direction"):
                parse_declared_kernel_hops(self.make_log(changed),doc,INV)

        # Real directed input/output + one GC/CC is still accepted; the
        # legitimate GD -> GC -> CC recovery is checked separately above.
        self.assertEqual(
            parse_declared_kernel_hops(self.make_log(content),doc,INV)["matchedHops"],1)

    def test_event_numbers_and_simulation_clock_obey_omnet_eventlog_contract(self):
        doc,content=self.fixture_log()
        # Official format: events increase in event number and in
        # NONDECREASING simulation time, even at simultaneous timestamps.
        for insertion in (
            "E # 7 t 0.30 m 4 ce 7 msg 99\n",  # repeat
            "E # 6 t 0.30 m 4 ce 7 msg 99\n",  # backwards event number
            "E # 8 t 0.20 m 4 ce 7 msg 99\n",  # backwards time
        ):
            with self.subTest(insertion=insertion), self.assertRaisesRegex(
                    ValueError,"strictly increasing|time moved backwards"):
                parse_declared_kernel_hops(
                    self.make_log(content.replace("SE e 0",insertion+"SE e 0")),
                    doc,INV)
        same_time=content.replace("SE e 0",
            "E # 8 t 0.25 m 4 ce 7 msg 99\n"
            "E # 9 t 0.25 m 4 ce 8 msg 100\nSE e 0")
        evidence=parse_declared_kernel_hops(self.make_log(same_time),doc,INV)
        self.assertEqual(evidence["matchedHops"],1)
        self.assertEqual(evidence["observations"][0]["eventNumber"],7)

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
