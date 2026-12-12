"""Only real, source-bound PingApp scalar counts may report ICMP replies."""
from __future__ import annotations
import copy
import json
import tempfile
import unittest
from pathlib import Path
from sim.compiler import compile_document
from sim.verified_icmp_reply import summarize_verified_ping_app
from sim.verified_arp_observation import summarize_verified_arp_counters
from tools.typed_v3_fault_fixture import direct_link_document

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class VerifiedIcmpReplyTests(unittest.TestCase):
    def setUp(self):
        self.document=direct_link_document(broken=False)
        model=compile_document(self.document,INV,record_eventlog=True)
        # Real INET .sca uses the root instance name, without NED package.
        self.app=(model.network_type.rsplit(".",1)[-1]+
                  "."+model.module_names["host-a"]+".app[0]")
        self.binding={
            "kind":"ICMP", "sourceDocumentId":self.document["id"],
            "sourceRevision":self.document["revision"],"probeSourceId":"host-a",
            "probeSourceInterfaceId":"if-host-a-eth0",
            "probeSourceIPv4":"192.168.42.1",
            "probeDestinationIPv4":"192.168.42.2",
        }
        self.folder=tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path=Path(self.folder.name)/"test.sca"

    def scalar(self,sent="60",received="45",module=None):
        module=module or self.app
        text=(f'scalar {module} "Pings sent" {sent}\\n'
              f'scalar {module} "pingRxSeq:count" {received}\\n')
        self.path.write_text(text.replace("\\n","\n"),encoding="utf-8")
        return text

    def summary(self):
        return summarize_verified_ping_app(self.document,INV,self.binding,self.path)

    def arp_summary(self):
        return summarize_verified_arp_counters(
            self.document, INV, self.binding, self.path)

    def test_archived_ping_source_rechecks_unique_target_ipv4_and_single_host_address(self):
        from sim.domain import validate_document
        from sim.verified_isolated_probe import validate_isolated_probe_source

        self.scalar()
        self.assertEqual(self.summary()["pingRepliesObserved"],45)
        self.assertEqual(
            validate_isolated_probe_source(self.document,INV,self.binding)
            ["dest_ipv4"],"192.168.42.2")

        def ping(document):
            return next(f for f in document["facts"]
                        if f["kind"]=="network.traffic.icmp"
                        and f["kindVersion"]==2)

        def ipv4(document,owner):
            return next(f for f in document["facts"]
                        if f["kind"]=="network.ipv4.address"
                        and f["kindVersion"]==1 and f["ownerId"]==owner)

        wrong_target=copy.deepcopy(self.document)
        ping(wrong_target)["references"][0]["targetId"]="host-a"

        # A new document-only source interface with another IPv4 is legal
        # as a v3 graph, but no longer satisfies prepare_icmp_probe's
        # one-source-address contract. The archived observer must reject it.
        extra_source=copy.deepcopy(self.document)
        port=copy.deepcopy(next(e for e in extra_source["elements"]
                        if e["kind"]=="network.interface"
                        and e["parentId"]=="host-a"))
        port["id"]="unbound-host-a-aux"
        port["properties"].pop("binding",None)
        extra_source["elements"].append(port)
        source_fact=copy.deepcopy(ipv4(extra_source,"if-host-a-eth0"))
        source_fact["id"]="extra-unbound-source-ip"
        source_fact["ownerId"]=port["id"]
        source_fact["data"]["address"]="192.168.42.33"
        extra_source["facts"].append(source_fact)

        # A second fact claiming the exact destination IPv4 leaves the
        # symbolic PingApp destination ambiguous, even if both facts are
        # attached to the same target port.
        duplicate_dest=copy.deepcopy(self.document)
        target_fact=copy.deepcopy(ipv4(duplicate_dest,"if-host-b-eth0"))
        target_fact["id"]="duplicate-destination-ip"
        duplicate_dest["facts"].append(target_fact)

        for label,document,reason in (
            ("rebound-destination-reference",wrong_target,"destination reference"),
            ("extra-source-host-address",extra_source,"exactly one source IPv4"),
            ("duplicated-destination-ip",duplicate_dest,"destination reference"),
        ):
            with self.subTest(case=label):
                # These are WELL-FORMED graph mutations, not schema
                # corruption detected before reaching the evidence boundary.
                validate_document(document,INV)
                with self.assertRaisesRegex(ValueError,reason):
                    validate_isolated_probe_source(document,INV,self.binding)
                with self.assertRaisesRegex(ValueError,reason):
                    summarize_verified_ping_app(document,INV,self.binding,self.path)
                with self.assertRaisesRegex(ValueError,reason):
                    summarize_verified_arp_counters(document,INV,self.binding,self.path)

    def test_exact_verified_bytes_snapshot_cannot_change_after_file_replacement(self):
        self.scalar(sent="60", received="45")
        snapshot=self.path.read_bytes()
        self.scalar(sent="60", received="2")
        summary=summarize_verified_ping_app(self.document,INV,self.binding,snapshot)
        self.assertEqual(summary["pingRepliesObserved"],45)
        self.assertEqual(self.summary()["pingRepliesObserved"],2)
        # The independent ARP observer uses the very same immutable input.
        self.assertEqual(summarize_verified_arp_counters(
            self.document,INV,self.binding,snapshot)["source"]["status"],"NOT_OBSERVABLE")
        from sim.sca import parse_scalars_bytes, MAX_SCA_BYTES
        with self.assertRaises(UnicodeError):
            parse_scalars_bytes(bytes([255]))
        with self.assertRaisesRegex(ValueError,"exceeds"):
            parse_scalars_bytes(b"x"*(MAX_SCA_BYTES+1))

    def test_exact_application_responses_not_full_packet_journey(self):
        self.scalar()
        result=self.summary()
        self.assertEqual(result["claim"],"REAL_INET_PINGAPP_REPLY_COUNTS_ONLY")
        self.assertEqual(result["pingRequestsSent"],60)
        self.assertEqual(result["pingRepliesObserved"],45)
        self.assertTrue(result["somePingRepliesObserved"])
        self.assertEqual(result["sourceScalarLines"],{"Pings sent":1,"pingRxSeq:count":2})
        self.assertEqual(result["sourceAppModule"],self.app)
        self.assertNotIn("arpObservations",result)
        self.assertEqual(self.arp_summary()["source"]["status"],"NOT_OBSERVABLE")
        for forbidden in ("packetPathVerified","allPacketsDelivered",
                          "perRequestReplyMatched","rttVerified","ttlApplied"):
            self.assertFalse(result[forbidden])

    def test_full_network_module_identity_is_required_not_just_suffix(self):
        # Both modules end with the same local compiled host.app[0] suffix.
        # Neither is the source PingApp in the generated OMNeT++ network.
        for impostor in ("other." + self.app, "ForeignNetwork." +
                         self.app.split(".", 1)[1]):
            with self.subTest(impostor=impostor):
                self.scalar(module=impostor)
                with self.assertRaisesRegex(ValueError,"0 matches"):
                    self.summary()
        # A foreign result must not make an otherwise missing source result
        # observable, even when it reports a high positive reply count.
        self.scalar(module="other." + self.app)
        with self.assertRaisesRegex(ValueError,"0 matches"):
            self.summary()

    def test_noncanonical_shadow_scalar_cannot_hide_a_duplicate(self):
        for shadow in (
            f' scalar {self.app} "pingRxSeq:count" 60\n',
            f'\tscalar {self.app} "pingRxSeq:count" 60\n',
            f'scalar\t{self.app} "pingRxSeq:count" 60\n',
        ):
            with self.subTest(shadow=repr(shadow)):
                self.scalar(sent="60", received="45")
                with self.path.open("a", encoding="utf-8") as file:
                    file.write(shadow)
                with self.assertRaisesRegex(ValueError, "noncanonical scalar record"):
                    self.summary()

    def test_scalar_parser_rejects_symlink_evidence(self):
        self.scalar()
        original = self.path.with_name("original.sca")
        self.path.rename(original)
        self.path.symlink_to(original)
        with self.assertRaisesRegex(ValueError, "non-symlink"):
            self.summary()

    def test_exact_native_arp_endpoint_counters_are_not_packet_sessions(self):
        self.scalar()
        model=compile_document(self.document,INV,record_eventlog=True)
        root=model.network_type.rsplit(".",1)[-1]
        modules={node:root+"."+model.module_names[node]+".ipv4.arp"
                 for node in ("host-a","host-b")}
        names=("arpResolutionInitiated:count","arpResolutionCompleted:count",
               "arpResolutionFailed:count","arpRequestSent:count",
               "arpReplySent:count")
        with self.path.open("a",encoding="utf-8") as file:
            for node,values in (
                ("host-a",(1,1,0,1,0)),("host-b",(0,1,0,0,1))
            ):
                for name,value in zip(names,values):
                    file.write(f"scalar {modules[node]} {name} {value}\n")
        result=self.arp_summary()
        self.assertEqual(result["claim"],"REAL_INET_ARP_ENDPOINT_COUNTERS_ONLY")
        self.assertEqual(result["source"]["engineModule"],modules["host-a"])
        self.assertEqual(result["destination"]["engineModule"],modules["host-b"])
        self.assertEqual(result["source"]["counters"]["arpRequestSent:count"],1)
        self.assertEqual(result["destination"]["counters"]["arpReplySent:count"],1)
        for flag in ("requestReplyPaired","arpSessionVerified",
                     "neighborMappingVerified","perInterfaceArpVerified"):
            self.assertFalse(result[flag])
        with self.path.open("a",encoding="utf-8") as file:
            file.write(f"scalar {modules['host-a']} arpReplySent:count 0\n")
        with self.assertRaisesRegex(ValueError,"duplicate native ARP scalar"):
            self.arp_summary()
        self.assertEqual(self.summary()["pingRepliesObserved"],45)

    def test_missing_partial_or_tampered_arp_readings_fail_closed(self):
        self.scalar()
        model=compile_document(self.document,INV,record_eventlog=True)
        module=model.network_type.rsplit(".",1)[-1]+"."+model.module_names["host-a"]+".ipv4.arp"
        with self.path.open("a",encoding="utf-8") as file:
            file.write(f"scalar {module} arpRequestSent:count 1\n")
        with self.assertRaisesRegex(ValueError,"incomplete native ARP counter set"):
            self.arp_summary()
        # The independent PingApp evidence is still valid.
        self.assertEqual(self.summary()["pingRepliesObserved"],45)
        for bad in ("NaN","-1","1.25","1000000001"):
            with self.subTest(bad=bad):
                self.scalar()
                with self.path.open("a",encoding="utf-8") as file:
                    for name in (
                        "arpResolutionInitiated:count","arpResolutionCompleted:count",
                        "arpResolutionFailed:count","arpRequestSent:count",
                        "arpReplySent:count",
                    ):
                        value=bad if name=="arpRequestSent:count" else "0"
                        file.write(f"scalar {module} {name} {value}\n")
                with self.assertRaises(ValueError):
                    self.arp_summary()

    def test_foreign_network_arp_counters_never_attribute_to_source(self):
        self.scalar()
        for name in (
            "arpResolutionInitiated:count","arpResolutionCompleted:count",
            "arpResolutionFailed:count","arpRequestSent:count",
            "arpReplySent:count",
        ):
            with self.path.open("a",encoding="utf-8") as file:
                file.write(f"scalar ForeignNetwork.host-a.ipv4.arp {name} 3\n")
        self.assertEqual(self.arp_summary()["source"]["status"],
                         "NOT_OBSERVABLE")

    def test_arp_observation_does_not_depend_on_any_pingapp_scalar(self):
        model=compile_document(self.document,INV,record_eventlog=True)
        module=model.network_type.rsplit(".",1)[-1]+"."+model.module_names["host-a"]+".ipv4.arp"
        self.path.write_text("".join(
            f"scalar {module} {key} {value}\n" for key,value in (
                ("arpResolutionInitiated:count",1),
                ("arpResolutionCompleted:count",1),
                ("arpResolutionFailed:count",0),
                ("arpRequestSent:count",1),
                ("arpReplySent:count",0),
            )),encoding="utf-8")
        self.assertEqual(self.arp_summary()["source"]["counters"]["arpRequestSent:count"],1)
        with self.assertRaisesRegex(ValueError,"PingApp scalar"):
            self.summary()

    def test_zero_replies_must_be_real_zero_not_missing_scalar(self):
        self.scalar(received="0")
        self.assertFalse(self.summary()["somePingRepliesObserved"])
        self.path.write_text(f'scalar {self.app} "Pings sent" 60\n',encoding="utf-8")
        with self.assertRaisesRegex(ValueError,"0 matches"):
            self.summary()

    def test_wrong_host_duplicate_bad_count_or_extra_traffic_rejected(self):
        self.scalar()
        bad=copy.deepcopy(self.binding);bad["probeSourceId"]="host-b"
        with self.assertRaises(ValueError):
            summarize_verified_ping_app(self.document,INV,bad,self.path)
        self.scalar(module=self.app+".another-module")
        with self.assertRaisesRegex(ValueError,"0 matches"):
            self.summary()
        text=self.scalar()
        with self.path.open("a",encoding="utf-8") as file:
            file.write(f'scalar {self.app} "pingRxSeq:count" 45\n')
        with self.assertRaisesRegex(ValueError,"2 matches"):
            self.summary()
        for value in ("NaN","-1","1.5","1000000001","61"):
            self.scalar(received=value)
            with self.subTest(value=value),self.assertRaises(ValueError):
                self.summary()
        self.scalar()
        modified=copy.deepcopy(self.document)
        modified["facts"].append(copy.deepcopy(next(
            f for f in modified["facts"] if f["kind"]=="network.traffic.icmp")))
        modified["facts"][-1]["id"]="extra-unapproved-ping"
        with self.assertRaises(ValueError):
            summarize_verified_ping_app(modified,INV,self.binding,self.path)


if __name__=="__main__":
    unittest.main()
