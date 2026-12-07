"""Only real, source-bound PingApp scalar counts may report ICMP replies."""
from __future__ import annotations
import copy
import json
import tempfile
import unittest
from pathlib import Path
from sim.compiler import compile_document
from sim.verified_icmp_reply import summarize_verified_ping_app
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

    def test_exact_application_responses_not_full_packet_journey(self):
        self.scalar()
        result=self.summary()
        self.assertEqual(result["claim"],"REAL_INET_PINGAPP_REPLY_COUNTS_ONLY")
        self.assertEqual(result["pingRequestsSent"],60)
        self.assertEqual(result["pingRepliesObserved"],45)
        self.assertTrue(result["somePingRepliesObserved"])
        self.assertEqual(result["sourceScalarLines"],{"Pings sent":1,"pingRxSeq:count":2})
        self.assertEqual(result["sourceAppModule"],self.app)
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
