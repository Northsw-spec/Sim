"""Runner-owned opt-in OMNeT++ kernel eventlog: never default or user supplied."""
from __future__ import annotations
import json
import unittest
from pathlib import Path
from sim.compiler import compile_document
from sim.domain import validate_document
from tools.typed_v3_fault_fixture import direct_link_document

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text())

class KernelEventlogOptionTests(unittest.TestCase):
    def test_isolated_trace_opt_in_keeps_default_network_compilation_identical(self):
        doc=validate_document(direct_link_document(broken=False),INV)
        baseline=compile_document(doc,INV)
        trace=compile_document(doc,INV,record_eventlog=True)
        self.assertNotIn("record-eventlog = true",baseline.ini_source)
        self.assertNotIn("eventlog-file =",baseline.ini_source)
        self.assertEqual(baseline.ned_source,trace.ned_source)
        self.assertEqual(baseline.network_type,trace.network_type)
        self.assertIn("record-eventlog = true",trace.ini_source)
        self.assertIn("eventlog-file = ${resultdir}/sim-kernel.elog",trace.ini_source)
        self.assertIn("eventlog-max-size = 16MiB",trace.ini_source)
        self.assertIn("eventlog-min-truncated-size = 8MiB",trace.ini_source)
        self.assertEqual(trace.ini_source.replace(
            "record-eventlog = true\n"
            "eventlog-file = ${resultdir}/sim-kernel.elog\n"
            "eventlog-max-size = 16MiB\n"
            "eventlog-min-truncated-size = 8MiB\n", ""),baseline.ini_source)

    def test_boolean_only_record_eventlog(self):
        doc=validate_document(direct_link_document(broken=False),INV)
        for flag in (1,"true",None,[],{}):
            with self.subTest(flag=flag),self.assertRaises(ValueError):
                compile_document(doc,INV,record_eventlog=flag)


if __name__=="__main__":
    unittest.main()
