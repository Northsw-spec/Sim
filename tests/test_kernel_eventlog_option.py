"""Runner-owned opt-in OMNeT++ kernel eventlog: never default or user supplied."""
from __future__ import annotations
import copy
import json
import unittest
from pathlib import Path
from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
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


    def test_no_ineffective_ini_entries_are_allowed_in_generated_models(self):
        # The real OMNeT++ engine, not a Python imitation, audits whether
        # configuration entries actually reach a NED parameter.
        for source in (direct_link_document(broken=False),):
            with self.subTest(schema=source["schemaVersion"]):
                generated = compile_document(validate_document(source, INV), INV)
                self.assertEqual(
                    generated.ini_source.count("unused-entry-check = error"), 1,
                )
                self.assertEqual(
                    generated.ini_source.count("unused-entry-check-time = end"), 1,
                )
                self.assertIn("unused-entry-check = error\n", generated.ini_source)
                self.assertNotIn("unused-entry-check = warning", generated.ini_source)
                self.assertNotIn("unused-entry-check = off", generated.ini_source)

    def test_source_cannot_disable_native_unused_ini_verification(self):
        original = direct_link_document(broken=False)
        for option, value in (
            ("unused-entry-check", "off"),
            ("unused-entry-check", "warning"),
            ("unused-entry-check-time", "initialization"),
        ):
            doc = copy.deepcopy(original)
            doc["inetOverrides"]["settings"].append({
                "scope": "global", "path": option, "value": value,
            })
            with self.subTest(path=option, value=value):
                with self.assertRaisesRegex(DocumentError, "UNSAFE_INI_SETTING"):
                    compile_document(doc, INV)

    def test_boolean_only_record_eventlog(self):
        doc=validate_document(direct_link_document(broken=False),INV)
        for flag in (1,"true",None,[],{}):
            with self.subTest(flag=flag),self.assertRaises(ValueError):
                compile_document(doc,INV,record_eventlog=flag)


if __name__=="__main__":
    unittest.main()
