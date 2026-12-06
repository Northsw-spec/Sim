"""Adversarial source tests for version-pinned explicit RSTP node facts."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from tools.typed_v3_stp_fixture import typed_stp_document

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class TypedStpBindingTests(unittest.TestCase):
    def test_explicit_node_parameters_and_real_observer_can_compile(self):
        doc=typed_stp_document()
        validated=validate_document(doc, INV)
        generated=compile_document(validated, INV)
        self.assertEqual(len([f for f in doc["facts"] if f["kind"]=="network.layer2.stp.instance"]),3)
        self.assertEqual(generated.ned_source.count("hasStp = true;"),3)
        self.assertEqual(generated.ned_source.count('spanningTreeProtocol = "Rstp";'),3)
        self.assertIn("StpResultRecorder",generated.ned_source)

    def test_stp_binding_does_not_use_legacy_projection(self):
        doc=typed_stp_document()
        with patch("sim.semantic_v3._legacy_topology",
                   side_effect=AssertionError("legacy v1 called")):
            compile_document(doc,INV)

    def test_duplicate_stp_fact_owner_is_refused(self):
        doc=typed_stp_document()
        import copy
        dup=copy.deepcopy(next(f for f in doc["facts"] if f["kind"]=="network.layer2.stp.instance"))
        dup["id"]="different-id-same-switch"
        doc["facts"].append(dup)
        with self.assertRaisesRegex(DocumentError,"DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc,INV)

    def test_competing_raw_ned_parameters_are_refused(self):
        doc=typed_stp_document()
        bridge=next(e for e in doc["elements"] if e["id"]=="bridge-a")
        bridge["properties"]["binding"]["parameters"]["hasStp"]=True
        with self.assertRaisesRegex(DocumentError,"DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc,INV)

    def test_wrong_protocol_variant_is_never_silently_emulated(self):
        doc=typed_stp_document()
        doc["facts"][-1]["data"]["protocol"]="mstp"
        with self.assertRaisesRegex(DocumentError,"INVALID_FACT_VALUE"):
            validate_document(doc,INV)

    def test_wrong_device_family_is_rejected(self):
        doc=typed_stp_document()
        doc["facts"][-1]["ownerId"]="stp-observer"
        with self.assertRaisesRegex(DocumentError,"NOT_SEMANTICALLY_BOUND"):
            compile_document(doc,INV)

    def test_explicit_llc_disable_is_incompatible_with_rstp(self):
        doc = typed_stp_document()
        llc = [setting for setting in doc["inetOverrides"]["settings"]
               if setting["path"] == "llc.typename"]
        self.assertEqual(len(llc), 1)
        self.assertEqual(llc[0]["value"], "Ieee8022Llc")
        llc[0]["value"] = ""
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
            compile_document(doc, INV)

    def test_explicit_l2_network_configurator_is_required_for_rstp(self):
        doc = typed_stp_document()
        doc["elements"] = [node for node in doc["elements"] if node["id"] != "l2-config"]
        validate_document(doc, INV)  # Editable graph, but no runnable RSTP.
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
            compile_document(doc, INV)

    def test_wrong_network_configurator_name_is_rejected(self):
        doc = typed_stp_document()
        node = next(n for n in doc["elements"] if n["id"] == "l2-config")
        node["properties"]["binding"]["nedName"] = "someOtherConfigurator"
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
            compile_document(doc, INV)



if __name__=="__main__":
    unittest.main()
