"""Pinned INET 802.1Q VLAN policy belongs to typed graph, not raw INI."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from tools.typed_v3_vlan_fixture import typed_vlan_document, typed_vlan_bad_tag_document

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class TypedVlanBindingTests(unittest.TestCase):
    def test_explicit_vlan_policy_lowers_to_pinned_inet(self):
        doc=typed_vlan_document()
        validated=validate_document(doc,INV)
        generated=compile_document(validated,INV)
        self.assertIn("VlanPolicyLayer",generated.ini_source)
        self.assertIn("mappedVlanIds",generated.ini_source)
        self.assertEqual(len([f for f in doc["facts"] if f["kind"]=="network.layer2.vlan.policy"]),4)

    def test_no_v1_projection_in_v3(self):
        doc=typed_vlan_document()
        with patch("sim.semantic_v3._legacy_topology",side_effect=AssertionError("legacy used")):
            compile_document(doc,INV)

    def test_legacy_vlan_membership_unbound(self):
        doc=typed_vlan_document()
        doc["facts"].append({"id":"legacy-vlan","kind":"network.layer2.vlan","kindVersion":1,
                             "data":{"vlanId":42},"references":[]})
        with self.assertRaisesRegex(DocumentError,"NOT_SEMANTICALLY_BOUND"):
            compile_document(doc,INV)

    def test_invalid_vlan_id_rejected(self):
        doc=typed_vlan_document()
        fact=next(f for f in doc["facts"] if f["id"]=="vlan-policy-host-a")
        fact["data"]["inboundFilter"]["eth0"]=[4095]
        with self.assertRaisesRegex(DocumentError,"INVALID_FACT_VALUE"):
            compile_document(doc,INV)

    def test_nonexistent_port_refused(self):
        doc=typed_vlan_document()
        fact=next(f for f in doc["facts"] if f["id"]=="vlan-policy-host-a")
        fact["data"]["inboundFilter"]={"eth99":[42]}
        fact["data"]["outboundFilter"]={"eth99":[42]}
        with self.assertRaisesRegex(DocumentError,"NOT_SEMANTICALLY_BOUND"):
            compile_document(doc,INV)

    def test_conflicting_raw_policy_is_never_silently_overridden(self):
        doc=typed_vlan_document()
        doc["inetOverrides"]["settings"].append({
            "scope":"pattern","pattern":"**","path":"bridging.vlanPolicy.typename",
            "value":"UnexpectedPolicy",
        })
        with self.assertRaisesRegex(DocumentError,"DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc,INV)

    def test_two_policies_on_one_device_refused(self):
        import copy
        doc=typed_vlan_document()
        fact=copy.deepcopy(next(f for f in doc["facts"] if f["id"]=="vlan-policy-host-a"))
        fact["id"]="duplicated-vlan-policy"
        doc["facts"].append(fact)
        with self.assertRaisesRegex(DocumentError,"DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc,INV)

    def test_realistic_bad_tag_configuration_is_compilable_but_not_silently_corrected(self):
        doc = typed_vlan_bad_tag_document()
        validated = validate_document(doc, INV)
        generated = compile_document(validated, INV)
        self.assertIn("81", generated.ini_source)
        host = next(f for f in doc["facts"] if f["id"] == "vlan-policy-host-b")
        self.assertEqual(host["data"]["outboundFilter"]["eth0"], [81])
        self.assertEqual(host["data"]["inboundFilter"]["eth0"], [42])


if __name__=="__main__":
    unittest.main()
