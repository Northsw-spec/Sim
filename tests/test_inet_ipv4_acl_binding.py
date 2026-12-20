"""Bounded IPv4 egress ACL source and independent rendering contracts."""
import copy
import json
from pathlib import Path
import unittest
from unittest import mock

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from tools.typed_v3_acl_fixture import ipv4_acl_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class Ipv4AclBindingTests(unittest.TestCase):
    def compile(self, doc):
        return compile_document(validate_document(doc, INVENTORY), INVENTORY)

    def test_explicit_rule_and_no_policy(self):
        ini = self.compile(ipv4_acl_document("deny")).ini_source
        self.assertIn("ipv4.hasIpsec = true", ini)
        self.assertIn("ipv4.ipsec.spdConfig", ini)
        for token in ("192.0.2.2", "198.51.100.2", "1234", "DISCARD", "BYPASS"):
            self.assertIn(token, ini)
        self.assertLess(ini.index("DISCARD"), ini.index("BYPASS"))
        self.assertNotIn("ipv4.ipsec.spdConfig", self.compile(ipv4_acl_document("no-policy")).ini_source)

    def test_renderer_mutation_is_rejected(self):
        with mock.patch("sim.inet_ipv4_acl_binding._render_policy", return_value="<config />"):
            with self.assertRaisesRegex(DocumentError, "INVALID_SETTING_SEMANTICS"):
                self.compile(ipv4_acl_document("deny"))

    def test_raw_policy_and_hook_conflicts_are_rejected(self):
        for path, value in (("ipv4.hasIpsec", False), ("ipv4.ipsec.spdConfig", {"type": "xml", "value": "<config/>"})):
            with self.subTest(path=path):
                doc = ipv4_acl_document("deny")
                doc["inetOverrides"]["settings"].append(
                    {"scope": "module", "moduleId": "router", "path": path, "value": value})
                with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
                    self.compile(doc)

    def test_router_must_own_rule_and_direct_links(self):
        doc = ipv4_acl_document("deny")
        rule = next(f for f in doc["facts"] if f["kind"] == "network.security.ipv4.egress-acl")
        rule["ownerId"] = "client"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            self.compile(doc)
        doc = ipv4_acl_document("deny")
        doc["relations"] = [r for r in doc["relations"] if r["id"] != "client-link"]
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_ACL_TOPOLOGY"):
            self.compile(doc)

    def test_duplicate_rules_and_wrong_engine_are_rejected(self):
        doc = ipv4_acl_document("deny")
        rule = copy.deepcopy(next(f for f in doc["facts"] if f["kind"] == "network.security.ipv4.egress-acl"))
        rule["id"] = "second-rule"
        doc["facts"].append(rule)
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_ACL_PROFILE"):
            self.compile(doc)
        inventory = copy.deepcopy(INVENTORY)
        inventory["inet"]["version"] = "4.6.0"
        with self.assertRaises(DocumentError):
            compile_document(validate_document(ipv4_acl_document("deny"), inventory), inventory)
