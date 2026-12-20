"""Adversarial tests for recursive, data-driven v3 protocol fact schemas."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sim.domain import DocumentError, validate_document
import sim.semantic_v3 as semantic
from tools.typed_v3_ospf_fixture import typed_ospf_document
from tools.typed_v3_stp_fixture import typed_stp_document
from tools.typed_v3_vlan_fixture import typed_vlan_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class RecursiveSchemaTests(unittest.TestCase):
    def test_signed_integer_bounds_and_nonnegative_cardinalities(self):
        from sim.fact_schema import _check_field_schema, _field
        signed = {"type": "integer", "minimum": -60000, "maximum": 60000}
        _check_field_schema(signed, "offset")
        for value in (-60000, -1, 0, 60000):
            _field(value, signed, "offset")
        for value in (-60001, 60001, True):
            with self.subTest(value=value), self.assertRaises(DocumentError):
                _field(value, signed, "offset")
        for schema in (
            {"type": "array", "minItems": -1},
            {"type": "object", "maxProperties": -1},
            {"type": "integer", "minimum": 2, "maximum": 1},
        ):
            with self.subTest(schema=schema), self.assertRaises(DocumentError):
                _check_field_schema(schema, "invalid")

    def test_bounded_string_schema_is_checked_before_compilation(self):
        from sim.fact_schema import _check_field_schema, _field
        schema = {"type": "string", "minLength": 1, "maxLength": 8, "asciiOnly": True}
        _check_field_schema(schema, "name")
        _field("router-1", schema, "name")
        for value in ("router-name", "røuter-1"):
            with self.subTest(value=value), self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
                _field(value, schema, "name")
        printable = {"type": "string", "maxLength": 8, "printableOnly": True}
        _field("link up", printable, "message")
        for value in ("line\nbreak", "é"):
            with self.subTest(value=value), self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
                _field(value, printable, "message")
        for invalid in (
            {"type": "string", "minLength": 0},
            {"type": "string", "maxLength": 8193},
            {"type": "string", "minLength": 10, "maxLength": 8},
            {"type": "string", "asciiOnly": 1},
            {"type": "string", "printableOnly": "yes"},
            {"type": "string", "unknownConstraint": True},
        ):
            with self.subTest(schema=invalid), self.assertRaisesRegex(DocumentError, "INVALID_FACT_CATALOGUE"):
                _check_field_schema(invalid, "invalid")

    def test_protocol_string_limits_are_enforced_by_fact_validation(self):
        from tools.typed_v3_snmp_fixture import snmp_document
        from tools.typed_v3_syslog_fixture import syslog_document
        name = snmp_document()
        next(f for f in name["facts"] if f["kind"] == "network.service.snmp-agent")["data"]["systemName"] = "røuter"
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
            validate_document(name, INV)
        message = syslog_document()
        next(f for f in message["facts"] if f["kind"] == "network.traffic.syslog-send")["data"]["messageText"] = "line\nbreak"
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
            validate_document(message, INV)

    def test_existing_typed_engine_fixtures_remain_valid(self):
        for factory in (typed_ospf_document, typed_stp_document, typed_vlan_document):
            with self.subTest(factory=factory.__name__):
                self.assertEqual(validate_document(factory(), INV)["schemaVersion"], 3)

    def test_ospf_area_ranges_are_strict_cidr_arrays(self):
        for bad in ([], ["192.168.3.2/24"], ["192.168.60.0/33"], ["not-ip"]):
            with self.subTest(value=bad):
                doc = typed_ospf_document()
                next(f for f in doc["facts"] if f["kind"] == "network.routing.ospfv2.area")["data"]["ranges"] = bad
                with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
                    validate_document(doc, INV)

    def test_ospf_interface_mode_cannot_be_undefined(self):
        doc = typed_ospf_document()
        next(f for f in doc["facts"] if f["kind"] == "network.routing.ospfv2.interface")["data"]["networkType"] = "magical"
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
            validate_document(doc, INV)

    def test_stp_variant_is_rejected_by_declarative_enum(self):
        doc = typed_stp_document()
        next(f for f in doc["facts"] if f["kind"] == "network.layer2.stp.instance")["data"]["protocol"] = "mstp"
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
            validate_document(doc, INV)

    def test_vlan_nested_filters_reject_invalid_values_and_types(self):
        for invalid in ([4095], [True], [-1], "42", [], list(range(257))):
            with self.subTest(invalid=invalid):
                doc = typed_vlan_document()
                f = next(f for f in doc["facts"] if f["id"] == "vlan-policy-host-a")
                f["data"]["inboundFilter"]["eth0"] = invalid
                with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
                    validate_document(doc, INV)

    def test_vlan_nested_mapper_rejects_non_integer_tags(self):
        doc = typed_vlan_document()
        fact = next(f for f in doc["facts"] if f["id"] == "vlan-policy-host-a")
        fact["data"]["outboundMapper"]["eth0"]["-1"] = "42"
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
            validate_document(doc, INV)

    def test_extensibility_via_catalogue_without_protocol_code(self):
        doc = typed_ospf_document()
        schema = json.loads(semantic.FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
        schema["kinds"]["network.unregistered.nested@1"] = {
            "ownerKinds": [], "fields": {
                "data": {"type": "object", "minProperties": 1, "maxProperties": 3,
                         "values": {"type": "array", "minItems": 1, "maxItems": 5,
                                    "items": {"type": "integer", "minimum": 1, "maximum": 4094}}},
            }, "required": ["data"], "roles": {},
        }
        doc["facts"].append({"id": "future-structured", "kind": "network.unregistered.nested",
                             "kindVersion": 1, "data": {"data": {"port-a": [1, 2]}},
                             "references": []})
        with tempfile.TemporaryDirectory() as temporary:
            catalogue = Path(temporary) / "fact-model.json"
            catalogue.write_text(json.dumps(schema), encoding="utf-8")
            with patch.object(semantic, "FACT_SCHEMAS_PATH", catalogue):
                validate_document(doc, INV)
                doc["facts"][-1]["data"]["data"]["port-a"] = [True]
                with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
                    validate_document(doc, INV)

    def test_malformed_nested_schema_is_rejected(self):
        doc = typed_ospf_document()
        schema = json.loads(semantic.FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
        schema["kinds"]["network.routing.ospfv2.area@1"]["fields"]["ranges"]["items"] = {
            "type": "array", "items": {"type": "unexpected"},
        }
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "invalid.json"
            path.write_text(json.dumps(schema), encoding="utf-8")
            with patch.object(semantic, "FACT_SCHEMAS_PATH", path):
                with self.assertRaisesRegex(DocumentError, "INVALID_FACT_CATALOGUE"):
                    validate_document(doc, INV)


if __name__ == "__main__":
    unittest.main()
