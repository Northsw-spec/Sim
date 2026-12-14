"""The proven OSPF/VLAN/RSTP native fixtures load v3 directly."""
import json
import unittest
from pathlib import Path
from sim.compiler import compile_document
from sim.domain import validate_document
from tools.typed_v3_ospf_fixture import typed_ospf_document
from tools.typed_v3_vlan_fixture import typed_vlan_document
from tools.typed_v3_stp_fixture import typed_stp_document

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class NativeV3FixtureTests(unittest.TestCase):
    def test_native_fixtures_are_direct_v3_without_legacy_converter(self):
        for path,build in (
          ("tools/typed_v3_ospf_fixture.py",typed_ospf_document),
          ("tools/typed_v3_vlan_fixture.py",typed_vlan_document),
          ("tools/typed_v3_stp_fixture.py",typed_stp_document)):
            with self.subTest(path=path):
                source=(ROOT/path).read_text(encoding="utf-8")
                self.assertNotIn("migrate_v1_to_v3",source)
                self.assertNotIn("tests/fixtures/g3/",source)
                doc=build()
                self.assertEqual(doc["schemaVersion"],3)
                validated=validate_document(doc,INV)
                generated=compile_document(validated,INV)
                self.assertEqual(set(generated.module_names), {
                  x["id"] for x in doc["elements"] if x["kind"]=="network.device"
                })

    def test_canonical_source_fixtures_have_only_v3_graph_fields(self):
        for name in ("ospfv2-path","vlan-two-switch","rstp-ring"):
            source=json.loads((ROOT/"tests/fixtures/v3/native-base"/(name+".json"))
                              .read_text(encoding="utf-8"))
            with self.subTest(name=name):
                self.assertEqual(source["schemaVersion"],3)
                self.assertEqual(source["facts"],[])
                self.assertTrue(source["elements"])
                self.assertTrue(source["relations"])
                for forbidden in ("modules","devices","interfaces","links","settings"):
                    self.assertNotIn(forbidden,source)


if __name__=="__main__":
    unittest.main()
