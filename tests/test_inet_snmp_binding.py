"""SNMP source, bounded topology and native product ownership."""
import hashlib
import json
from pathlib import Path
import unittest

from sim.binding_registry import GRAPH_BINDINGS
from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.inet_snmp_binding import BINDING_ID, SYS_NAME, UNKNOWN_OBJECT, source_snmp_apps
from tools.typed_v3_snmp_fixture import snmp_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class SnmpBindingTests(unittest.TestCase):
    def test_known_and_unknown_compile(self):
        for mode, oid in (("known", SYS_NAME), ("unknown", UNKNOWN_OBJECT)):
            doc = snmp_document(mode)
            model = compile_document(doc, INV)
            self.assertIn("sim.observers.SimSnmp", model.ini_source)
            self.assertEqual(source_snmp_apps(doc)["manager"][0]["objectId"], oid)

    def test_invalid_profiles_are_rejected(self):
        for mutate in (
            lambda d: d["facts"][-2]["data"].update(systemName="bad\nname"),
            lambda d: d["facts"][-2]["data"].update(systemName="A" * 49),
            lambda d: d["facts"][-1]["data"].update(objectId="1.3.6.1.2.1.1.1.0"),
            lambda d: d["facts"][-1]["data"].update(samples=101),
            lambda d: d["facts"][-1]["data"].update(startTime="7s"),
            lambda d: d["facts"][-1]["references"][1].update(targetId="manager"),
            lambda d: d["inetOverrides"]["settings"].append(
                {"scope": "module", "moduleId": "manager", "path": "numApps", "value": 0}),
        ):
            doc = snmp_document()
            mutate(doc)
            with self.subTest(mutation=mutate), self.assertRaises(DocumentError):
                compile_document(doc, INV)

    def test_pinned_product(self):
        binding, = (b for b in GRAPH_BINDINGS if b.id == BINDING_ID)
        self.assertEqual(binding.kinds, {"network.service.snmp-agent@1", "network.traffic.snmp-get@1"})
        product, = (p for p in INV["productModules"] if p["type"] == "sim.observers.SimSnmp")
        for path, digest in (("cppSource", "cppSourceSha256"), ("nedSource", "nedSourceSha256")):
            self.assertEqual(hashlib.sha256((ROOT / product[path]).read_bytes()).hexdigest(), product[digest])


if __name__ == "__main__":
    unittest.main()
