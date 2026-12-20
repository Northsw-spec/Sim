"""Source and ownership guards for the bounded TFTP profile."""
import hashlib
import json
from pathlib import Path
import unittest

from sim.binding_registry import GRAPH_BINDINGS
from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.inet_tftp_binding import BINDING_ID, source_tftp_apps
from tools.typed_v3_tftp_fixture import tftp_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class TftpBindingTests(unittest.TestCase):
    def test_compiles_positive_boundary_and_missing_requests(self):
        for mode in ("small", "multi", "missing"):
            with self.subTest(mode=mode):
                doc = tftp_document(mode)
                model = compile_document(doc, INVENTORY)
                self.assertIn("sim.observers.SimTftp", model.ini_source)
                apps = source_tftp_apps(doc)
                self.assertTrue(apps["server"][0]["server"])
                self.assertEqual(apps["client"][0]["fileName"],
                                 "missing.txt" if mode == "missing" else "config.txt")

    def test_invalid_or_unowned_configurations_are_rejected(self):
        mutations = (
            lambda d: d["facts"][-2]["data"].update(fileName="../bad\x00"),
            lambda d: d["facts"][-2]["data"].update(fileText="å"),
            lambda d: d["facts"][-2]["data"].update(fileText="A" * 8193),
            lambda d: d["facts"][-1]["data"].update(startTime="30s"),
            lambda d: d["facts"][-1]["references"][1].update(targetId="client"),
            lambda d: d["elements"][0]["properties"]["binding"]["parameters"].update(foo=1),
            lambda d: d["inetOverrides"]["settings"].append(
                {"scope": "module", "moduleId": "client", "path": "numApps", "value": 0}),
        )
        for mutate in mutations:
            doc = tftp_document()
            mutate(doc)
            with self.subTest(mutation=mutate), self.assertRaises(DocumentError):
                compile_document(doc, INVENTORY)

    def test_binding_and_product_sources_are_pinned(self):
        binding, = (b for b in GRAPH_BINDINGS if b.id == BINDING_ID)
        self.assertEqual(binding.inet_version, "4.7.0")
        self.assertEqual(binding.kinds, {"network.service.tftp-server@1", "network.traffic.tftp-read@1"})
        product, = (p for p in INVENTORY["productModules"] if p["type"] == "sim.observers.SimTftp")
        for path, digest in (("cppSource", "cppSourceSha256"), ("nedSource", "nedSourceSha256")):
            self.assertEqual(hashlib.sha256((ROOT / product[path]).read_bytes()).hexdigest(), product[digest])


if __name__ == "__main__":
    unittest.main()
