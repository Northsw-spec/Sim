"""NTP source binding, signed offsets and ownership guards."""
import hashlib
import json
from pathlib import Path
import unittest

from sim.binding_registry import GRAPH_BINDINGS
from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.inet_ntp_binding import BINDING_ID, source_ntp_apps
from tools.typed_v3_ntp_fixture import ntp_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class NtpBindingTests(unittest.TestCase):
    def test_signed_offsets_and_silent_control_compile(self):
        for mode, offset, respond in (("ahead", 250, True), ("behind", -400, True), ("silent", 250, False)):
            with self.subTest(mode=mode):
                doc = ntp_document(mode)
                model = compile_document(doc, INV)
                apps = source_ntp_apps(doc)
                self.assertEqual(apps["server"][0]["offsetMs"], offset)
                self.assertEqual(apps["server"][0]["respond"], respond)
                self.assertEqual(apps["client"][0]["samples"], 2)
                self.assertIn("sim.observers.SimNtp", model.ini_source)
                self.assertIn("app[0].offsetMs", model.ini_source)

    def test_invalid_profiles_are_rejected(self):
        for mutate in (
            lambda d: d["facts"][-2]["data"].update(offsetMs=-60001),
            lambda d: d["facts"][-2]["data"].update(respond=1),
            lambda d: d["facts"][-1]["data"].update(samples=0),
            lambda d: d["facts"][-1]["data"].update(samples=3),
            lambda d: d["simulation"].update(simTimeLimit="345000000s"),
            lambda d: d["facts"][-1]["references"][1].update(targetId="client"),
            lambda d: d["inetOverrides"]["settings"].append(
                {"scope": "module", "moduleId": "client", "path": "numApps", "value": 0}),
        ):
            doc = ntp_document()
            mutate(doc)
            with self.subTest(mutation=mutate), self.assertRaises(DocumentError):
                compile_document(doc, INV)

    def test_pinned_product_and_registry(self):
        binding, = (b for b in GRAPH_BINDINGS if b.id == BINDING_ID)
        self.assertEqual(binding.kinds, {"network.service.ntp-server@2", "network.traffic.ntp-query@1"})
        product, = (p for p in INV["productModules"] if p["type"] == "sim.observers.SimNtp")
        for path, digest in (("cppSource", "cppSourceSha256"), ("nedSource", "nedSourceSha256")):
            self.assertEqual(hashlib.sha256((ROOT / product[path]).read_bytes()).hexdigest(), product[digest])


if __name__ == "__main__":
    unittest.main()
