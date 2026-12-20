"""Source, topology and ownership guards for the bounded syslog profile."""
import hashlib
import json
from pathlib import Path
import unittest

from sim.binding_registry import GRAPH_BINDINGS
from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.inet_syslog_binding import BINDING_ID, source_syslog_apps
from tools.typed_v3_syslog_fixture import syslog_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class SyslogBindingTests(unittest.TestCase):
    def test_delivery_and_filter_compile_from_facts(self):
        for mode, threshold in (("accepted", 5), ("filtered", 3)):
            with self.subTest(mode=mode):
                doc = syslog_document(mode)
                model = compile_document(doc, INV)
                apps = source_syslog_apps(doc)
                self.assertEqual(apps["collector"][0]["maxSeverity"], threshold)
                self.assertEqual(apps["sender"][0]["serverAddress"], "192.0.2.123")
                self.assertEqual(apps["sender"][0]["senderAddress"], "192.0.2.10")
                self.assertIn("sim.observers.SimSyslog", model.ini_source)
                self.assertIn("app[0].maxSeverity", model.ini_source)

    def test_invalid_or_unowned_profiles_are_rejected(self):
        mutations = (
            lambda d: d["facts"][-2]["data"].update(maxSeverity=8),
            lambda d: d["facts"][-1]["data"].update(severity=-1),
            lambda d: d["facts"][-1]["data"].update(messageText="bad\nmessage"),
            lambda d: d["facts"][-1]["data"].update(messageText="å"),
            lambda d: d["facts"][-1]["data"].update(messageText="A" * 321),
            lambda d: d["facts"][-1]["data"].update(startTime="7s"),
            lambda d: d["facts"][-1]["references"][1].update(targetId="sender"),
            lambda d: d["inetOverrides"]["settings"].append(
                {"scope": "module", "moduleId": "sender", "path": "numApps", "value": 0}),
        )
        for mutate in mutations:
            doc = syslog_document()
            mutate(doc)
            with self.subTest(mutation=mutate), self.assertRaises(DocumentError):
                compile_document(doc, INV)

    def test_pinned_product_and_registry(self):
        binding, = (b for b in GRAPH_BINDINGS if b.id == BINDING_ID)
        self.assertEqual(binding.kinds, {"network.service.syslog-collector@1", "network.traffic.syslog-send@1"})
        product, = (p for p in INV["productModules"] if p["type"] == "sim.observers.SimSyslog")
        for path, digest in (("cppSource", "cppSourceSha256"), ("nedSource", "nedSourceSha256")):
            self.assertEqual(hashlib.sha256((ROOT / product[path]).read_bytes()).hexdigest(), product[digest])


if __name__ == "__main__":
    unittest.main()
